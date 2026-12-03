#!/usr/bin/env python3
# ssh_collect_from_pg.py  (servers health + friendly units + Name join)
#
# - Joins servers.uid -> base_objects.uid to emit Name (first column)
# - Removes noisy fields (Timestamp/User/Port/IsCatalogNode)
# - Memory & disk byte fields rendered as GB (2 decimals)
# - All *Pct fields rendered with % (2 decimals)
# - Pools:
#     /usr/local/lib/ctera OR /usr/local/lib/data  -> DataPool*
#     /usr/local/lib/db_archive OR /usr/local/lib/data_archive -> DBArchivePool*
#
# Requires: paramiko, psycopg2-binary

import argparse
import csv
import hashlib
import os
import shlex
import socket
import subprocess
import time
import json
import re
from datetime import datetime, timezone

from clock_skew import assess_clock_skew, utc_epoch_now

import paramiko
import psycopg2
import psycopg2.extras


# ---------------------------
# Tiny helpers
# ---------------------------

def to_int(v, default=None):
    try:
        return int(float(v))
    except Exception:
        return default

def to_float(v, default=None):
    try:
        return float(v)
    except Exception:
        return default

def gb(n):
    if n is None or n == "":
        return None
    try:
        return float(n) / (1024.0 ** 3)
    except Exception:
        return None

def fmt_gb(n):
    g = gb(n)
    return f"{g:.2f}" if g is not None else ""

def fmt_pct(x):
    try:
        if x is None or x == "":
            return ""
        return f"{float(x):.2f}%"
    except Exception:
        return ""


# ---------------------------
# SSH key loader (Paramiko 3.x+, no DSA)
# ---------------------------

def load_pkey(path, passphrase=None):
    """
    Try Ed25519, RSA, ECDSA in that order.
    """
    kinds = []
    for name in ("Ed25519Key", "RSAKey", "ECDSAKey"):
        cls = getattr(paramiko, name, None)
        if cls:
            kinds.append(cls)
    last = None
    for cls in kinds:
        try:
            return cls.from_private_key_file(path, password=passphrase or None)
        except Exception as e:
            last = e
            continue
    raise ValueError(f"Could not load SSH key '{path}': {last}")


# ---------------------------
# SSH exec / parsers
# ---------------------------

class ControlMasterSSHClient:
    """Run commands on the MainDB SSH ControlMaster (portal_maindb_tunnel.sh), not via Paramiko to -L port."""

    def __init__(self, socket_path: str, target: str):
        self.socket_path = str(socket_path or "").strip()
        self.target = str(target or "").strip()

    def run(self, cmd: str, timeout: int = 10) -> str:
        if not self.socket_path or not self.target:
            raise ValueError("ControlMaster SSH socket/target missing")
        if not os.path.exists(self.socket_path):
            raise FileNotFoundError(f"ControlMaster socket missing: {self.socket_path}")
        connect_timeout = max(5, min(int(timeout), 60))
        proc = subprocess.run(
            [
                "ssh",
                "-S",
                self.socket_path,
                "-o",
                "BatchMode=yes",
                "-o",
                "LogLevel=ERROR",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                f"ConnectTimeout={connect_timeout}",
                self.target,
                cmd,
            ],
            capture_output=True,
            text=True,
            timeout=max(connect_timeout + 10, int(timeout) + 5),
        )
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        if proc.returncode != 0:
            detail = err or out or f"exit status {proc.returncode}"
            raise RuntimeError(detail)
        return proc.stdout or ""

    def close(self):
        pass


def _truthy_env(name: str) -> bool:
    return str(os.environ.get(name) or "").strip().lower() in {"1", "true", "yes", "on"}


def connect_jump_ssh(args):
    """Open jump session: ControlMaster when tunneled MainDB, else Paramiko."""
    jump_password = getattr(args, "jump_password", None) or None
    jump_pkey = load_pkey(args.jump_key, args.jump_passphrase) if args.jump_key else None
    if jump_password:
        jump_pkey = None
    elif jump_pkey:
        jump_password = None

    jump_host = str(args.jump_host or "").strip()
    if jump_host in {"127.0.0.1", "localhost", "::1"}:
        jump_password = None
        sock = (os.environ.get("PORTAL_TUNNEL_SOCKET") or "").strip()
        target = (os.environ.get("PORTAL_TUNNEL_TARGET") or "").strip()
        if sock and target and os.path.exists(sock) and not _truthy_env("PORTAL_TUNNEL_PRECONFIGURED"):
            return ControlMasterSSHClient(sock, target)

    if not args.jump_host:
        return None
    return connect_ssh(
        args.jump_host,
        args.jump_user or args.user,
        port=args.jump_port,
        pkey=jump_pkey,
        password=jump_password,
        timeout=args.ssh_timeout,
    )


def ssh_exec_text(client, cmd: str, timeout: int = 10) -> str:
    if isinstance(client, ControlMasterSSHClient):
        return client.run(cmd, timeout=timeout)
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    channel = stdout.channel
    channel.settimeout(1.0)
    deadline = time.monotonic() + max(5, int(timeout))
    out_chunks = []
    err_chunks = []

    while True:
        made_progress = False
        try:
            while channel.recv_ready():
                out_chunks.append(channel.recv(65536))
                made_progress = True
            while channel.recv_stderr_ready():
                err_chunks.append(channel.recv_stderr(65536))
                made_progress = True
        except socket.timeout:
            pass

        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break

        if time.monotonic() >= deadline:
            try:
                channel.close()
            except Exception:
                pass
            raise TimeoutError(f"SSH command timed out after {timeout}s: {cmd}")

        if made_progress:
            deadline = time.monotonic() + max(5, int(timeout))
        else:
            time.sleep(0.1)

    rc = channel.recv_exit_status()
    out = b"".join(out_chunks).decode("utf-8", errors="replace")
    err = b"".join(err_chunks).decode("utf-8", errors="replace")
    if rc != 0:
        detail = err.strip() or out.strip() or f"exit status {rc}"
        raise RuntimeError(detail)
    return out

def parse_meminfo(text):
    """
    Returns (total_bytes, used_bytes, used_pct)
    Uses MemAvailable if present, otherwise MemFree+Buffers+Cached fallback.
    """
    kv = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kv[k.strip()] = v.strip()

    def kB_to_B(s):
        num = s.split()[0]
        return int(float(num)) * 1024

    total = kB_to_B(kv.get("MemTotal", "0 kB"))
    avail = kv.get("MemAvailable")
    if avail:
        used = total - kB_to_B(avail)
    else:
        free = kB_to_B(kv.get("MemFree", "0 kB"))
        buffers = kB_to_B(kv.get("Buffers", "0 kB"))
        cached = kB_to_B(kv.get("Cached", "0 kB"))
        used = total - (free + buffers + cached)

    used_pct = (used * 100.0 / total) if total > 0 else 0.0
    return total, used, used_pct

def parse_df_posix(text):
    """
    Parse `df -P -B1` output. Handles:
      Filesystem 1-blocks Used Available Capacity Mounted on
      Filesystem 1B-blocks Used Available Use%     Mounted on
    Returns: list of dicts: { mount, size, used, used_pct }
    """
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) < 2:
        return []
    results = []
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        try:
            size = int(parts[1])
            used = int(parts[2])
            pct_tok = parts[-2]
            used_pct = float(pct_tok[:-1]) if pct_tok.endswith("%") else float(pct_tok)
            mount = parts[-1]
        except Exception:
            continue
        results.append({"mount": mount, "size": size, "used": used, "used_pct": used_pct})
    return results

def read_cpu_stat_snapshot(text):
    for line in text.splitlines():
        if line.startswith("cpu "):
            parts = line.split()
            vals = [to_int(x, 0) for x in parts[1:11]]
            keys = ["user","nice","system","idle","iowait","irq","softirq","steal","guest","guest_nice"]
            return dict(zip(keys, vals))
    return None

def cpu_breakdown(s1, s2):
    if not s1 or not s2:
        return (None, None, None, None)
    def total(s):
        return sum([s[k] for k in ("user","nice","system","idle","iowait","irq","softirq","steal")])
    idle1 = s1["idle"] + s1["iowait"]
    idle2 = s2["idle"] + s2["iowait"]
    non1 = total(s1) - idle1
    non2 = total(s2) - idle2
    t1 = idle1 + non1
    t2 = idle2 + non2
    dt = max(1, t2 - t1)
    d_idle = max(0, idle2 - idle1)
    d_user = max(0, (s2["user"] + s2["nice"]) - (s1["user"] + s1["nice"]))
    d_sys  = max(0, (s2["system"] + s2["irq"] + s2["softirq"]) - (s1["system"] + s1["irq"] + s1["softirq"]))
    d_iow  = max(0, s2["iowait"] - s1["iowait"])
    idle_pct = 100.0 * d_idle / dt
    user_pct = 100.0 * d_user / dt
    sys_pct  = 100.0 * d_sys  / dt
    iow_pct  = 100.0 * d_iow  / dt
    return (user_pct, sys_pct, iow_pct, idle_pct)


def split_wide_columns(line):
    return [part.strip() for part in line.strip().split("  ") if part.strip()]


def compute_view_hash(rows, keys):
    canonical = []
    for row in rows:
        canonical.append("|".join(str(row.get(key, "")).strip() for key in keys))
    canonical.sort()
    return hashlib.sha1("\n".join(canonical).encode("utf-8")).hexdigest()[:12] if canonical else ""


def parse_replication_status(text):
    payload = json.loads((text or "").strip() or "{}")
    if not isinstance(payload, dict):
        raise ValueError("replication_status did not return a JSON object")

    def section(name):
        value = payload.get(name) or {}
        if not isinstance(value, dict):
            value = {}
        return {
            "status": str(value.get("status") or "").strip(),
            "lastSuccess": str(value.get("lastSuccess") or "").strip(),
        }

    streaming = section("streaming_replication")
    base_backup = section("base_backup")
    xlog_archive = section("xlog_archive")
    statuses = [streaming["status"], base_backup["status"], xlog_archive["status"]]
    overall = "OK" if statuses and all(str(item).lower() == "ok" for item in statuses if item != "") else "ERROR"
    return {
        "StreamingReplicationStatus": streaming["status"],
        "StreamingReplicationLastSuccess": streaming["lastSuccess"],
        "BaseBackupStatus": base_backup["status"],
        "BaseBackupLastSuccess": base_backup["lastSuccess"],
        "XlogArchiveStatus": xlog_archive["status"],
        "XlogArchiveLastSuccess": xlog_archive["lastSuccess"],
        "OverallStatus": overall,
        "RawJson": json.dumps(payload, separators=(",", ":")),
    }


def gather_replication_status(exec_text):
    text = exec_text(PORTAL_REPLICATION_STATUS_COMMAND)
    body = str(text or "").strip()
    if not body or "__PORTAL_REPLICATION_NOT_FOUND__" in body:
        raise RuntimeError("portal.sh replication_status returned no output")
    return parse_replication_status(text)


STORAGE_SNAPSHOT_RECENT_LIMIT = 10


def parse_storage_snapshot_status(text):
    snapshot_names = []
    in_snapshots = False
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "EBS Volume Snapshots" in line or "Volume Snapshots" in line:
            in_snapshots = True
            continue
        if not in_snapshots:
            continue
        if line.lower().startswith("available snapshots"):
            continue
        match = re.match(r"^\d+\.\s*(.+?)\s*$", line)
        if match:
            snapshot_names.append(match.group(1).strip())
    if not in_snapshots:
        return {
            "Status": "NotAvailable",
            "SnapshotCount": 0,
            "LatestSnapshot": "",
            "PreviousSnapshot": "",
            "RecentSnapshots": "",
            "CollectionError": "No Volume Snapshots section in portal-storage-util.sh status output",
        }
    latest = snapshot_names[-1] if snapshot_names else ""
    previous = snapshot_names[-2] if len(snapshot_names) >= 2 else ""
    recent = snapshot_names[-STORAGE_SNAPSHOT_RECENT_LIMIT:]
    return {
        "Status": "OK",
        "SnapshotCount": len(snapshot_names),
        "LatestSnapshot": latest,
        "PreviousSnapshot": previous,
        "RecentSnapshots": " | ".join(recent),
        "CollectionError": "",
    }


def gather_storage_snapshots(exec_text):
    text = exec_text(PORTAL_STORAGE_UTIL_STATUS_COMMAND)
    if "__PORTAL_STORAGE_UTIL_NOT_FOUND__" in str(text or ""):
        return {
            "Status": "ERROR",
            "SnapshotCount": 0,
            "LatestSnapshot": "",
            "PreviousSnapshot": "",
            "RecentSnapshots": "",
            "CollectionError": "portal-storage-util.sh not found or not executable",
            "RawOutput": str(text or "").strip(),
        }
    parsed = parse_storage_snapshot_status(text)
    parsed["RawOutput"] = str(text or "").strip()
    return parsed


def host_has_replication_role(exec_text):
    cmd = r"""
if [ -f /etc/ctera/.server_roles ]; then
  cat /etc/ctera/.server_roles 2>/dev/null
else
  echo ''
fi
"""
    text = str(exec_text(cmd) or "").strip().lower()
    return "replication" in text


def read_server_roles_text(exec_text):
    cmd = r"""
if [ -f /etc/ctera/.server_roles ]; then
  cat /etc/ctera/.server_roles 2>/dev/null
else
  echo ''
fi
"""
    return str(exec_text(cmd) or "").strip()


def _role_name_includes_application(role_fragment):
    frag = str(role_fragment or "").strip().lower()
    if not frag:
        return False
    words = re.sub(r"[^a-z0-9]+", " ", frag).split()
    if "application" in words:
        return True
    compact = re.sub(r"[^a-z0-9]+", "", frag)
    return compact in {"application", "applicationserver", "applicationserver", "appserver", "app"}


def parse_server_roles_list(roles_text):
    text = str(roles_text or "").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(item).strip() for item in parsed if str(item).strip()]
        except json.JSONDecodeError:
            pass
    parts = []
    for segment in re.split(r"[,;]+", text):
        segment = segment.strip()
        if segment:
            parts.append(segment)
    return parts


def server_roles_include_application(roles_text):
    roles = parse_server_roles_list(roles_text)
    if roles:
        return any(_role_name_includes_application(item) for item in roles)
    text = str(roles_text or "").strip()
    if not text:
        return False
    return _role_name_includes_application(text)


def portal_manage_indicates_not_application_server(status_text):
    for line in str(status_text or "").splitlines():
        lower = line.lower()
        if "ctera portal:" in lower and "not application server" in lower:
            return True
    return False


def portal_manage_indicates_application_server(status_text):
    for line in str(status_text or "").splitlines():
        lower = line.lower()
        if "ctera portal:" not in lower:
            continue
        if "not application server" in lower:
            return False
        return True
    return False


def portal_reported_started(status_text):
    for line in str(status_text or "").splitlines():
        lower = line.lower()
        if "ctera portal" not in lower:
            continue
        if "not application server" in lower:
            return False
        if re.search(r"\bstarted\b", lower):
            return True
        if re.search(r"\b(stopped|failed|not running)\b", lower):
            return False
    return False


def portal_ctera_portal_fail_detail(status_text):
    for line in str(status_text or "").splitlines():
        lower = line.lower()
        if "ctera portal" not in lower or "not application server" in lower:
            continue
        if re.search(r"\bstarted\b", lower):
            return None
        trimmed = line.strip()
        if re.search(r"\b(not running|stopped|failed)\b", lower):
            return trimmed or "CTERA Portal not running"
        return trimmed or "CTERA Portal not started"
    return "CTERA Portal not started"


def server_is_application_host(roles_text, status_text):
    roles = parse_server_roles_list(roles_text)
    if roles:
        return server_roles_include_application(roles_text)
    return portal_manage_indicates_application_server(status_text)


def parse_nomad_nodes(text):
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return []
    rows = []
    for line in lines[1:]:
        parts = split_wide_columns(line)
        if len(parts) < 9:
            continue
        rows.append({
            "NodeID": parts[0],
            "NodePool": parts[1],
            "DC": parts[2],
            "Name": parts[3],
            "Class": parts[4],
            "Address": parts[5],
            "Version": parts[6],
            "Drain": parts[7],
            "Eligibility": parts[8],
            "Status": parts[9] if len(parts) > 9 else "",
        })
    return rows


def parse_consul_members(text):
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return []
    rows = []
    for line in lines[1:]:
        parts = split_wide_columns(line)
        if len(parts) < 8:
            continue
        rows.append({
            "Node": parts[0],
            "Address": parts[1],
            "Status": parts[2],
            "Type": parts[3],
            "Build": parts[4],
            "Protocol": parts[5],
            "DC": parts[6],
            "Partition": parts[7],
            "Segment": parts[8] if len(parts) > 8 else "",
        })
    return rows


def parse_docker_ps(text):
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        while len(parts) < 4:
            parts.append("")
        rows.append({
            "ContainerID": parts[0].strip(),
            "ContainerName": parts[1].strip(),
            "Image": parts[2].strip(),
            "StatusText": parts[3].strip(),
        })
    return rows


def parse_docker_inspect_line(line):
    payload = json.loads((line or "").strip() or "{}")
    state = payload.get("State") or {}
    health = state.get("Health") or {}
    host_config = payload.get("HostConfig") or {}
    restart_policy = host_config.get("RestartPolicy") or {}
    return {
        "ContainerID": str(payload.get("Id") or "").strip(),
        "InspectName": str(payload.get("Name") or "").strip().lstrip("/"),
        "State": str(state.get("Status") or "").strip(),
        "Health": str(health.get("Status") or "").strip(),
        "RestartCount": to_int(payload.get("RestartCount"), 0) or 0,
        "RestartPolicy": str(restart_policy.get("Name") or "").strip(),
        "StartedAt": str(state.get("StartedAt") or "").strip(),
        "FinishedAt": str(state.get("FinishedAt") or "").strip(),
    }


def load_previous_docker_counts(path):
    previous = {}
    if not path or not os.path.exists(path):
        return previous
    try:
        with open(path, "r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                key = (
                    str(row.get("SourceHost", "")).strip(),
                    str(row.get("ContainerName", "")).strip(),
                )
                previous[key] = to_int(row.get("RestartCount"), 0) or 0
    except Exception:
        return {}
    return previous


def gather_docker_rows(meta, exec_fn, previous_counts):
    docker_rows = []
    host_uptime = to_int(meta.get("HostUptimeSeconds"), 0) or 0
    recently_booted = host_uptime > 0 and host_uptime < 600
    try:
        ps_text = exec_fn(
            "if command -v docker >/dev/null 2>&1; then docker ps -a --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}'; else echo '__DOCKER_NOT_INSTALLED__'; fi"
        )
        if "__DOCKER_NOT_INSTALLED__" in ps_text:
            raise RuntimeError("docker command not installed")
        containers = parse_docker_ps(ps_text)
        for container in containers:
            inspect_cmd = (
                "docker inspect --format "
                "'{{json .}}' "
                + shlex.quote(container["ContainerID"])
            )
            inspect_text = exec_fn(inspect_cmd).strip()
            inspect_data = parse_docker_inspect_line(inspect_text)
            container_name = container["ContainerName"] or inspect_data["InspectName"]
            container_key = (meta["Host"], container_name)
            has_baseline = container_key in previous_counts
            prev_restart_count = previous_counts.get(container_key, 0)
            restart_count = inspect_data["RestartCount"]
            restart_delta = max(0, restart_count - prev_restart_count) if has_baseline else 0
            docker_rows.append({
                "SourceName": meta["Name"],
                "SourceHost": meta["Host"],
                "SourceUID": meta["UID"],
                "HostUptimeSeconds": host_uptime,
                "RecentlyBooted": "True" if recently_booted else "False",
                "GraceState": "Host reboot grace" if recently_booted else "",
                "ContainerID": inspect_data["ContainerID"] or container["ContainerID"],
                "ContainerName": container_name,
                "Image": container["Image"],
                "State": inspect_data["State"],
                "Health": inspect_data["Health"],
                "RestartCount": restart_count,
                "RestartDelta": restart_delta,
                "RestartPolicy": inspect_data["RestartPolicy"],
                "StartedAt": inspect_data["StartedAt"],
                "FinishedAt": inspect_data["FinishedAt"],
                "StatusText": container["StatusText"],
                "CollectionError": "",
            })
    except Exception as exc:
        docker_rows.append({
            "SourceName": meta["Name"],
            "SourceHost": meta["Host"],
            "SourceUID": meta["UID"],
            "HostUptimeSeconds": host_uptime,
            "RecentlyBooted": "True" if recently_booted else "False",
            "GraceState": "Host reboot grace" if recently_booted else "",
            "ContainerID": "",
            "ContainerName": "",
            "Image": "",
            "State": "ERROR",
            "Health": "",
            "RestartCount": "",
            "RestartDelta": "",
            "RestartPolicy": "",
            "StartedAt": "",
            "FinishedAt": "",
            "StatusText": "",
            "CollectionError": str(exc),
        })
    return docker_rows


# ---------------------------
# Metric gatherer over SSH
# ---------------------------

def count_server_data_nics(exec_text):
    """Count eth/ens-style data NICs (Kevin summary: [1 NIC] vs [2 NICs])."""
    try:
        raw = exec_text(
            r"ls -1 /sys/class/net 2>/dev/null | grep -E '^(eth[0-9]+|ens[0-9]+|enp[0-9]+s[0-9]+|eno[0-9]+)$' | wc -l"
        ).strip()
        return max(0, to_int(raw, 0) or 0)
    except Exception:
        return 0


def gather_metrics(client, exec_text=None):
    if exec_text is None:
        exec_text = lambda cmd: ssh_exec_text(client, cmd)

    # uptime
    up = exec_text("cut -d' ' -f1 /proc/uptime || echo 0").strip()
    uptime_seconds = to_int(up, 0)

    # load averages
    load_text = exec_text("cat /proc/loadavg || echo ''")
    l1 = l5 = l15 = 0.0
    try:
        a, b, c = load_text.split()[:3]
        l1, l5, l15 = to_float(a, 0.0), to_float(b, 0.0), to_float(c, 0.0)
    except Exception:
        pass

    # memory
    mem_total = mem_used = 0
    mem_used_pct = 0.0
    mi = exec_text("cat /proc/meminfo || echo ''")
    try:
        mem_total, mem_used, mem_used_pct = parse_meminfo(mi)
    except Exception:
        pass

    # filesystem candidates
    df_cmd = r"""
candidates="/ /usr/local/lib/ctera /usr/local/lib/data /usr/local/lib/db_archive /usr/local/lib/data_archive"
list=""
for p in $candidates; do [ -e "$p" ] && list="$list $p"; done
[ -n "$list" ] && df -P -B1 $list
"""
    mounts = parse_df_posix(exec_text(df_cmd))
    disk = {
        "root":  {"total": None, "used": None, "pct": None},
        "ctera": {"total": None, "used": None, "pct": None},
        "dbarch":{"total": None, "used": None, "pct": None},
    }
    CTERA_MOUNTS   = {"/usr/local/lib/ctera", "/usr/local/lib/data"}
    DBARCH_MOUNTS  = {"/usr/local/lib/db_archive", "/usr/local/lib/data_archive"}

    for m in mounts:
        rec = {"total": m["size"], "used": m["used"], "pct": m["used_pct"]}
        if m["mount"] == "/":
            disk["root"]  = rec
        elif m["mount"] in CTERA_MOUNTS:
            disk["ctera"] = rec
        elif m["mount"] in DBARCH_MOUNTS:
            disk["dbarch"] = rec

    # cpu breakdown (0.5s window)
    stat1 = read_cpu_stat_snapshot(exec_text("cat /proc/stat"))
    time.sleep(0.5)
    stat2 = read_cpu_stat_snapshot(exec_text("cat /proc/stat"))
    user_pct, sys_pct, iow_pct, idle_pct = cpu_breakdown(stat1, stat2)
    nic_count = count_server_data_nics(exec_text)

    return {
        "UptimeSeconds": uptime_seconds,
        "NicCount": nic_count,
        "Load1": l1, "Load5": l5, "Load15": l15,
        "MemTotalBytes": mem_total, "MemUsedBytes": mem_used, "MemUsedPct": mem_used_pct,
        "DiskRootTotalBytes": disk["root"]["total"], "DiskRootUsedBytes": disk["root"]["used"], "DiskRootUsedPct": disk["root"]["pct"],
        "DiskCteraTotalBytes": disk["ctera"]["total"], "DiskCteraUsedBytes": disk["ctera"]["used"], "DiskCteraUsedPct": disk["ctera"]["pct"],
        "DiskDbArchiveTotalBytes": disk["dbarch"]["total"], "DiskDbArchiveUsedBytes": disk["dbarch"]["used"], "DiskDbArchiveUsedPct": disk["dbarch"]["pct"],
        "CPUUserPct": user_pct, "CPUSystemPct": sys_pct, "CPUIOWaitPct": iow_pct, "CPUIDLEPct": idle_pct
    }


def parse_portal_manage_versions(text):
    image_version = ""
    service_version = ""
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        match = re.search(
            r"Image version\s+([^\s|]+)\s*\|\s*Service version\s+([^\s|]+)",
            line,
            re.IGNORECASE,
        )
        if match:
            return str(match.group(1) or "").strip(), str(match.group(2) or "").strip()
        match = re.search(r"^Image version\s+(\S+)\s*$", line, re.IGNORECASE)
        if match and not image_version:
            image_version = str(match.group(1) or "").strip()
    return image_version, service_version


def collect_portal_build_versions(exec_fn):
    version_text = exec_fn(PORTAL_MANAGE_STATUS_COMMAND)
    if "__PORTAL_MANAGE_NOT_FOUND__" in str(version_text or ""):
        raise RuntimeError("portal-manage/portal status returned no output")
    image_version, service_version = parse_portal_manage_versions(version_text)
    if image_version or service_version:
        return image_version, service_version
    raise RuntimeError("portal-manage/portal status returned no parsable version line")


PORTAL_MANAGE_STATUS_COMMAND = """
export PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
for candidate in \
  portal-manage.sh \
  /usr/local/bin/portal-manage.sh \
  /usr/bin/portal-manage.sh \
  /opt/ctera/bin/portal-manage.sh \
  portal.sh \
  /usr/local/bin/portal.sh \
  /usr/bin/portal.sh \
  /opt/ctera/bin/portal.sh
do
  resolved=""
  if command -v "$candidate" >/dev/null 2>&1; then
    resolved="$(command -v "$candidate")"
  elif [ -x "$candidate" ]; then
    resolved="$candidate"
  fi
  if [ -n "$resolved" ]; then
    "$resolved" status 2>&1
    exit 0
  fi
done
if [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then
  for candidate in \
    /usr/local/bin/portal-manage.sh \
    portal-manage.sh \
    /usr/bin/portal-manage.sh \
    /opt/ctera/bin/portal-manage.sh
  do
    if sudo -n test -x "$candidate" 2>/dev/null; then
      sudo -n "$candidate" status 2>&1
      exit 0
    fi
  done
fi
echo "__PORTAL_MANAGE_NOT_FOUND__"
""".strip()

PORTAL_STORAGE_UTIL_STATUS_COMMAND = """
export PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
for candidate in \
  portal-storage-util.sh \
  /usr/local/bin/portal-storage-util.sh \
  /usr/bin/portal-storage-util.sh \
  /opt/ctera/bin/portal-storage-util.sh
do
  resolved=""
  if command -v "$candidate" >/dev/null 2>&1; then
    resolved="$(command -v "$candidate")"
  elif [ -x "$candidate" ]; then
    resolved="$candidate"
  fi
  if [ -n "$resolved" ]; then
    "$resolved" status 2>&1
    exit 0
  fi
done
if [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then
  for candidate in \
    /usr/local/bin/portal-storage-util.sh \
    portal-storage-util.sh \
    /usr/bin/portal-storage-util.sh \
    /opt/ctera/bin/portal-storage-util.sh
  do
    if sudo -n test -x "$candidate" 2>/dev/null; then
      sudo -n "$candidate" status 2>&1
      exit 0
    fi
  done
fi
echo "__PORTAL_STORAGE_UTIL_NOT_FOUND__"
""".strip()

PORTAL_REPLICATION_STATUS_COMMAND = """
export PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ran=0
for candidate in \
  portal.sh \
  /usr/local/bin/portal.sh \
  /usr/bin/portal.sh \
  /opt/ctera/bin/portal.sh
do
  resolved=""
  if command -v "$candidate" >/dev/null 2>&1; then
    resolved="$(command -v "$candidate")"
  elif [ -x "$candidate" ]; then
    resolved="$candidate"
  fi
  if [ -n "$resolved" ]; then
    "$resolved" replication_status 2>&1
    ran=1
    break
  fi
done
if [ "$ran" = 0 ] && [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then
  for candidate in \
    /usr/local/bin/portal.sh \
    portal.sh \
    /usr/bin/portal.sh \
    /opt/ctera/bin/portal.sh
  do
    if sudo -n test -x "$candidate" 2>/dev/null; then
      sudo -n "$candidate" replication_status 2>&1
      ran=1
      break
    fi
  done
fi
if [ "$ran" = 0 ]; then
  echo "__PORTAL_REPLICATION_NOT_FOUND__"
fi
""".strip()

INFRA_CSV_HEADERS = [
    "CheckType",
    "TargetName",
    "TargetHost",
    "ServerRoles",
    "Result",
    "Detail",
    "CheckedAtUTC",
]

def _infra_server_roles_label(roles_text, main_db=False, roles_read_ok=False):
    roles = parse_server_roles_list(roles_text)
    if roles:
        return ", ".join(roles)
    if roles_read_ok and main_db:
        return "main_db (portal catalog; .server_roles empty)"
    return ""

INFRA_RESULT_NOT_APPLICATION = "Not application server"


def _infra_utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _infra_write_rows(path, rows):
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=INFRA_CSV_HEADERS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _infra_tunnel_failure_rows(maindb_host, maindb_label, error_message):
    ts = _infra_utc_now()
    msg = str(error_message or "MainDB SSH tunnel setup failed").strip()
    base = {
        "TargetName": maindb_label or "MainDB",
        "TargetHost": maindb_host or "",
        "CheckedAtUTC": ts,
    }
    return [
        {**base, "CheckType": "postgres", "Result": "FAIL", "Detail": msg},
        {**base, "CheckType": "server_ssh", "Result": "FAIL", "Detail": msg},
        {**base, "CheckType": "portal_manage", "Result": "FAIL", "Detail": msg},
    ]


def _infra_collection_failure_rows(maindb_host, maindb_label, error_message):
    return _infra_tunnel_failure_rows(maindb_host, maindb_label, error_message)


def _line_looks_running(line):
    lower = str(line or "").lower()
    if not lower.strip():
        return False
    if re.search(r"\b(stopped|failed|inactive|dead|not running)\b", lower):
        return False
    return bool(re.search(r"\brunning\b|\bactive\b|\bstarted\b", lower))


def _portal_manage_database_running(status_text):
    for line in str(status_text or "").splitlines():
        lower = line.lower()
        if re.search(r"\b(postgres|postgresql)\b", lower) and _line_looks_running(line):
            return True
        if "database service" in lower and _line_looks_running(line):
            return True
    return False


def assess_portal_manage_for_server(roles_text, status_text, main_db=False, *, catalog_postgres_ok=False):
    body = str(status_text or "")
    roles = parse_server_roles_list(roles_text)
    has_roles = bool(roles)
    has_application_role = server_roles_include_application(roles_text) if has_roles else False

    if has_roles and not has_application_role:
        return INFRA_RESULT_NOT_APPLICATION, f"Roles: {', '.join(roles)}"

    if body.strip() == "__PORTAL_MANAGE_NOT_FOUND__":
        if has_application_role:
            return "FAIL", "portal-manage.sh not found on application server"
        return "FAIL", "portal-manage.sh not found (server role unknown or missing)"

    if portal_manage_indicates_not_application_server(body):
        return INFRA_RESULT_NOT_APPLICATION, "CTERA Portal: Not application server"

    is_app = has_application_role or portal_manage_indicates_application_server(body)
    if not is_app:
        if has_roles:
            return INFRA_RESULT_NOT_APPLICATION, f"Roles: {', '.join(roles)}"
        return "FAIL", "Unable to verify server role (no application in .server_roles and no CTERA Portal status)"

    if not body.strip():
        return "FAIL", "empty portal-manage status on application server"

    if not portal_reported_started(body):
        problem = portal_ctera_portal_fail_detail(body) or "CTERA Portal not started"
        return "FAIL", f"Application server — {problem}"

    if main_db:
        if not _portal_manage_database_running(body):
            # Catalog SELECT 1 is authoritative on MainDB; portal-manage often reports local Database
            # Service stopped/not running on RDS, external Postgres, or split-role layouts.
            if catalog_postgres_ok and portal_reported_started(body):
                image, service = parse_portal_manage_versions(body)
                note = "catalog Postgres OK (portal-manage local Database Service ignored)"
                if image or service:
                    return "OK", f"CTERA Portal started | {note} | Image {image} | Service {service}"
                return "OK", f"CTERA Portal started | {note}"
            return "FAIL", "MainDB: database service not reported running in portal-manage status"

    image, service = parse_portal_manage_versions(body)
    if image or service:
        return "OK", f"CTERA Portal started | Image {image} | Service {service}"
    return "OK", "CTERA Portal started"


def build_server_exec_fn(jump_client, args, server):
    host = server.get("default_ipaddr") or server.get("public_ipaddr")
    if not host:
        return None
    jump_run_as = _jump_run_as_on_jump_host(args.jump_run_as_user, args.via_main_db_host)

    if jump_client and args.via_main_db_host and not server.get("main_db"):
        return lambda cmd, h=host: target_exec_text_via_main_db(
            jump_client,
            args.via_main_db_host,
            args.via_main_db_user or args.user,
            h,
            args.user,
            cmd,
            target_sudo=args.sudo,
            jump_run_as_user=jump_run_as,
            timeout=args.ssh_timeout,
            main_db_port=args.via_main_db_port,
        )
    if jump_client and args.via_main_db_host and server.get("main_db"):
        return lambda cmd: main_db_exec_text_via_jump(
            jump_client,
            args.via_main_db_host,
            args.via_main_db_user or args.user,
            cmd,
            target_sudo=args.sudo,
            jump_run_as_user=jump_run_as,
            timeout=args.ssh_timeout,
            main_db_port=args.via_main_db_port,
        )
    if jump_client and not server.get("main_db"):
        return lambda cmd, h=host: jump_exec_text(
            jump_client,
            h,
            args.user,
            cmd,
            target_sudo=args.sudo,
            jump_run_as_user=jump_run_as,
            timeout=args.ssh_timeout,
        )
    if jump_client and server.get("main_db"):
        sudo_app = _hop_target_sudo(
            args.sudo, jump_run_as_user=jump_run_as, target_user=args.user
        )
        return lambda cmd, h=host: jump_exec_text(
            jump_client,
            h,
            args.user,
            cmd,
            target_sudo=sudo_app,
            jump_run_as_user=jump_run_as,
            timeout=args.ssh_timeout,
        )
    return None


def build_portal_manage_exec_fn(jump_client, args, server):
    """portal-manage must run on the node as SERVER_METRICS_TARGET_USER (ctera), not via the
    catalog main_db shortcut (AWS jump/ec2-user on the catalog host misses portal-manage)."""
    host = server.get("default_ipaddr") or server.get("public_ipaddr")
    if not host or not jump_client:
        return None
    jump_run_as = _jump_run_as_on_jump_host(args.jump_run_as_user, args.via_main_db_host)
    sudo_app = _hop_target_sudo(
        args.sudo, jump_run_as_user=jump_run_as, target_user=args.user
    )
    if args.via_main_db_host:
        return lambda cmd, h=host: target_exec_text_via_main_db(
            jump_client,
            args.via_main_db_host,
            args.via_main_db_user or args.user,
            h,
            args.user,
            cmd,
            target_sudo=sudo_app,
            jump_run_as_user=jump_run_as,
            timeout=args.ssh_timeout,
            main_db_port=args.via_main_db_port,
        )
    return lambda cmd, h=host: jump_exec_text(
        jump_client,
        h,
        args.user,
        cmd,
        target_sudo=sudo_app,
        jump_run_as_user=jump_run_as,
        timeout=args.ssh_timeout,
    )


def collect_infrastructure_probes(args):
    out_path = str(args.infra_out or "").strip()
    if not out_path:
        raise ValueError("--infra-out path is required")

    tunnel_error = str(getattr(args, "tunnel_error", "") or "").strip()
    maindb_label = str(getattr(args, "infra_maindb_label", "") or args.via_main_db_host or args.pg_host or "MainDB")
    maindb_host = str(getattr(args, "infra_maindb_host", "") or args.via_main_db_host or "")

    if tunnel_error:
        _infra_write_rows(out_path, _infra_tunnel_failure_rows(maindb_host, maindb_label, tunnel_error))
        print(f"Wrote tunnel-failure infrastructure probes to {out_path}", flush=True)
        return

    rows = []
    jump_client = None
    try:
        if not args.pg_password:
            raise ValueError("Postgres password required (--pg-password or PGPASSWORD)")

        conn = psycopg2.connect(
            host=args.pg_host,
            port=args.pg_port,
            dbname=args.pg_db,
            user=args.pg_user,
            password=args.pg_password,
            sslmode=args.pg_sslmode,
        )
        servers = fetch_servers(conn, only_connected=True)
        conn.close()

        pkey = load_pkey(args.key, args.passphrase) if args.key else None
        jump_client = connect_jump_ssh(args)

        ts = _infra_utc_now()
        rows = []

        try:
            pg_conn = psycopg2.connect(
                host=args.pg_host,
                port=args.pg_port,
                dbname=args.pg_db,
                user=args.pg_user,
                password=args.pg_password,
                sslmode=args.pg_sslmode,
                connect_timeout=max(1, int(args.ssh_timeout)),
            )
            try:
                with pg_conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
                pg_result, pg_detail = "OK", "SELECT 1 succeeded"
            finally:
                pg_conn.close()
        except Exception as exc:
            pg_result, pg_detail = "FAIL", str(exc)

        rows.append({
            "CheckType": "postgres",
            "TargetName": maindb_label,
            "TargetHost": maindb_host,
            "Result": pg_result,
            "Detail": pg_detail,
            "CheckedAtUTC": ts,
        })

        ssh_ok = ssh_fail = pm_ok = pm_fail = clock_ok = clock_warn = clock_fail = 0
        for server in servers:
            name = str(server.get("name") or "").strip() or str(server.get("uid") or "server")
            host = str(server.get("default_ipaddr") or server.get("public_ipaddr") or "").strip()
            main_db = bool(server.get("main_db"))
            exec_fn = build_server_exec_fn(jump_client, args, server)

            if not exec_fn:
                rows.append({
                    "CheckType": "server_ssh",
                    "TargetName": name,
                    "TargetHost": host,
                    "Result": "SKIP",
                    "Detail": "No SSH path configured for this server",
                    "CheckedAtUTC": ts,
                })
                rows.append({
                    "CheckType": "portal_manage",
                    "TargetName": name,
                    "TargetHost": host,
                    "Result": INFRA_RESULT_NOT_APPLICATION,
                    "Detail": "No SSH path configured for this server",
                    "CheckedAtUTC": ts,
                })
                continue

            ssh_reachable = False
            try:
                out = exec_fn("echo infra-ssh-ok")
                if "infra-ssh-ok" in out:
                    rows.append({
                        "CheckType": "server_ssh",
                        "TargetName": name,
                        "TargetHost": host,
                        "ServerRoles": "",
                        "Result": "OK",
                        "Detail": "SSH reachable",
                        "CheckedAtUTC": ts,
                    })
                    ssh_ok += 1
                    ssh_reachable = True
                else:
                    raise RuntimeError(f"unexpected echo: {out[:200]}")
            except Exception as exc:
                rows.append({
                    "CheckType": "server_ssh",
                    "TargetName": name,
                    "TargetHost": host,
                    "ServerRoles": "",
                    "Result": "FAIL",
                    "Detail": str(exc),
                    "CheckedAtUTC": ts,
                })
                ssh_fail += 1

            if not ssh_reachable:
                rows.append({
                    "CheckType": "portal_manage",
                    "TargetName": name,
                    "TargetHost": host,
                    "ServerRoles": "",
                    "Result": INFRA_RESULT_NOT_APPLICATION,
                    "Detail": "SSH unreachable; portal-manage not checked",
                    "CheckedAtUTC": ts,
                })
                continue

            roles_text = ""
            roles_read_ok = False
            try:
                roles_text = read_server_roles_text(exec_fn)
                roles_read_ok = True
            except Exception:
                roles_text = ""
            roles_label = _infra_server_roles_label(roles_text, main_db=main_db, roles_read_ok=roles_read_ok)
            rows[-1]["ServerRoles"] = roles_label

            ref_epoch = utc_epoch_now()
            try:
                clock_result, clock_detail = assess_clock_skew(exec_fn, ref_epoch_utc=ref_epoch)
            except Exception as exc:
                clock_result, clock_detail = "FAIL", str(exc)
            rows.append({
                "CheckType": "clock_skew",
                "TargetName": name,
                "TargetHost": host,
                "ServerRoles": roles_label,
                "Result": clock_result,
                "Detail": clock_detail,
                "CheckedAtUTC": ts,
            })
            if clock_result == "OK":
                clock_ok += 1
            elif clock_result == "WARN":
                clock_warn += 1
            elif clock_result == "FAIL":
                clock_fail += 1

            try:
                pm_exec_fn = build_portal_manage_exec_fn(jump_client, args, server) or exec_fn
                text = pm_exec_fn(PORTAL_MANAGE_STATUS_COMMAND)
                result, detail = assess_portal_manage_for_server(
                    roles_text,
                    text,
                    main_db=main_db,
                    catalog_postgres_ok=(main_db and pg_result == "OK"),
                )
            except Exception as exc:
                if server_roles_include_application(roles_text):
                    result, detail = "FAIL", str(exc)
                elif parse_server_roles_list(roles_text):
                    result, detail = INFRA_RESULT_NOT_APPLICATION, f"Roles: {', '.join(parse_server_roles_list(roles_text))}"
                else:
                    result, detail = "FAIL", str(exc)
            rows.append({
                "CheckType": "portal_manage",
                "TargetName": name,
                "TargetHost": host,
                "ServerRoles": roles_label,
                "Result": result,
                "Detail": detail,
                "CheckedAtUTC": ts,
            })
            if result == "OK":
                pm_ok += 1
            elif result == "FAIL":
                pm_fail += 1

        print(
            f"Wrote infrastructure probes to {out_path} "
            f"(postgres={pg_result}, servers_ssh ok={ssh_ok} fail={ssh_fail}, "
            f"clock_skew ok={clock_ok} warn={clock_warn} fail={clock_fail}, "
            f"portal_manage ok={pm_ok} fail={pm_fail})",
            flush=True,
        )
    except Exception as exc:
        jump_hint = ""
        if getattr(args, "jump_host", None):
            jump_hint = f" (jump {args.jump_host}:{getattr(args, 'jump_port', '')} as {args.jump_user or args.user})"
        rows = _infra_collection_failure_rows(maindb_host, maindb_label, f"{exc}{jump_hint}")
        print(f"Wrote infrastructure probe failure rows to {out_path}: {exc}", flush=True)
    finally:
        _infra_write_rows(out_path, rows)
        if jump_client:
            try:
                jump_client.close()
            except Exception:
                pass


# ---------------------------
# Postgres fetch (with Name join)
# ---------------------------

def fetch_servers(pg_conn, only_connected=False):
    q = """
    SELECT
        s.uid,
        bo.name            AS name,
        s.connected,
        s.default_ipaddr,
        s.public_ipaddr,
        s.main_db,
        s.running_version
    FROM servers s
    JOIN base_objects bo ON bo.uid = s.uid
    {where}
    ORDER BY s.uid
    """.format(where="WHERE s.connected = TRUE" if only_connected else "")
    with pg_conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(q)
        return [dict(r) for r in cur.fetchall()]


def connect_ssh(host, user, port=22, pkey=None, password=None, timeout=10):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        host, port=port, username=user,
        pkey=pkey,
        password=(None if pkey else password),
        allow_agent=False, look_for_keys=False,
        timeout=timeout,
        banner_timeout=timeout,
        auth_timeout=timeout,
        channel_timeout=timeout,
    )
    return client


def as_root_command(cmd, use_sudo=False):
    """Remote command wrapper (non-login; safe on CTERA portal nodes)."""
    return as_remote_command(cmd, use_sudo=use_sudo)


def as_remote_command(cmd, use_sudo=False):
    """Non-login shell on hop targets (avoids /etc/profile.d/ctera.sh on portal nodes)."""
    quoted = shlex.quote(cmd)
    inner = f"bash --noprofile --norc -c {quoted}"
    if use_sudo:
        return f'if [ "$(id -u)" -eq 0 ]; then {inner}; else sudo -n {inner}; fi'
    return inner


def _hop_target_sudo(use_sudo, *, jump_run_as_user=None, target_user=None):
    if not use_sudo:
        return False
  # App-node metrics: already SSH as ctera; sudo -n on the node often fails and breaks collects.
    if jump_run_as_user and target_user and str(jump_run_as_user).strip() == str(target_user).strip():
        return False
    return True


def _jump_run_as_on_jump_host(jump_run_as_user, via_main_db_host):
    # jump_run_as_user (usually ctera) applies on the jump SSH session. Bastion hops already
    # authenticate as the jump user and ssh onward as via_main_db_user; ctera is on MainDB/nodes.
    if via_main_db_host:
        return None
    return jump_run_as_user


def jump_exec_text(jump_client, host, target_user, cmd, *, target_sudo=False, jump_run_as_user=None, timeout=20):
    inner = as_remote_command(
        cmd,
        use_sudo=_hop_target_sudo(
            target_sudo, jump_run_as_user=jump_run_as_user, target_user=target_user
        ),
    )
    ssh_parts = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", f"ConnectTimeout={timeout}",
        f"{target_user}@{host}",
        inner,
    ]
    ssh_cmd = " ".join(shlex.quote(part) for part in ssh_parts)
    if jump_run_as_user:
        ssh_cmd = f"sudo -n -u {shlex.quote(jump_run_as_user)} {ssh_cmd}"
    return ssh_exec_text(jump_client, ssh_cmd, timeout=timeout + 10)


def main_db_exec_text_via_jump(jump_client, main_db_host, main_db_user, cmd, *, target_sudo=False, jump_run_as_user=None, timeout=20, main_db_port=22):
    inner = as_root_command(cmd, use_sudo=target_sudo)
    ssh_parts = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", f"ConnectTimeout={timeout}",
        "-p", str(main_db_port),
        f"{main_db_user}@{main_db_host}",
        inner,
    ]
    ssh_cmd = " ".join(shlex.quote(part) for part in ssh_parts)
    if jump_run_as_user:
        ssh_cmd = f"sudo -n -u {shlex.quote(jump_run_as_user)} {ssh_cmd}"
    return ssh_exec_text(jump_client, ssh_cmd, timeout=timeout + 10)


def target_exec_text_via_main_db(jump_client, main_db_host, main_db_user, target_host, target_user, cmd, *, target_sudo=False, jump_run_as_user=None, timeout=20, main_db_port=22):
    target_inner = as_remote_command(cmd, use_sudo=target_sudo)
    target_ssh_parts = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", f"ConnectTimeout={timeout}",
        f"{target_user}@{target_host}",
        target_inner,
    ]
    target_ssh_cmd = " ".join(shlex.quote(part) for part in target_ssh_parts)
    return main_db_exec_text_via_jump(
        jump_client,
        main_db_host,
        main_db_user,
        target_ssh_cmd,
        target_sudo=False,
        jump_run_as_user=jump_run_as_user,
        timeout=timeout,
        main_db_port=main_db_port,
    )


# ---------------------------
# Main
# ---------------------------

def main():
    ap = argparse.ArgumentParser(description="Collect Linux metrics over SSH for servers listed in Postgres 'servers' (joined with base_objects for Name).")
    ap.add_argument("--pg-host", required=True)
    ap.add_argument("--pg-port", type=int, default=5432)
    ap.add_argument("--pg-db", default="postgres")
    ap.add_argument("--pg-user", required=True)
    ap.add_argument("--pg-password", default=os.environ.get("PGPASSWORD") or None)
    ap.add_argument("--pg-sslmode", choices=["disable","allow","prefer","require","verify-ca","verify-full"], default="disable")

    ap.add_argument("--only-connected", action="store_true", help="Only collect from rows where servers.connected = true")

    ap.add_argument("--user", default="root", help="SSH username")
    ap.add_argument("--password", default=None, help="SSH password (omit if using key)")
    ap.add_argument("--key", default=None, help="Path to SSH private key (ed25519/rsa/ecdsa)")
    ap.add_argument("--passphrase", default=None, help="Passphrase for private key (if any)")
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--ssh-timeout", type=int, default=10)
    ap.add_argument("--sudo", action="store_true", help="Use sudo -n for metric commands on target servers")
    ap.add_argument("--jump-host", default=None, help="SSH jump host, usually MainDB")
    ap.add_argument("--jump-port", type=int, default=22, help="SSH port for the jump host (default: 22)")
    ap.add_argument("--jump-user", default=None, help="SSH username for the jump host")
    ap.add_argument("--jump-key", default=None, help="SSH private key for the jump host")
    ap.add_argument("--jump-password", default=None, help="SSH password for the jump host when no jump private key is set")
    ap.add_argument("--jump-passphrase", default=None, help="Passphrase for the jump host private key")
    ap.add_argument("--jump-run-as-user", default=None, help="Run onward ssh from jump host as this local user, usually ctera")
    ap.add_argument("--via-main-db-host", default=None, help="When jump-host access to MainDB is already configured, SSH onward to this MainDB host from the jump host")
    ap.add_argument("--via-main-db-port", type=int, default=22, help="SSH port to use when the jump host connects onward to MainDB")
    ap.add_argument("--via-main-db-user", default=None, help="SSH username to use from the jump host when connecting onward to MainDB")
    ap.add_argument("--out", default=None, help="Output CSV path for server metrics")
    ap.add_argument("--infra-out", default=None, help="Write infrastructure probe CSV to this path and exit")
    ap.add_argument("--tunnel-error", default="", help="Infrastructure: write FAIL rows when MainDB tunnel setup failed")
    ap.add_argument("--infra-maindb-label", default="", help="Infrastructure: display name for MainDB/postgres row")
    ap.add_argument("--infra-maindb-host", default="", help="Infrastructure: MainDB host/IP for reporting")
    ap.add_argument("--nomad-out", default=None, help="Optional CSV output path for Nomad node status snapshots")
    ap.add_argument("--consul-out", default=None, help="Optional CSV output path for Consul member snapshots")
    ap.add_argument("--docker-out", default=None, help="Optional CSV output path for Docker container snapshots")
    ap.add_argument("--replication-out", default=None, help="Optional CSV output path for portal replication status snapshots")
    ap.add_argument("--snapshots-out", default=None, help="Optional CSV output path for portal storage snapshot status")

    args = ap.parse_args()
    if not args.pg_password:
        args.pg_password = os.environ.get("PGPASSWORD") or ""
    if args.infra_out:
        collect_infrastructure_probes(args)
        return
    if not args.out:
        ap.error("--out is required unless --infra-out is set")

    # Connect to Postgres
    conn = psycopg2.connect(
        host=args.pg_host, port=args.pg_port, dbname=args.pg_db,
        user=args.pg_user, password=args.pg_password,
        sslmode=args.pg_sslmode
    )

    servers = fetch_servers(conn, only_connected=args.only_connected)
    if not servers:
        print("No servers returned from Postgres; nothing to do.")
        return

    rows_out = []
    nomad_rows_out = []
    consul_rows_out = []
    docker_rows_out = []
    replication_rows_out = []
    snapshot_rows_out = []
    replication_db_found = False
    previous_docker_counts = load_previous_docker_counts(args.docker_out) if args.docker_out else {}

    # Prepare SSH auth
    pkey = load_pkey(args.key, args.passphrase) if args.key else None
    jump_client = connect_jump_ssh(args)

    def gather_cluster_rows(meta, exec_fn):
        local_nomad = []
        local_consul = []
        try:
            nomad_text = exec_fn("nomad node status --verbose")
            parsed_nomad = parse_nomad_nodes(nomad_text)
            nomad_hash = compute_view_hash(parsed_nomad, ["NodeID", "Name", "Address", "Status", "Eligibility", "Drain"])
            for item in parsed_nomad:
                local_nomad.append({
                    "SourceName": meta["Name"],
                    "SourceHost": meta["Host"],
                    "SourceUID": meta["UID"],
                    "ViewHash": nomad_hash,
                    "NodeID": item["NodeID"],
                    "NodePool": item["NodePool"],
                    "DC": item["DC"],
                    "Name": item["Name"],
                    "Class": item["Class"],
                    "Address": item["Address"],
                    "Version": item["Version"],
                    "Drain": item["Drain"],
                    "Eligibility": item["Eligibility"],
                    "Status": item["Status"],
                    "CollectionError": "",
                })
        except Exception as exc:
            local_nomad.append({
                "SourceName": meta["Name"],
                "SourceHost": meta["Host"],
                "SourceUID": meta["UID"],
                "ViewHash": "",
                "NodeID": "",
                "NodePool": "",
                "DC": "",
                "Name": "",
                "Class": "",
                "Address": "",
                "Version": "",
                "Drain": "",
                "Eligibility": "",
                "Status": "ERROR",
                "CollectionError": str(exc),
            })
        try:
            consul_text = exec_fn("consul members")
            parsed_consul = parse_consul_members(consul_text)
            consul_hash = compute_view_hash(parsed_consul, ["Node", "Address", "Status", "Type", "Build"])
            for item in parsed_consul:
                local_consul.append({
                    "SourceName": meta["Name"],
                    "SourceHost": meta["Host"],
                    "SourceUID": meta["UID"],
                    "ViewHash": consul_hash,
                    "Node": item["Node"],
                    "Address": item["Address"],
                    "Status": item["Status"],
                    "Type": item["Type"],
                    "Build": item["Build"],
                    "Protocol": item["Protocol"],
                    "DC": item["DC"],
                    "Partition": item["Partition"],
                    "Segment": item["Segment"],
                    "CollectionError": "",
                })
        except Exception as exc:
            local_consul.append({
                "SourceName": meta["Name"],
                "SourceHost": meta["Host"],
                "SourceUID": meta["UID"],
                "ViewHash": "",
                "Node": "",
                "Address": "",
                "Status": "ERROR",
                "Type": "",
                "Build": "",
                "Protocol": "",
                "DC": "",
                "Partition": "",
                "Segment": "",
                "CollectionError": str(exc),
            })
        return local_nomad, local_consul

    for s in servers:
        host = s.get("default_ipaddr") or s.get("public_ipaddr")
        if not host:
            continue

        meta = {
            "Name": s.get("name") or "",
            "Host": host,
            "Status": "OK",
            "UID": s.get("uid"),
            "Connected": s.get("connected"),
            "MainDB": s.get("main_db"),
            "RunningVersion": s.get("running_version"),
            "ImageVersion": "",
            "ServiceVersion": "",
            "PublicIP": s.get("public_ipaddr") or "",
        }

        client = None
        try:
            print(f"Collecting server metrics for {meta['Name'] or meta['Host']} ({meta['Host']})", flush=True)
            exec_fn = None
            jump_run_as = _jump_run_as_on_jump_host(args.jump_run_as_user, args.via_main_db_host)
            if jump_client and args.via_main_db_host and not s.get("main_db"):
                exec_fn = lambda cmd, h=host: target_exec_text_via_main_db(
                    jump_client,
                    args.via_main_db_host,
                    args.via_main_db_user or args.user,
                    h,
                    args.user,
                    cmd,
                    target_sudo=args.sudo,
                    jump_run_as_user=jump_run_as,
                    timeout=args.ssh_timeout,
                    main_db_port=args.via_main_db_port,
                )
                m = gather_metrics(None, exec_text=exec_fn)
            elif jump_client and args.via_main_db_host and s.get("main_db"):
                exec_fn = lambda cmd: main_db_exec_text_via_jump(
                    jump_client,
                    args.via_main_db_host,
                    args.via_main_db_user or args.user,
                    cmd,
                    target_sudo=args.sudo,
                    jump_run_as_user=jump_run_as,
                    timeout=args.ssh_timeout,
                    main_db_port=args.via_main_db_port,
                )
                m = gather_metrics(None, exec_text=exec_fn)
            elif jump_client and not s.get("main_db"):
                exec_fn = lambda cmd, h=host: jump_exec_text(
                    jump_client, h, args.user, cmd,
                    target_sudo=args.sudo,
                    jump_run_as_user=jump_run_as,
                    timeout=args.ssh_timeout
                )
                m = gather_metrics(None, exec_text=exec_fn)
            elif jump_client and s.get("main_db"):
                exec_fn = build_portal_manage_exec_fn(jump_client, args, s)
                if exec_fn:
                    m = gather_metrics(None, exec_text=exec_fn)
                else:
                    exec_fn = lambda cmd: ssh_exec_text(jump_client, as_root_command(cmd, use_sudo=args.sudo))
                    m = gather_metrics(jump_client, exec_text=exec_fn)
            else:
                client = connect_ssh(
                    host, args.user, port=args.port, pkey=pkey,
                    password=(None if pkey else args.password),
                    timeout=args.ssh_timeout
                )
                exec_fn = lambda cmd: ssh_exec_text(client, as_root_command(cmd, use_sudo=args.sudo))
                m = gather_metrics(client, exec_text=exec_fn)
                client.close()

            try:
                image_version, service_version = collect_portal_build_versions(exec_fn)
                meta["ImageVersion"] = image_version
                meta["ServiceVersion"] = service_version
            except Exception as exc:
                print(
                    f"Warning: Could not collect portal build versions for {meta['Name'] or meta['Host']} ({meta['Host']}): {exc}",
                    flush=True,
                )

            row = {
                "Name": meta["Name"],
                "Host": meta["Host"],
                "Status": meta["Status"],
                "UID": meta["UID"],
                "Connected": meta["Connected"],
                "MainDB": meta["MainDB"],
                "RunningVersion": meta["RunningVersion"],
                "ImageVersion": meta["ImageVersion"],
                "ServiceVersion": meta["ServiceVersion"],
                "PublicIP": meta["PublicIP"],
                "NicCount": m.get("NicCount", ""),

                "UptimeSeconds": m["UptimeSeconds"],
                "Load1": f"{float(m['Load1']):.2f}" if m["Load1"] is not None else "",
                "Load5": f"{float(m['Load5']):.2f}" if m["Load5"] is not None else "",
                "Load15": f"{float(m['Load15']):.2f}" if m["Load15"] is not None else "",

                "MemTotalGB": fmt_gb(m["MemTotalBytes"]),
                "MemUsedGB":  fmt_gb(m["MemUsedBytes"]),
                "MemUsedPct": fmt_pct(m["MemUsedPct"]),

                "RootDiskSizeGB": fmt_gb(m["DiskRootTotalBytes"]),
                "RootDiskUsedGB": fmt_gb(m["DiskRootUsedBytes"]),
                "RootDiskUsedPct": fmt_pct(m["DiskRootUsedPct"]),

                "DataPoolSizeGB": fmt_gb(m["DiskCteraTotalBytes"]),
                "DataPoolUsedGB": fmt_gb(m["DiskCteraUsedBytes"]),
                "DataPoolUsedPct": fmt_pct(m["DiskCteraUsedPct"]),

                "DBArchivePoolSizeGB": fmt_gb(m["DiskDbArchiveTotalBytes"]),
                "DBArchivePoolUsedGB": fmt_gb(m["DiskDbArchiveUsedBytes"]),
                "DBArchivePoolUsedPct": fmt_pct(m["DiskDbArchiveUsedPct"]),

                "CPUUserPct":     fmt_pct(m["CPUUserPct"]),
                "CPUSystemPct":   fmt_pct(m["CPUSystemPct"]),
                "CPUIOWaitPct":   fmt_pct(m["CPUIOWaitPct"]),
                "CPUIDLEPct":     fmt_pct(m["CPUIDLEPct"]),
            }
            rows_out.append(row)
            print(f"Collected server metrics for {meta['Name'] or meta['Host']} ({meta['Host']})", flush=True)
            meta["HostUptimeSeconds"] = m["UptimeSeconds"]
            cluster_nomad_rows, cluster_consul_rows = gather_cluster_rows(meta, exec_fn)
            nomad_rows_out.extend(cluster_nomad_rows)
            consul_rows_out.extend(cluster_consul_rows)
            if args.docker_out:
                docker_rows_out.extend(gather_docker_rows(meta, exec_fn, previous_docker_counts))
            if meta["MainDB"]:
                try:
                    replication = gather_replication_status(exec_fn)
                    replication_rows_out.append({
                        "Name": meta["Name"],
                        "Host": meta["Host"],
                        "UID": meta["UID"],
                        "Role": "MainDB",
                        "StreamingReplicationStatus": replication["StreamingReplicationStatus"],
                        "StreamingReplicationLastSuccess": replication["StreamingReplicationLastSuccess"],
                        "BaseBackupStatus": replication["BaseBackupStatus"],
                        "BaseBackupLastSuccess": replication["BaseBackupLastSuccess"],
                        "XlogArchiveStatus": replication["XlogArchiveStatus"],
                        "XlogArchiveLastSuccess": replication["XlogArchiveLastSuccess"],
                        "OverallStatus": replication["OverallStatus"],
                        "CollectionError": "",
                        "RawJson": replication["RawJson"],
                    })
                except Exception as exc:
                    replication_rows_out.append({
                        "Name": meta["Name"],
                        "Host": meta["Host"],
                        "UID": meta["UID"],
                        "Role": "MainDB",
                        "StreamingReplicationStatus": "",
                        "StreamingReplicationLastSuccess": "",
                        "BaseBackupStatus": "",
                        "BaseBackupLastSuccess": "",
                        "XlogArchiveStatus": "",
                        "XlogArchiveLastSuccess": "",
                        "OverallStatus": "ERROR",
                        "CollectionError": str(exc),
                        "RawJson": "",
                    })
                try:
                    snapshots = gather_storage_snapshots(exec_fn)
                    snapshot_rows_out.append({
                        "Name": meta["Name"],
                        "Host": meta["Host"],
                        "UID": meta["UID"],
                        "Role": "MainDB",
                        "LatestSnapshot": snapshots["LatestSnapshot"],
                        "PreviousSnapshot": snapshots["PreviousSnapshot"],
                        "RecentSnapshots": snapshots.get("RecentSnapshots", ""),
                        "SnapshotCount": snapshots["SnapshotCount"],
                        "Status": snapshots["Status"],
                        "CollectionError": snapshots["CollectionError"],
                        "RawOutput": snapshots["RawOutput"],
                    })
                except Exception as exc:
                    snapshot_rows_out.append({
                        "Name": meta["Name"],
                        "Host": meta["Host"],
                        "UID": meta["UID"],
                        "Role": "MainDB",
                        "LatestSnapshot": "",
                        "PreviousSnapshot": "",
                        "RecentSnapshots": "",
                        "SnapshotCount": "",
                        "Status": "ERROR",
                        "CollectionError": str(exc),
                        "RawOutput": "",
                    })
            elif args.replication_out and not replication_db_found:
                try:
                    repl_fn = build_portal_manage_exec_fn(jump_client, args, s) or exec_fn
                    if host_has_replication_role(repl_fn):
                        replication = gather_replication_status(repl_fn)
                        replication_rows_out.append({
                            "Name": meta["Name"],
                            "Host": meta["Host"],
                            "UID": meta["UID"],
                            "Role": "Replication DB",
                            "StreamingReplicationStatus": replication["StreamingReplicationStatus"],
                            "StreamingReplicationLastSuccess": replication["StreamingReplicationLastSuccess"],
                            "BaseBackupStatus": replication["BaseBackupStatus"],
                            "BaseBackupLastSuccess": replication["BaseBackupLastSuccess"],
                            "XlogArchiveStatus": replication["XlogArchiveStatus"],
                            "XlogArchiveLastSuccess": replication["XlogArchiveLastSuccess"],
                            "OverallStatus": replication["OverallStatus"],
                            "CollectionError": "",
                            "RawJson": replication["RawJson"],
                        })
                        replication_db_found = True
                except Exception:
                    pass

        except Exception as e:
            try:
                if client:
                    client.close()
            except Exception:
                pass
            print(f"Server metrics failed for {meta['Name'] or meta['Host']} ({meta['Host']}): {e}", flush=True)
            row = {
                "Name": meta["Name"],
                "Host": meta["Host"],
                "Status": f"SSH_ERROR: {e.__class__.__name__}",
                "UID": meta["UID"],
                "Connected": meta["Connected"],
                "MainDB": meta["MainDB"],
                "RunningVersion": meta["RunningVersion"],
                "ImageVersion": meta["ImageVersion"],
                "ServiceVersion": meta["ServiceVersion"],
                "PublicIP": meta["PublicIP"],
            }
            rows_out.append(row)
            nomad_rows_out.append({
                "SourceName": meta["Name"],
                "SourceHost": meta["Host"],
                "SourceUID": meta["UID"],
                "ViewHash": "",
                "NodeID": "",
                "NodePool": "",
                "DC": "",
                "Name": "",
                "Class": "",
                "Address": "",
                "Version": "",
                "Drain": "",
                "Eligibility": "",
                "Status": "ERROR",
                "CollectionError": str(e),
            })
            consul_rows_out.append({
                "SourceName": meta["Name"],
                "SourceHost": meta["Host"],
                "SourceUID": meta["UID"],
                "ViewHash": "",
                "Node": "",
                "Address": "",
                "Status": "ERROR",
                "Type": "",
                "Build": "",
                "Protocol": "",
                "DC": "",
                "Partition": "",
                "Segment": "",
                "CollectionError": str(e),
            })
            if args.docker_out:
                docker_rows_out.append({
                    "SourceName": meta["Name"],
                    "SourceHost": meta["Host"],
                    "SourceUID": meta["UID"],
                    "HostUptimeSeconds": "",
                    "RecentlyBooted": "",
                    "GraceState": "",
                    "ContainerID": "",
                    "ContainerName": "",
                    "Image": "",
                    "State": "ERROR",
                    "Health": "",
                    "RestartCount": "",
                    "RestartDelta": "",
                    "RestartPolicy": "",
                    "StartedAt": "",
                    "FinishedAt": "",
                    "StatusText": "",
                    "CollectionError": str(e),
                })
            if meta["MainDB"]:
                replication_rows_out.append({
                    "Name": meta["Name"],
                    "Host": meta["Host"],
                    "UID": meta["UID"],
                    "Role": "MainDB",
                    "StreamingReplicationStatus": "",
                    "StreamingReplicationLastSuccess": "",
                    "BaseBackupStatus": "",
                    "BaseBackupLastSuccess": "",
                    "XlogArchiveStatus": "",
                    "XlogArchiveLastSuccess": "",
                    "OverallStatus": "ERROR",
                    "CollectionError": str(e),
                    "RawJson": "",
                })
                snapshot_rows_out.append({
                    "Name": meta["Name"],
                    "Host": meta["Host"],
                    "UID": meta["UID"],
                    "Role": "MainDB",
                    "LatestSnapshot": "",
                    "PreviousSnapshot": "",
                    "RecentSnapshots": "",
                    "SnapshotCount": "",
                    "Status": "ERROR",
                    "CollectionError": str(e),
                    "RawOutput": "",
                })

    # Write CSV
    headers = [
        "Name","Host","Status","UID","Connected","MainDB","RunningVersion","ImageVersion","ServiceVersion","PublicIP","NicCount",
        "UptimeSeconds","Load1","Load5","Load15",
        "MemTotalGB","MemUsedGB","MemUsedPct",
        "RootDiskSizeGB","RootDiskUsedGB","RootDiskUsedPct",
        "DataPoolSizeGB","DataPoolUsedGB","DataPoolUsedPct",
        "DBArchivePoolSizeGB","DBArchivePoolUsedGB","DBArchivePoolUsedPct",
        "CPUUserPct","CPUSystemPct","CPUIOWaitPct","CPUIDLEPct"
    ]

    tmp = args.out + ".tmp"
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=headers)
        w.writeheader()
        for r in rows_out:
            w.writerow({h: r.get(h, "") for h in headers})
    os.replace(tmp, args.out)

    if args.nomad_out:
        nomad_headers = [
            "SourceName","SourceHost","SourceUID","ViewHash","NodeID","NodePool","DC","Name","Class",
            "Address","Version","Drain","Eligibility","Status","CollectionError"
        ]
        tmp = args.nomad_out + ".tmp"
        os.makedirs(os.path.dirname(args.nomad_out), exist_ok=True)
        with open(tmp, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=nomad_headers)
            w.writeheader()
            for r in nomad_rows_out:
                w.writerow({h: r.get(h, "") for h in nomad_headers})
        os.replace(tmp, args.nomad_out)

    if args.consul_out:
        consul_headers = [
            "SourceName","SourceHost","SourceUID","ViewHash","Node","Address","Status","Type","Build",
            "Protocol","DC","Partition","Segment","CollectionError"
        ]
        tmp = args.consul_out + ".tmp"
        os.makedirs(os.path.dirname(args.consul_out), exist_ok=True)
        with open(tmp, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=consul_headers)
            w.writeheader()
            for r in consul_rows_out:
                w.writerow({h: r.get(h, "") for h in consul_headers})
        os.replace(tmp, args.consul_out)

    if args.docker_out:
        docker_headers = [
            "SourceName","SourceHost","SourceUID","HostUptimeSeconds","RecentlyBooted","GraceState",
            "ContainerID","ContainerName","Image","State","Health","RestartCount","RestartDelta",
            "RestartPolicy","StartedAt","FinishedAt","StatusText","CollectionError"
        ]
        tmp = args.docker_out + ".tmp"
        os.makedirs(os.path.dirname(args.docker_out), exist_ok=True)
        with open(tmp, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=docker_headers)
            w.writeheader()
            for r in docker_rows_out:
                w.writerow({h: r.get(h, "") for h in docker_headers})
        os.replace(tmp, args.docker_out)

    if args.replication_out:
        replication_headers = [
            "Name","Host","UID","Role",
            "StreamingReplicationStatus","StreamingReplicationLastSuccess",
            "BaseBackupStatus","BaseBackupLastSuccess",
            "XlogArchiveStatus","XlogArchiveLastSuccess",
            "OverallStatus","CollectionError","RawJson"
        ]
        tmp = args.replication_out + ".tmp"
        os.makedirs(os.path.dirname(args.replication_out), exist_ok=True)
        with open(tmp, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=replication_headers)
            w.writeheader()
            for r in replication_rows_out:
                w.writerow({h: r.get(h, "") for h in replication_headers})
        os.replace(tmp, args.replication_out)

    if args.snapshots_out:
        snapshot_headers = [
            "Name","Host","UID","Role",
            "LatestSnapshot","PreviousSnapshot","RecentSnapshots","SnapshotCount",
            "Status","CollectionError","RawOutput"
        ]
        if snapshot_rows_out:
            tmp = args.snapshots_out + ".tmp"
            os.makedirs(os.path.dirname(args.snapshots_out), exist_ok=True)
            with open(tmp, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=snapshot_headers)
                w.writeheader()
                for r in snapshot_rows_out:
                    w.writerow({h: r.get(h, "") for h in snapshot_headers})
            os.replace(tmp, args.snapshots_out)
        else:
            print(
                f"WARNING: No snapshot rows collected; keeping existing {args.snapshots_out} if present",
                flush=True,
            )

    if jump_client:
        jump_client.close()

    print(f"Wrote {len(rows_out)} rows to {args.out}")

if __name__ == "__main__":
    main()

