"""Executive portal summaries built from dashboard CSVs and alert state."""

import html
import re
from datetime import datetime, timezone


def _norm_status_ok(text):
    s = str(text or "").strip().lower()
    return s in {"ok", "success", "healthy", "good", "running", "true", "1", "yes"}


def _host_metric_issues(hosts_rows, warn_hosts, fields):
    issues = []
    for row in hosts_rows or []:
        label = str(row.get("Name") or row.get("Host") or "").strip() or "server"
        for field in fields:
            val = row.get(field, "")
            sev = warn_hosts(field, val, row) if warn_hosts else ""
            if sev in ("bad", "warn"):
                issues.append((sev, label, field, val))
    return issues


def _section_line(text, children=None, muted=False):
    return {"text": text, "children": children or [], "muted": muted}


def _latest_snapshot_names(snap_rows, limit=3):
    names = []
    for row in snap_rows or []:
        raw = str(row.get("RecentSnapshots") or row.get("LatestSnapshot") or "").strip()
        if not raw:
            continue
        parts = [p.strip() for p in re.split(r"\s*\|\s*", raw) if p.strip()]
        if not parts:
            parts = [raw]
        for part in reversed(parts):
            if part not in names:
                names.insert(0, part)
        if len(names) >= limit:
            break
    if len(names) > limit:
        names = names[-limit:]
    return names


def _license_expiring_lines(licenses_rows, warn_days=30):
    expiring = []
    now = datetime.now(timezone.utc)
    for row in licenses_rows or []:
        if str(row.get("expired") or "").strip().lower() in {"true", "1", "yes", "y", "on"}:
            continue
        if str(row.get("valid") or "").strip().lower() in {"false", "0", "no", "n", "off"}:
            continue
        key = str(row.get("original_key") or row.get("key") or "").strip() or "license"
        exp_raw = str(row.get("expiration_date") or "").strip()
        if not exp_raw:
            continue
        try:
            if re.match(r"^\d{4}-\d{2}-\d{2}", exp_raw):
                exp_dt = datetime.fromisoformat(exp_raw[:10]).replace(tzinfo=timezone.utc)
            else:
                exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        days = (exp_dt - now).total_seconds() / 86400.0
        if days <= warn_days:
            expiring.append(f"{key} expires {exp_dt.date().isoformat()} ({int(days)} days)")
    return expiring


def _format_task_elapsed_human(seconds_raw):
    try:
        sec = float(str(seconds_raw).strip())
    except (TypeError, ValueError):
        return str(seconds_raw or "").strip() or "?"
    if sec >= 86400:
        days = int(sec // 86400)
        hours = (sec % 86400) / 3600.0
        if hours >= 0.1:
            return f"{days}d {hours:.1f}h"
        return f"{days}d"
    if sec >= 3600:
        return f"{sec / 3600.0:.1f}h"
    if sec >= 60:
        return f"{sec / 60.0:.0f}m"
    return f"{int(sec)}s"


def _long_running_tasks(tasks_rows, warn_task):
    hits = []
    for row in tasks_rows or []:
        state = str(row.get("State") or "").strip().lower()
        if state != "running":
            continue
        sev = warn_task("ElapsedSeconds", row.get("ElapsedSeconds", ""), row) if warn_task else ""
        if sev in ("bad", "warn"):
            name = str(row.get("TaskName") or "").strip() or "task"
            elapsed = _format_task_elapsed_human(row.get("ElapsedSeconds", ""))
            hits.append(f"{name} ({elapsed})")
    return hits


def _long_running_queries(lrq_rows, warn_pg):
    hits = []
    for row in lrq_rows or []:
        sev = warn_pg("long_running_queries", "runtime", row.get("runtime", ""), row) if warn_pg else ""
        if sev in ("bad", "warn"):
            db = str(row.get("datname") or row.get("database") or "").strip()
            runtime = str(row.get("runtime") or "").strip()
            hits.append(f"{db or 'query'} — {runtime}".strip(" —"))
    return hits


def _truthy_cell(val):
    return str(val or "").strip().lower() in {"true", "1", "yes", "y", "on", "t"}


def _deployment_nic_count(hosts_rows, servers_rows):
    """Site-level NIC count for the version line (Kevin: [1 NIC] / [2 NICs] = eth0 vs eth0+eth1)."""
    app_names = {
        str(row.get("Name") or "").strip()
        for row in servers_rows or []
        if _truthy_cell(row.get("Connected")) and _truthy_cell(row.get("IsApplicationServer"))
    }
    counts = []
    for row in hosts_rows or []:
        name = str(row.get("Name") or "").strip()
        if app_names and name not in app_names:
            continue
        if not app_names and not _truthy_cell(row.get("Connected")):
            continue
        try:
            nic = int(str(row.get("NicCount") or "").strip())
        except ValueError:
            continue
        if nic > 0:
            counts.append(nic)
    if not counts:
        return None
    return max(counts)


def _global_admin_access_short(access, role):
    access_l = str(access or "").lower()
    role_l = str(role or "").lower()
    if "read/write" in access_l or "readwrite" in role_l.replace("_", "").replace(" ", ""):
        return "read/write"
    if "read only" in access_l or "readonly" in role_l.replace("_", "").replace(" ", ""):
        return "read-only"
    if "support" in access_l or role_l == "support":
        return "support"
    if "compliance" in access_l:
        return "compliance"
    if "disabled" in access_l or role_l == "disabled":
        return "disabled"
    if access:
        return str(access).strip()
    if role:
        return str(role).strip()
    return "unknown"


def _format_global_admin_entry(row, *, include_access=True):
    name = str(row.get("Name") or "").strip()
    email = str(row.get("Email") or "").strip()
    if not name:
        name = email
    if not name:
        return ""
    if not include_access:
        if email and email.lower() != name.lower():
            return f"{name} ({email})"
        return name
    short = _global_admin_access_short(row.get("Access"), row.get("Role"))
    if email and email.lower() != name.lower():
        return f"{name} ({email}, {short})"
    return f"{name} ({short})"


def global_admins_access_line(admins_rows):
    """Comma-separated user (access) text for UI and executive summary."""
    sec = _global_administrators_summary(admins_rows)
    text = str(sec.get("text") or "").strip()
    prefix = "Global administrators — "
    if text.startswith(prefix):
        return text[len(prefix):]
    return text


def _global_administrators_summary(admins_rows):
    if not admins_rows:
        return _section_line("Global administrators — not collected (run portal jobs)", muted=True)
    active_bits = []
    disabled_bits = []
    for row in admins_rows:
        if _truthy_cell(row.get("Disabled")):
            label = _format_global_admin_entry(row, include_access=False)
            if label:
                disabled_bits.append(label)
            continue
        label = _format_global_admin_entry(row, include_access=True)
        if label:
            active_bits.append(label)
    if not active_bits and not disabled_bits:
        return _section_line("Global administrators — none returned", muted=True)
    line = "Global administrators — " + ", ".join(active_bits) if active_bits else "Global administrators — no active accounts"
    if disabled_bits:
        line += f"; disabled: {', '.join(disabled_bits)}"
    return _section_line(line)


def _portal_tls_certificate_summary(cert_rows, warn_cert):
    if not cert_rows:
        return _section_line("Portal TLS certificate — not collected (run portal jobs)", muted=True)
    row = cert_rows[0]
    err = str(row.get("Error") or "").strip()
    if err:
        return _section_line(f"Portal TLS certificate — collect error: {err}", muted=True)
    host = str(row.get("Host") or "").strip()
    cn = str(row.get("SubjectCN") or host or "portal").strip()
    issuer = str(row.get("IssuerCN") or "").strip()
    not_after = str(row.get("NotAfter") or "").strip()
    if not_after and "T" in not_after:
        not_after = not_after.split("T", 1)[0]
    days = str(row.get("CertDaysLeft") or "").strip()
    status = str(row.get("Status") or "").strip()
    parts = [f"{cn} expires {not_after}" if not_after else cn]
    if days:
        parts.append(f"{days} days left")
    if issuer:
        parts.append(f"issuer {issuer}")
    line = " — ".join(parts)
    sev = ""
    if warn_cert:
        for field in ("Status", "CertDaysLeft"):
            sev = warn_cert(field, row.get(field, ""), row) or sev
            if sev in ("bad", "warn"):
                break
    if sev == "bad" or status == "Expired":
        return _section_line(f"Portal TLS certificate — EXPIRED — {line}")
    if sev == "warn" or status == "ExpiringSoon":
        return _section_line(f"Portal TLS certificate — expiring soon — {line}")
    if status and status != "OK":
        return _section_line(f"Portal TLS certificate — {status} — {line}", muted=True)
    return _section_line(f"Portal TLS certificate — {line}")


def _replication_summary(repl_rows):
    if not repl_rows:
        return _section_line("Replication — no data collected", muted=True)
    bad = []
    for row in repl_rows:
        host = str(row.get("Name") or row.get("Host") or "").strip()
        overall = str(row.get("OverallStatus") or row.get("StreamingReplicationStatus") or "").strip()
        if overall and not _norm_status_ok(overall):
            bad.append(host or "MainDB")
    if not bad:
        return _section_line("Replication good")
    return _section_line(f"Replication issue on {', '.join(bad)}")


def build_portal_executive_sections(
    *,
    hosts_rows,
    servers_rows,
    storage_rows,
    tasks_rows,
    licenses_rows,
    repl_rows,
    snap_rows,
    lrq_rows,
    cert_rows,
    global_admins_rows,
    infra_rows,
    edge_bad,
    edge_warn,
    active_alerts,
    portal_image_version,
    portal_service_version,
    warn_hosts,
    warn_task,
    warn_pg,
    warn_storage,
    warn_cert,
):
    sections = []

    version_bits = []
    if portal_image_version:
        version_bits.append(str(portal_image_version).strip())
    elif portal_service_version:
        version_bits.append(f"Service {portal_service_version}".strip())
    nic_count = _deployment_nic_count(hosts_rows, servers_rows)
    if version_bits:
        nic_hint = ""
        if nic_count:
            nic_hint = f" [{nic_count} NIC{'s' if nic_count != 1 else ''}]"
        sections.append(_section_line(f"Version: {' | '.join(version_bits)}{nic_hint}"))
    else:
        sections.append(_section_line("Version: not available in collectors", muted=True))

    clock_issues = []
    pg_fail = []
    for row in infra_rows or []:
        check = str(row.get("CheckType") or "").strip().lower()
        result = str(row.get("Result") or "").strip().upper()
        target = str(row.get("TargetName") or row.get("TargetHost") or "").strip()
        detail = str(row.get("Detail") or "").strip()
        if check == "postgres" and result == "FAIL":
            pg_fail.append(detail or target or "Postgres probe failed")
        if check == "clock_skew" and result in {"WARN", "FAIL"}:
            clock_issues.append(f"{target}: {detail or result}")
    if pg_fail:
        sections.append(_section_line("MainDB / Postgres probe", [_section_line(x) for x in pg_fail[:5]]))
    if clock_issues:
        sections.append(_section_line("Clock / NTP", [_section_line(x) for x in clock_issues[:5]]))

    load_issues = _host_metric_issues(hosts_rows, warn_hosts, ["Load1"])
    if load_issues:
        crit = [f"{name} Load1={val}" for sev, name, _, val in load_issues if sev == "bad"]
        warn = [f"{name} Load1={val}" for sev, name, _, val in load_issues if sev == "warn"]
        children = [_section_line(x) for x in (crit + warn)[:8]]
        sections.append(_section_line("Load average — attention needed", children))
    elif hosts_rows:
        sections.append(_section_line("Load average good on all servers"))

    disk_fields = ["RootDiskUsedPct", "DataPoolUsedPct", "DBArchivePoolUsedPct", "MemUsedPct"]
    disk_issues = _host_metric_issues(hosts_rows, warn_hosts, disk_fields)
    if disk_issues:
        children = [
            _section_line(f"{name} {field}={val}")
            for sev, name, field, val in disk_issues[:10]
        ]
        sections.append(_section_line("Disk / memory — attention needed", children))
    elif hosts_rows:
        sections.append(_section_line("Disk space good on all servers"))

    sections.append(_replication_summary(repl_rows))

    backup_ok = True
    for row in repl_rows or []:
        st = str(row.get("BaseBackupStatus") or "").strip()
        if st and not _norm_status_ok(st):
            backup_ok = False
            break
    if repl_rows:
        if backup_ok:
            sections.append(_section_line("Weekly base backup status reported OK (portal replication_status)"))
        else:
            sections.append(_section_line("Base backup status — check replication tab"))

    snap_names = _latest_snapshot_names(snap_rows, limit=3)
    if snap_names:
        sections.append(
            _section_line(
                "EBS Snapshots — portal-storage-util.sh status (latest 3)",
                [_section_line(n) for n in snap_names],
            )
        )
    elif snap_rows is not None:
        sections.append(_section_line("EBS Snapshots — no snapshot rows for MainDB", muted=True))

    storage_issues = []
    for row in storage_rows or []:
        for h in list(row.keys()):
            if not h:
                continue
            if warn_storage and warn_storage(h, row.get(h, ""), row) in ("bad", "warn"):
                node = str(row.get("Name") or row.get("StorageNode") or "").strip() or "storage"
                storage_issues.append(f"{node} — {h}={row.get(h, '')}")
    if storage_issues:
        sections.append(
            _section_line("Storage nodes — threshold warnings", [_section_line(x) for x in storage_issues[:6]])
        )

    lrq_hits = _long_running_queries(lrq_rows, warn_pg)
    sections.append(
        _section_line("Long running queries — None")
        if not lrq_hits
        else _section_line("Long running queries", [_section_line(x) for x in lrq_hits[:8]])
    )

    task_hits = _long_running_tasks(tasks_rows, warn_task)
    sections.append(
        _section_line("Long running tasks — None")
        if not task_hits
        else _section_line("Long running tasks", [_section_line(x) for x in task_hits[:8]])
    )

    sections.append(_portal_tls_certificate_summary(cert_rows, warn_cert))
    sections.append(_global_administrators_summary(global_admins_rows))

    expiring = _license_expiring_lines(licenses_rows)
    if expiring:
        sections.append(_section_line("Licenses expiring soon", [_section_line(x) for x in expiring[:8]]))
    else:
        sections.append(_section_line("Licenses expiring — None"))

    if active_alerts:
        sections.append(
            _section_line(
                "Dashboard notifications (active threshold alerts)",
                [_section_line(x) for x in active_alerts[:12]],
            )
        )
    else:
        sections.append(_section_line("Dashboard notifications — None"))

    if edge_bad or edge_warn:
        sections.append(
            _section_line(
                f"Edge filers — {edge_bad} critical, {edge_warn} warning (see Edge Filers tab)"
            )
        )

    sections.append(
        _section_line(
            "Manual / external items not in dashboard: WAF mode, AWS orphaned resources, weekly VM backups, log review, customer-specific notes.",
            muted=True,
        )
    )

    return sections


def render_executive_summary_html(blocks):
    parts = ['<div class="exec-summary-wrap">']
    for block in blocks:
        title = html.escape(str(block.get("title") or "Portal"))
        href = str(block.get("href") or "").strip()
        if href:
            parts.append(
                f'<h3 class="exec-summary-portal"><a href="{html.escape(href, quote=True)}" target="_blank" rel="noopener">{title}</a></h3>'
            )
        else:
            parts.append(f'<h3 class="exec-summary-portal">{title}</h3>')
        parts.append(_render_section_list(block.get("sections") or [], depth=0))
        parts.append('<div class="exec-summary-gap"></div>')
    parts.append("</div>")
    return "\n".join(parts)


def render_executive_summary_plain(blocks):
    lines = []
    for block in blocks:
        title = str(block.get("title") or "Portal")
        href = str(block.get("href") or "").strip()
        if href:
            lines.append(f"{title}––{href}")
        else:
            lines.append(title)
        lines.extend(_plain_sections(block.get("sections") or [], indent=2))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _render_section_list(sections, depth):
    if not sections:
        return ""
    cls = "exec-summary-list"
    parts = [f'<ul class="{cls}">']
    for sec in sections:
        text = html.escape(str(sec.get("text") or ""))
        li_cls = "exec-summary-muted" if sec.get("muted") else ""
        parts.append(f'<li class="{li_cls}">{text}')
        child_html = _render_section_list(sec.get("children") or [], depth + 1)
        if child_html:
            parts.append(child_html)
        parts.append("</li>")
    parts.append("</ul>")
    return "\n".join(parts)


def _plain_sections(sections, indent):
    lines = []
    pad = " " * indent
    for sec in sections:
        lines.append(f"{pad}- {sec.get('text') or ''}")
        lines.extend(_plain_sections(sec.get("children") or [], indent + 2))
    return lines