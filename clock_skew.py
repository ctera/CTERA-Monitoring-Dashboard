"""Clock skew helpers for infra SSH probes and edge filer collect."""

from __future__ import annotations

import re
from datetime import datetime, timezone

# Monitoring host must use NTP; skew is measured against it at collect time.
CLOCK_SKEW_WARN_SECONDS = 60
CLOCK_SKEW_FAIL_SECONDS = 300

CLOCK_SKEW_REMOTE_COMMAND = r"""
epoch=$(date -u +%s 2>/dev/null || echo __CLOCK_ERR__)
ntp=unknown
if command -v timedatectl >/dev/null 2>&1; then
  ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)
fi
printf '%s %s\n' "$epoch" "$ntp"
""".strip()


def utc_epoch_now() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def parse_utc_epoch_value(value):
    """Best-effort parse of a device/monitoring UTC epoch seconds value."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float):
        return int(value) if value > 0 else None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return int(dt.astimezone(timezone.utc).timestamp())

    text = str(value).strip()
    if not text or text.upper() in ("N/A", "NOT APPLICABLE", "UNKNOWN"):
        return None
    if re.fullmatch(r"-?\d{9,12}", text):
        return int(text)
    m = re.search(r"\b(\d{9,12})\b", text)
    if m:
        return int(m.group(1))
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S %Z",
    ):
        try:
            if fmt.endswith("%z"):
                parsed = datetime.strptime(text.replace("Z", "+0000"), fmt)
            else:
                parsed = datetime.strptime(text.replace("Z", ""), fmt.replace("Z", ""))
                parsed = parsed.replace(tzinfo=timezone.utc)
            return int(parsed.astimezone(timezone.utc).timestamp())
        except ValueError:
            continue
    return None


def skew_seconds(remote_epoch: int, ref_epoch: int | None = None) -> int:
    ref = int(ref_epoch if ref_epoch is not None else utc_epoch_now())
    return abs(int(remote_epoch) - ref)


def assess_clock_skew_from_epoch(remote_epoch: int, ref_epoch_utc=None, ntp_sync: str | None = None):
    """Return (Result, Detail) for infrastructure CSV (OK / WARN / FAIL)."""
    ref = int(ref_epoch_utc if ref_epoch_utc is not None else utc_epoch_now())
    remote = int(remote_epoch)
    skew = abs(remote - ref)
    skew_detail = f"clock skew {skew}s vs monitoring host (device UTC epoch {remote})"
    ntp = str(ntp_sync or "unknown").strip().lower()

    if skew >= CLOCK_SKEW_FAIL_SECONDS:
        return "FAIL", skew_detail

    if ntp == "no":
        detail = f"NTP not synchronized ({skew_detail})"
        if skew >= CLOCK_SKEW_WARN_SECONDS:
            return "WARN", detail
        return "FAIL", detail

    if skew >= CLOCK_SKEW_WARN_SECONDS:
        ntp_note = f"; NTP sync={ntp}" if ntp not in ("", "unknown", "yes") else ""
        return "WARN", f"{skew_detail}{ntp_note}"

    if ntp == "unknown":
        return "OK", f"{skew_detail}; NTP status unknown"
    return "OK", f"{skew_detail}; NTP synchronized"


def assess_clock_skew(exec_fn, ref_epoch_utc=None):
    """SSH infrastructure probe via remote shell command."""
    ref = int(ref_epoch_utc if ref_epoch_utc is not None else utc_epoch_now())
    try:
        raw = exec_fn(CLOCK_SKEW_REMOTE_COMMAND)
    except Exception as exc:
        return "FAIL", f"clock check failed: {exc}"

    last_line = ""
    for line in str(raw or "").splitlines():
        stripped = line.strip()
        if stripped:
            last_line = stripped
    if not last_line:
        return "FAIL", "empty clock check output"

    parts = last_line.split(None, 1)
    epoch_token = parts[0]
    ntp_sync = parts[1].strip().lower() if len(parts) > 1 else "unknown"

    if epoch_token == "__CLOCK_ERR__" or not re.fullmatch(r"-?\d+", epoch_token):
        return "FAIL", f"could not read server UTC time (output: {last_line[:120]})"

    return assess_clock_skew_from_epoch(int(epoch_token), ref_epoch_utc=ref, ntp_sync=ntp_sync)