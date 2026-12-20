#!/usr/bin/env python3
"""Debug Edge filer CPU/memory: legacy perfMonitor vs SDK edge.statistics (/stats).

Run on the monitoring host (uses same env as filer_jobs):

  set -a && source /etc/ctera-monitoring-dashboard.env && set +a
  cd /opt/monitoring/ctera-monitoring-dashboard
  ./venv/bin/python scripts/debug_edge_filer_stats.py --filer datamapgw -v

Optional: --tenant datamap --global-admin (default: global admin + all tenants scan)
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys

SCRIPT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SCRIPT_ROOT not in sys.path:
    sys.path.insert(0, SCRIPT_ROOT)

import ctera_collect as collect
from cterasdk import GlobalAdmin

try:
    from cterasdk.edge.enum import Interval as EdgeStatsInterval
except ImportError:
    EdgeStatsInterval = None


def _obj_preview(obj, limit=8000):
    if obj is None:
        return "None"
    try:
        if hasattr(obj, "__dict__"):
            d = {k: v for k, v in vars(obj).items() if not k.startswith("_")}
            text = json.dumps(d, default=str, indent=2)
        else:
            text = json.dumps(obj, default=str, indent=2)
    except Exception:
        text = repr(obj)
    if len(text) > limit:
        return text[:limit] + "\n... [truncated]"
    return text


def main():
    ap = argparse.ArgumentParser(description="Debug Edge filer CPU/memory collection")
    ap.add_argument("--host", default=os.environ.get("CTERA_HOST") or os.environ.get("PORTAL"))
    ap.add_argument("--user", default=os.environ.get("CTERA_USERNAME") or os.environ.get("CTERA_USER"))
    ap.add_argument("--password", default=os.environ.get("CTERA_PASSWORD"))
    ap.add_argument("--filer", required=True, help="Edge filer name (portal device name)")
    ap.add_argument("--tenant", help="Tenant name (if omitted, uses filer portal ref)")
    ap.add_argument("--global-admin", action="store_true", default=True)
    ap.add_argument("--verify-ssl", action="store_true", default=collect.env_bool("CTERA_VERIFY_SSL", False))
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s")

    if not args.host or not args.user or not args.password:
        ap.error("Need portal host/user/password (args or /etc/ctera-monitoring-dashboard.env)")

    try:
        import cterasdk
        print("cterasdk:", getattr(cterasdk, "__version__", "unknown (pip show cterasdk)"))
    except Exception as e:
        print("cterasdk import:", e)

    collect.configure_ctera_tls(args.verify_ssl)
    collect._ensure_asyncio_event_loop()

    sess = GlobalAdmin(args.host)
    collect.portal_login(sess, args.user, args.password, verify_ssl=args.verify_ssl)
    if args.global_admin:
        collect._browse_global_admin_safe(sess)

    tenant = args.tenant
    filer = collect.get_filer(sess, device=args.filer, tenant=tenant)
    if filer is None:
        print("Filer not found:", args.filer)
        return 2

    print("\n=== Filer ===")
    print("name:", getattr(filer, "name", "?"))
    print("portal:", getattr(filer, "portal", "?"))
    print("remoteAccessUrl:", getattr(filer, "remoteAccessUrl", None))
    print("has remote_access:", hasattr(filer, "remote_access"))
    print("has statistics (portal handle):", hasattr(filer, "statistics"))

    try:
        enabled = filer.services.sso_enabled()
        print("adminRemoteAccessSSO (sso_enabled):", enabled)
    except Exception as e:
        print("sso_enabled error:", collect._format_collect_error(e))

    print("\n=== Legacy proc/perfMonitor (devicecmdnew get_multi) ===")
    try:
        info = filer.api.get_multi("/", ["proc/perfMonitor"])
        cur_cpu = collect.safe_attr(info, "proc.perfMonitor.current.cpu", default="N/A")
        cur_mem = collect.safe_attr(info, "proc.perfMonitor.current.memUsage", default="N/A")
        print("current.cpu:", cur_cpu)
        print("current.memUsage:", cur_mem)
        samples = collect.safe_attr(info, "proc.perfMonitor.samples", default=None)
        print("samples:", _obj_preview(samples, 2000))
    except Exception as e:
        print("perfMonitor failed:", collect._format_collect_error(e))

    print("\n=== SDK edge.statistics (remote_access + /stats) ===")
    if EdgeStatsInterval is None:
        print("cterasdk.edge.enum.Interval missing — upgrade cterasdk (need >= 2.20.38)")
        return 1

    try:
        edge_live = filer.remote_access()
        print("remote_access OK; edge host/base:", getattr(edge_live, "host", lambda: "?")())
        print("edge has statistics:", hasattr(edge_live, "statistics"))
        stats = edge_live.statistics
        for label, interval in (
            ("cpu_hour", EdgeStatsInterval.Hour),
            ("mem_hour", EdgeStatsInterval.Hour),
            ("cpu_day", EdgeStatsInterval.Day),
            ("mem_day", EdgeStatsInterval.Day),
        ):
            metric_fn = stats.cpu if "cpu" in label else stats.memory
            raw = metric_fn(interval)
            print(f"\n--- {label} ({interval}) raw ---")
            print(_obj_preview(raw))
            print(
                "parsed last:",
                collect._stats_last_value(raw),
                "peak:",
                collect._stats_peak_value(raw),
            )
    except Exception as e:
        print("remote_access / statistics FAILED:", collect._format_collect_error(e))
        logging.debug("stats traceback", exc_info=True)
        return 1

    print("\n=== Collector merge (same as filer.csv) ===")
    info = None
    try:
        info = filer.api.get_multi("/", ["proc/perfMonitor"])
    except Exception:
        pass
    perf, max_cpu, max_mem = collect._collect_filer_cpu_memory_metrics(
        sess, filer, info, timeout_stats=30, name=args.filer
    )
    print("Current Performance:", perf)
    print("Max CPU:", max_cpu)
    print("Max Memory:", max_mem)
    return 0


if __name__ == "__main__":
    sys.exit(main())