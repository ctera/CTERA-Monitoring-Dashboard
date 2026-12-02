#!/usr/bin/env python3
"""Print portal-manage status + probe assessment (no secrets). Run via diag_portal_manage.sh on the monitor host."""
from __future__ import annotations

import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import psycopg2

from ssh_collect_from_pg import (
    PORTAL_MANAGE_STATUS_COMMAND,
    _portal_manage_database_running,
    assess_portal_manage_for_server,
    build_server_exec_fn,
    connect_ssh,
    fetch_servers,
    load_pkey,
    read_server_roles_text,
)


def _bool_env(name: str) -> bool:
    return str(os.environ.get(name, "")).strip().lower() in {"1", "true", "yes", "on"}


def _build_args():
    class Args:
        pass

    args = Args()
    args.pg_host = os.environ.get("LOCAL_PGHOST") or os.environ.get("PGHOST", "")
    args.pg_port = int(os.environ.get("LOCAL_PGPORT") or os.environ.get("PGPORT") or "5432")
    args.pg_db = os.environ.get("PGDATABASE", "postgres")
    args.pg_user = os.environ.get("PGUSER", "postgres")
    args.pg_password = os.environ.get("PGPASSWORD", "")
    args.pg_sslmode = os.environ.get("PG_SSLMODE", "disable")
    args.user = os.environ.get("SERVER_METRICS_TARGET_USER", "ctera")
    args.key = os.environ.get("ROOT_KEY", "")
    args.sudo = str(os.environ.get("SERVER_METRICS_SUDO", "true")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    args.ssh_timeout = 25
    args.jump_run_as_user = os.environ.get("SERVER_METRICS_JUMP_RUN_AS_USER") or None
    args.via_main_db_host = None
    args.via_main_db_port = int(os.environ.get("SERVER_SSH_PORT", "22"))
    args.via_main_db_user = os.environ.get("MAINDB_JUMP_USERNAME") or os.environ.get("SERVER_SSH_USER", "root")

    jump_enabled = _bool_env("JUMP_HOST_ENABLED")
    pghost = os.environ.get("PGHOST", "")
    jump_host = os.environ.get("JUMP_HOST", "")
    preconfigured = _bool_env("MAINDB_VIA_JUMP_PRECONFIGURED")

    args.jump_host = None
    args.jump_user = os.environ.get("JUMP_SSH_USER", "root")
    args.jump_port = int(os.environ.get("JUMP_SSH_PORT", "22"))
    args.jump_key = os.environ.get("JUMP_KEY", "") or None
    args.jump_password = os.environ.get("JUMP_SSH_PASSWORD", "") or None

    local_pg = str(os.environ.get("LOCAL_PGHOST", "")).strip()
    local_ssh = os.environ.get("LOCAL_MAINDB_SSH_PORT", "")
    jump_connect = os.environ.get("SERVER_METRICS_JUMP_CONNECT_PORT", "")

    if jump_enabled and jump_connect:
        args.jump_host = os.environ.get("SERVER_METRICS_JUMP_HOST", "127.0.0.1")
        args.jump_port = int(jump_connect)
        args.jump_user = os.environ.get("SERVER_METRICS_JUMP_USER", args.user)
        args.jump_key = args.key
    elif jump_enabled and local_pg == "127.0.0.1" and local_ssh:
        args.jump_host = "127.0.0.1"
        args.jump_port = int(local_ssh)
        args.jump_user = os.environ.get("SERVER_SSH_USER", "root")
        args.jump_key = args.key
    elif (
        jump_enabled
        and jump_host
        and jump_host != pghost
        and not __import__("re").match(
            r"^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)",
            pghost or "",
        )
    ):
        args.jump_host = jump_host
        args.via_main_db_host = pghost
    elif jump_enabled and jump_host and pghost and __import__("re").match(
        r"^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)",
        pghost,
    ):
        args.jump_host = jump_host
        if jump_host != pghost:
            args.jump_port = int(os.environ.get("JUMP_SSH_PORT", "22"))
    elif args.key and pghost:
        args.jump_host = pghost
        args.jump_port = int(os.environ.get("SERVER_SSH_PORT", "22"))
        args.jump_user = os.environ.get("SERVER_SSH_USER", "root")
        args.jump_key = args.key

    return args


def main() -> int:
    args = _build_args()
    if not args.pg_password:
        print("FAIL: PGPASSWORD empty", file=sys.stderr)
        return 2

    print(f"Postgres: {args.pg_host}:{args.pg_port}")
    if args.jump_host:
        route = f"jump={args.jump_host}:{args.jump_port}"
        if args.via_main_db_host:
            route += f" via_main_db={args.via_main_db_host}:{args.via_main_db_port} user={args.via_main_db_user}"
        print(f"SSH route: {route}")
    else:
        print("SSH route: (none — cannot run portal-manage over SSH)")
        return 1

    jump_client = None
    try:
        jump_pkey = load_pkey(args.jump_key) if args.jump_key else None
        if args.jump_password:
            jump_pkey = None
        jump_client = connect_ssh(
            args.jump_host,
            args.jump_user or args.user,
            port=args.jump_port,
            pkey=jump_pkey,
            password=args.jump_password,
            timeout=args.ssh_timeout,
        )

        conn = psycopg2.connect(
            host=args.pg_host,
            port=args.pg_port,
            dbname=args.pg_db,
            user=args.pg_user,
            password=args.pg_password,
            sslmode=args.pg_sslmode,
            connect_timeout=args.ssh_timeout,
        )
        servers = fetch_servers(conn, only_connected=True)
        conn.close()

        for server in servers:
            name = server.get("name") or server.get("hostname") or "?"
            host = server.get("default_ipaddr") or server.get("public_ipaddr") or "?"
            main_db = bool(server.get("main_db"))
            exec_fn = build_server_exec_fn(jump_client, args, server)
            if not exec_fn:
                print(f"\n--- {name} ({host}) main_db={main_db}: skip (no SSH path) ---")
                continue
            roles_text = read_server_roles_text(exec_fn)
            text = exec_fn(PORTAL_MANAGE_STATUS_COMMAND)
            result, detail = assess_portal_manage_for_server(roles_text, text, main_db=main_db)
            db_probe = _portal_manage_database_running(text) if main_db else None

            print(f"\n--- {name} ({host}) main_db={main_db} ---")
            print(f"Roles: {roles_text.strip() or '(empty)'}")
            print(f"Probe result: {result} — {detail}")
            if main_db:
                print(f"DB line parser (_portal_manage_database_running): {db_probe}")
            print("--- portal-manage status (raw) ---")
            print(text.rstrip())
            if main_db and result == "FAIL" and "database service" in detail.lower():
                print("--- lines touching database/postgres (for parser tuning) ---")
                for line in text.splitlines():
                    low = line.lower()
                    if "database" in low or "postgres" in low:
                        print(f"  | {line}")
    finally:
        if jump_client:
            jump_client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())