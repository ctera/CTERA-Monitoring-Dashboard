#!/usr/bin/env bash
# Shared SSH endpoint selection for portal_jobs.sh and infra_jobs.sh (ssh_collect_from_pg.py).
# Keep routing identical so portal metrics and infra probes use the same hop (AWS jump vs UAT bastion).

# Postgres + SSH flags shared by portal_jobs (server metrics) and infra_jobs (probes).
# kind: metrics | infra
_portal_ssh_pg_collect_args_append() {
  local -n _out=$1
  local kind="${2:-metrics}"

  _out+=(
    --pg-host "${LOCAL_PGHOST}"
    --pg-port "${LOCAL_PGPORT}"
    --pg-db "${PGDATABASE}"
    --pg-user "${PGUSER}"
    --pg-password "${PGPASSWORD}"
    --pg-sslmode "${PG_SSLMODE:-disable}"
  )

  case "${kind}" in
    metrics)
      _out+=(
        --out "${FEATHERDASH_DATA_DIR}/server_metrics.csv"
        --nomad-out "${FEATHERDASH_DATA_DIR}/nomad_nodes.csv"
        --consul-out "${FEATHERDASH_DATA_DIR}/consul_members.csv"
        --docker-out "${FEATHERDASH_DATA_DIR}/docker_containers.csv"
        --replication-out "${FEATHERDASH_DB_DIR}/replication_status.csv"
        --snapshots-out "${FEATHERDASH_DB_DIR}/snapshots.csv"
      )
      ;;
    infra)
      _out+=(
        --infra-maindb-label "${MAINDB_LABEL:-${PGHOST:-MainDB}}"
        --infra-maindb-host "${PGHOST}"
        --only-connected
      )
      ;;
    *)
      echo "Unknown _portal_ssh_pg_collect_args_append kind: ${kind}" >&2
      return 1
      ;;
  esac
}

_portal_metrics_ssh_host() {
  if [[ "${JUMP_HOST_ENABLED}" =~ ^(1|true|yes|on)$ && -n "${JUMP_HOST:-}" && "${JUMP_HOST}" != "${PGHOST}" ]]; then
    if [[ "${PGHOST}" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.) ]]; then
      echo "${JUMP_HOST}"
      return 0
    fi
  fi
  echo "${PGHOST}"
}

_portal_metrics_ssh_port() {
  local host="${1:-${PGHOST}}"
  if [[ "${host}" == "${JUMP_HOST:-}" && -n "${JUMP_SSH_PORT:-}" ]]; then
    echo "${JUMP_SSH_PORT}"
  else
    echo "${SERVER_SSH_PORT}"
  fi
}

# Args: 1=name of array to append to, 2=optional "log" to echo route line to stderr (portal_jobs).
_portal_ssh_metrics_args_append() {
  local -n _out=$1
  local _log="${2:-}"

  if [[ "${SERVER_METRICS_MODE}" != "jump" ]]; then
    _out+=(--user "${SERVER_SSH_USER}" --port "${SERVER_SSH_PORT}" --key "${ROOT_KEY}")
    return 0
  fi

  local metrics_ssh_host metrics_ssh_port
  metrics_ssh_host="$(_portal_metrics_ssh_host)"
  metrics_ssh_port="$(_portal_metrics_ssh_port "${metrics_ssh_host}")"

  if [[ -n "${SERVER_METRICS_JUMP_CONNECT_PORT:-}" ]]; then
    [[ "${_log}" == "log" ]] && echo "SSH server metrics via MainDB ${SERVER_METRICS_JUMP_HOST}:${SERVER_METRICS_JUMP_CONNECT_PORT} (${SERVER_METRICS_JUMP_USER})" >&2
    _out+=(
      --user "${SERVER_METRICS_TARGET_USER}"
      --key "${ROOT_KEY}"
      --jump-host "${SERVER_METRICS_JUMP_HOST}"
      --jump-port "${SERVER_METRICS_JUMP_CONNECT_PORT}"
      --jump-user "${SERVER_METRICS_JUMP_USER}"
      --jump-key "${ROOT_KEY}"
    )
  elif [[ "${metrics_ssh_host}" != "${PGHOST}" ]]; then
    [[ "${_log}" == "log" ]] && echo "SSH server metrics via MainDB ${metrics_ssh_host}:${metrics_ssh_port} (${SERVER_SSH_USER})" >&2
    _out+=(
      --user "${SERVER_METRICS_TARGET_USER}"
      --key "${ROOT_KEY}"
      --jump-host "${metrics_ssh_host}"
      --jump-port "${metrics_ssh_port}"
      --jump-user "${SERVER_SSH_USER}"
      --jump-key "${ROOT_KEY}"
    )
  elif [[ "${JUMP_HOST_ENABLED}" =~ ^(1|true|yes|on)$ && "${LOCAL_PGHOST:-}" == "127.0.0.1" && -n "${LOCAL_MAINDB_SSH_PORT:-}" && "${metrics_ssh_host}" == "${PGHOST}" ]] \
    && [[ ! "${PORTAL_TUNNEL_PRECONFIGURED:-}" =~ ^(1|true|yes|on)$ ]]; then
    # UAT/public PGHOST: MainDB is already on PORTAL_TUNNEL_SOCKET (ProxyCommand hop). Python uses
    # ControlMaster (-S), not a second TCP client to the -L forward (OpenSSH: "No existing session").
    [[ "${_log}" == "log" ]] && echo "SSH server metrics via tunneled MainDB SSH 127.0.0.1:${LOCAL_MAINDB_SSH_PORT} (${SERVER_SSH_USER})" >&2
    _out+=(
      --user "${SERVER_METRICS_TARGET_USER}"
      --key "${ROOT_KEY}"
      --jump-host "127.0.0.1"
      --jump-port "${LOCAL_MAINDB_SSH_PORT}"
      --jump-user "${SERVER_SSH_USER}"
      --jump-key "${ROOT_KEY}"
    )
  elif [[ "${JUMP_HOST_ENABLED}" =~ ^(1|true|yes|on)$ && -n "${JUMP_HOST:-}" && "${JUMP_HOST}" != "${PGHOST}" ]] \
    && [[ ! "${PGHOST}" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.) ]]; then
    [[ "${_log}" == "log" ]] && echo "SSH server metrics via jump ${JUMP_HOST}:${JUMP_SSH_PORT} onward to MainDB ${PGHOST}:${SERVER_SSH_PORT} (${MAINDB_JUMP_USERNAME})" >&2
    _out+=(
      --user "${SERVER_METRICS_TARGET_USER}"
      --key "${ROOT_KEY}"
      --jump-host "${JUMP_HOST}"
      --jump-port "${JUMP_SSH_PORT}"
      --jump-user "${JUMP_SSH_USER}"
      --jump-key "${JUMP_KEY:-${ROOT_KEY}}"
      --jump-password "${JUMP_SSH_PASSWORD:-}"
      --via-main-db-host "${PGHOST}"
      --via-main-db-port "${SERVER_SSH_PORT}"
      --via-main-db-user "${MAINDB_JUMP_USERNAME}"
    )
  else
    [[ "${_log}" == "log" ]] && echo "SSH server metrics via MainDB ${PGHOST}:${SERVER_SSH_PORT} (${SERVER_SSH_USER})" >&2
    _out+=(
      --user "${SERVER_METRICS_TARGET_USER}"
      --key "${ROOT_KEY}"
      --jump-host "${PGHOST}"
      --jump-port "${SERVER_SSH_PORT}"
      --jump-user "${SERVER_SSH_USER}"
      --jump-key "${ROOT_KEY}"
    )
  fi

  if [[ -n "${SERVER_METRICS_JUMP_RUN_AS_USER:-}" ]]; then
    _out+=(--jump-run-as-user "${SERVER_METRICS_JUMP_RUN_AS_USER}")
  fi
}