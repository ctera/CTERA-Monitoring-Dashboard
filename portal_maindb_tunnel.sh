#!/usr/bin/env bash
# Shared SSH tunnel to MainDB Postgres (+ local forward for MainDB SSH).
# Source from portal_jobs.sh / infra_jobs.sh after loading runtime env.

if ! declare -F require_var >/dev/null 2>&1; then
  require_var() {
    local name="$1"
    if [[ -z "${!name:-}" ]]; then
      echo "Missing required environment variable: ${name}" >&2
      return 1
    fi
  }
fi

PORTAL_TUNNEL_SOCKET=""
PORTAL_TUNNEL_TARGET=""
PORTAL_JUMP_SOCKET=""
PORTAL_JUMP_TARGET=""
PORTAL_REMOTE_TUNNEL_PID=""
PORTAL_TUNNEL_PRECONFIGURED=""
LOCAL_PGHOST="${PGHOST:-}"
LOCAL_PGPORT="${PGPORT:-5432}"
LOCAL_MAINDB_SSH_PORT=""
SERVER_METRICS_JUMP_HOST="${SERVER_METRICS_JUMP_HOST:-}"
SERVER_METRICS_JUMP_USER="${SERVER_METRICS_JUMP_USER:-}"

cleanup_portal_maindb_tunnel() {
  if [[ -n "${PORTAL_REMOTE_TUNNEL_PID}" && -n "${PORTAL_JUMP_SOCKET}" && -n "${PORTAL_JUMP_TARGET}" ]]; then
    ssh -S "${PORTAL_JUMP_SOCKET}" "${PORTAL_JUMP_TARGET}" "kill ${PORTAL_REMOTE_TUNNEL_PID} >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
  fi
  if [[ -n "${PORTAL_TUNNEL_SOCKET}" ]]; then
    ssh -S "${PORTAL_TUNNEL_SOCKET}" -O exit "${PORTAL_TUNNEL_TARGET}" >/dev/null 2>&1 || true
    rm -f "${PORTAL_TUNNEL_SOCKET}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${PORTAL_JUMP_SOCKET}" ]]; then
    ssh -S "${PORTAL_JUMP_SOCKET}" -O exit "${PORTAL_JUMP_TARGET}" >/dev/null 2>&1 || true
    rm -f "${PORTAL_JUMP_SOCKET}" >/dev/null 2>&1 || true
  fi
}

_portal_wait_tcp_listen() {
  local host="$1"
  local port="$2"
  local max_wait="${3:-30}"
  local i=0
  while (( i < max_wait )); do
    if timeout 1 bash -c "echo >/dev/tcp/${host}/${port}" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
    i=$((i + 1))
  done
  return 1
}

_portal_choose_free_port() {
  local py=""
  if [[ -n "${VIRTUAL_ENV:-}" && -x "${VIRTUAL_ENV}/bin/python" ]]; then
    py="${VIRTUAL_ENV}/bin/python"
  elif command -v python3 >/dev/null 2>&1; then
    py="python3"
  elif command -v python >/dev/null 2>&1; then
    py="python"
  fi
  if [[ -n "${py}" ]]; then
    "${py}" - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
    return
  fi
  echo "Could not find python/python3 to choose a free local port." >&2
  return 1
}

# Jump hop: password (when set), else JUMP_KEY, else ROOT_KEY when the same key is on the jump (Azure/bootstrap).
_portal_effective_jump_key() {
  if [[ -n "${JUMP_SSH_PASSWORD:-}" ]]; then
    echo ""
    return 0
  fi
  if [[ -n "${JUMP_KEY:-}" && -r "${JUMP_KEY}" ]]; then
    echo "${JUMP_KEY}"
    return 0
  fi
  if [[ -n "${ROOT_KEY:-}" && -r "${ROOT_KEY}" ]]; then
    echo "${ROOT_KEY}"
    return 0
  fi
  echo ""
  return 1
}

_portal_jump_ssh() {
  local extra=("$@")
  local jump_identity
  jump_identity="$(_portal_effective_jump_key)"
  local common=(
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
  )
  if [[ -n "${jump_identity}" ]]; then
    ssh "${common[@]}" -o BatchMode=yes -o IdentitiesOnly=yes -i "${jump_identity}" "${extra[@]}"
    return $?
  fi
  if [[ -n "${JUMP_SSH_PASSWORD:-}" ]]; then
    if ! command -v sshpass >/dev/null 2>&1; then
      echo "Jump host requires a password but sshpass is not installed. Upload a jump-host SSH key, run Save and Run Bootstrap, or install sshpass on this host." >&2
      return 1
    fi
    SSHPASS="${JUMP_SSH_PASSWORD}" sshpass -e ssh "${common[@]}" \
      -o PreferredAuthentications=password,keyboard-interactive \
      -o PubkeyAuthentication=no \
      "${extra[@]}"
    return $?
  fi
  echo "Jump SSH needs JUMP_KEY, JUMP_SSH_PASSWORD, or ROOT_KEY when the same key is installed on the jump. (${JUMP_SSH_USER}@${JUMP_HOST})" >&2
  return 1
}

# Remote end of MainDB SSH -L forwards (from the MainDB-side SSH session). Many cloud VMs do not
# listen on loopback for sshd; PGHOST:SERVER_SSH_PORT still reaches the same host.
_portal_maindb_ssh_loopback_target() {
  echo "${PGHOST}"
}

setup_portal_maindb_tunnel() {
  LOCAL_PGHOST="${PGHOST}"
  LOCAL_PGPORT="${PGPORT}"
  LOCAL_MAINDB_SSH_PORT=""
  unset SERVER_METRICS_JUMP_CONNECT_PORT
  local maindb_ssh_fwd_target
  maindb_ssh_fwd_target="$(_portal_maindb_ssh_loopback_target)"

  if [[ "${JUMP_HOST_ENABLED}" =~ ^(1|true|yes|on)$ ]]; then
    require_var JUMP_HOST
    require_var JUMP_SSH_USER
    if [[ -z "$(_portal_effective_jump_key)" ]] && [[ -z "${JUMP_SSH_PASSWORD:-}" ]]; then
      echo "Jump SSH credentials missing: set JUMP_KEY, JUMP_SSH_PASSWORD, or ROOT_KEY (same key on jump) in the portal runtime env." >&2
      return 1
    fi
    LOCAL_PGPORT="$(_portal_choose_free_port)"
    LOCAL_MAINDB_SSH_PORT="$(_portal_choose_free_port)"
    if [[ "${MAINDB_VIA_JUMP_PRECONFIGURED}" =~ ^(1|true|yes|on)$ ]]; then
      require_var MAINDB_JUMP_USERNAME
      local REMOTE_BOOTSTRAP_LOG
      # Must not be `local`: values are expanded inside "$(ssh ...)" and empty locals break -L forwards.
      REMOTE_PGPORT="$(_portal_choose_free_port)"
      REMOTE_MAINDB_SSH_PORT="$(_portal_choose_free_port)"
      if [[ -z "${REMOTE_PGPORT}" || -z "${REMOTE_MAINDB_SSH_PORT}" ]]; then
        echo "Could not allocate remote tunnel ports on the jump host." >&2
        return 1
      fi
      PORTAL_JUMP_SOCKET="/tmp/ctera-monitoring-dashboard-jump-${RANDOM}-${RANDOM}.sock"
      PORTAL_JUMP_TARGET="${JUMP_SSH_USER}@${JUMP_HOST}"
      _portal_jump_ssh -M -S "${PORTAL_JUMP_SOCKET}" -fnNT \
        -o ExitOnForwardFailure=yes \
        -p "${JUMP_SSH_PORT}" \
        "${PORTAL_JUMP_TARGET}" || return 1

      REMOTE_BOOTSTRAP_LOG="/tmp/ctera-monitoring-main-db-hop-${RANDOM}-${RANDOM}.log"
      PORTAL_REMOTE_TUNNEL_PID="$(
        ssh -S "${PORTAL_JUMP_SOCKET}" "${PORTAL_JUMP_TARGET}" "bash -lc '
          log=${REMOTE_BOOTSTRAP_LOG@Q}
          inner_ssh=\"ssh -o BatchMode=yes -o PreferredAuthentications=publickey -o PasswordAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p ${SERVER_SSH_PORT@Q} -N -L 127.0.0.1:${REMOTE_PGPORT}:127.0.0.1:${PGPORT} -L 127.0.0.1:${REMOTE_MAINDB_SSH_PORT}:${maindb_ssh_fwd_target@Q}:${SERVER_SSH_PORT} ${MAINDB_JUMP_USERNAME}@${PGHOST}\"
          if [ ${MAINDB_JUMP_USERNAME@Q} = root ]; then
            nohup bash -lc \"\$inner_ssh\" >\"\$log\" 2>&1 < /dev/null &
          elif command -v sudo >/dev/null 2>&1; then
            nohup sudo -n -u ${MAINDB_JUMP_USERNAME@Q} bash -lc \"\$inner_ssh\" >\"\$log\" 2>&1 < /dev/null &
          else
            nohup su - ${MAINDB_JUMP_USERNAME@Q} -c \"\$inner_ssh\" >\"\$log\" 2>&1 < /dev/null &
          fi
          pid=\$!
          for _ in \$(seq 1 20); do
            if command -v ss >/dev/null 2>&1; then
              ss -ltn | grep -q \":${REMOTE_PGPORT} \" && ss -ltn | grep -q \":${REMOTE_MAINDB_SSH_PORT} \" && { echo \$pid; exit 0; }
            else
              netstat -ltn 2>/dev/null | grep -q \":${REMOTE_PGPORT} \" && netstat -ltn 2>/dev/null | grep -q \":${REMOTE_MAINDB_SSH_PORT} \" && { echo \$pid; exit 0; }
            fi
            sleep 1
          done
          cat \"\$log\" >&2 || true
          kill \$pid >/dev/null 2>&1 || true
          exit 1
        '" | tr -d '\r'
      )"
      if [[ -z "${PORTAL_REMOTE_TUNNEL_PID}" ]]; then
        echo "Could not establish the jump host's preconfigured SSH hop to MainDB." >&2
        return 1
      fi

      PORTAL_TUNNEL_SOCKET="/tmp/ctera-monitoring-dashboard-local-${RANDOM}-${RANDOM}.sock"
      PORTAL_TUNNEL_TARGET="${PORTAL_JUMP_TARGET}"
      _portal_jump_ssh -M -S "${PORTAL_TUNNEL_SOCKET}" -fnNT \
        -o ExitOnForwardFailure=yes \
        -p "${JUMP_SSH_PORT}" \
        -L "127.0.0.1:${LOCAL_PGPORT}:127.0.0.1:${REMOTE_PGPORT}" \
        -L "127.0.0.1:${LOCAL_MAINDB_SSH_PORT}:127.0.0.1:${REMOTE_MAINDB_SSH_PORT}" \
        "${PORTAL_TUNNEL_TARGET}" || return 1
      PORTAL_TUNNEL_PRECONFIGURED="true"
    else
      PORTAL_TUNNEL_SOCKET="/tmp/ctera-monitoring-dashboard-${RANDOM}-${RANDOM}.sock"
      PORTAL_TUNNEL_TARGET="${SERVER_SSH_USER}@${PGHOST}"
      local PROXY_CMD jump_identity
      jump_identity="$(_portal_effective_jump_key)"
      if [[ -n "${jump_identity}" ]]; then
        PROXY_CMD="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i ${jump_identity} -p ${JUMP_SSH_PORT} -W %h:%p ${JUMP_SSH_USER}@${JUMP_HOST}"
      elif [[ -n "${JUMP_SSH_PASSWORD:-}" && -x "$(command -v sshpass)" ]]; then
        # OpenSSH runs ProxyCommand as: sh -c "exec $ProxyCommand" — leading VAR=value breaks when the password contains "=".
        PROXY_CMD="sshpass -p ${JUMP_SSH_PASSWORD@Q} ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p ${JUMP_SSH_PORT} -W %h:%p ${JUMP_SSH_USER}@${JUMP_HOST}"
      else
        echo "Jump ProxyCommand needs JUMP_KEY, ROOT_KEY (same key on jump), or JUMP_SSH_PASSWORD+sshpass." >&2
        return 1
      fi
      ssh -M -S "${PORTAL_TUNNEL_SOCKET}" -fnNT \
        -o BatchMode=yes \
        -o ExitOnForwardFailure=yes \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o IdentitiesOnly=yes \
        -o ProxyCommand="${PROXY_CMD}" \
        -p "${SERVER_SSH_PORT}" \
        -i "${ROOT_KEY}" \
        -L "127.0.0.1:${LOCAL_PGPORT}:127.0.0.1:${PGPORT}" \
        -L "127.0.0.1:${LOCAL_MAINDB_SSH_PORT}:${maindb_ssh_fwd_target}:${SERVER_SSH_PORT}" \
        "${PORTAL_TUNNEL_TARGET}" || return 1
    fi
    LOCAL_PGHOST="127.0.0.1"
    SERVER_METRICS_JUMP_HOST="127.0.0.1"
    SERVER_METRICS_JUMP_USER="${SERVER_SSH_USER}"
  elif [[ -n "${ROOT_KEY:-}" && -r "${ROOT_KEY}" ]]; then
    LOCAL_PGPORT="$(_portal_choose_free_port)"
    LOCAL_MAINDB_SSH_PORT="$(_portal_choose_free_port)"
    PORTAL_TUNNEL_SOCKET="/tmp/ctera-monitoring-dashboard-${RANDOM}-${RANDOM}.sock"
    PORTAL_TUNNEL_TARGET="${SERVER_SSH_USER}@${PGHOST}"
    ssh -M -S "${PORTAL_TUNNEL_SOCKET}" -fnNT \
      -o BatchMode=yes \
      -o ExitOnForwardFailure=yes \
      -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null \
      -o IdentitiesOnly=yes \
      -p "${SERVER_SSH_PORT}" \
      -i "${ROOT_KEY}" \
      -L "127.0.0.1:${LOCAL_PGPORT}:127.0.0.1:${PGPORT}" \
      -L "127.0.0.1:${LOCAL_MAINDB_SSH_PORT}:${maindb_ssh_fwd_target}:${SERVER_SSH_PORT}" \
      "${PORTAL_TUNNEL_TARGET}" || return 1
    LOCAL_PGHOST="127.0.0.1"
    # Paramiko jump: direct to MainDB SSH (manual ssh -p PORT user@PGHOST). Tunneled 127.0.0.1
    # local port still works; the remote -L target uses PGHOST (see _portal_maindb_ssh_loopback_target).
    SERVER_METRICS_JUMP_HOST="${PGHOST}"
    SERVER_METRICS_JUMP_USER="${SERVER_SSH_USER}"
    SERVER_METRICS_JUMP_CONNECT_PORT="${SERVER_SSH_PORT}"
    echo "MainDB Postgres via SSH tunnel (${PORTAL_TUNNEL_TARGET} -> remote 127.0.0.1:${PGPORT}, local ${LOCAL_PGHOST}:${LOCAL_PGPORT})"
  else
    echo "ERROR: MainDB Postgres must be reached via SSH to localhost on MainDB (ROOT_KEY missing or unreadable: ${ROOT_KEY:-unset})." >&2
    echo "Run Save and Run Bootstrap for this portal environment, then retry." >&2
    return 1
  fi

  if [[ "${LOCAL_PGHOST}" == "127.0.0.1" ]]; then
    if ! _portal_wait_tcp_listen "127.0.0.1" "${LOCAL_PGPORT}" 40; then
      echo "Local Postgres forward not listening on 127.0.0.1:${LOCAL_PGPORT} after tunnel setup." >&2
      return 1
    fi
    if [[ -n "${LOCAL_MAINDB_SSH_PORT:-}" ]]; then
      if ! _portal_wait_tcp_listen "127.0.0.1" "${LOCAL_MAINDB_SSH_PORT}" 40; then
        echo "Local MainDB SSH forward not listening on 127.0.0.1:${LOCAL_MAINDB_SSH_PORT} after tunnel setup." >&2
        return 1
      fi
    fi
  fi

  PG_SSLMODE="${PG_SSLMODE:-disable}"
  unset PGSSLMODE PGSSLCERT PGSSLKEY PGSSLROOTCERT PGSSLCRL

  export LOCAL_PGHOST
  export PG_SSLMODE
  export PGSSLMODE="${PG_SSLMODE}"
  export LOCAL_PGPORT
  export LOCAL_MAINDB_SSH_PORT
  export SERVER_METRICS_JUMP_HOST
  export SERVER_METRICS_JUMP_USER
  if [[ -n "${SERVER_METRICS_JUMP_CONNECT_PORT:-}" ]]; then
    export SERVER_METRICS_JUMP_CONNECT_PORT
  fi
  if [[ -n "${PORTAL_TUNNEL_SOCKET:-}" ]]; then
    export PORTAL_TUNNEL_SOCKET
  fi
  if [[ -n "${PORTAL_TUNNEL_TARGET:-}" ]]; then
    export PORTAL_TUNNEL_TARGET
  fi
  if [[ -n "${PORTAL_TUNNEL_PRECONFIGURED:-}" ]]; then
    export PORTAL_TUNNEL_PRECONFIGURED
  fi
  return 0
}
