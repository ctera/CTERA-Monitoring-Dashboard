#!/usr/bin/env bash
# Run ON the monitoring host. Dumps raw portal-manage status for MainDB/app servers (same SSH path as infra_jobs).
# Usage: sudo -u ctera-monitoring ./scripts/diag_portal_manage.sh /path/to/environment-<id>.env
#    or: ENV_ID=3 sudo -u ctera-monitoring ./scripts/diag_portal_manage.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME="${1:-}"
ENV_ID="${ENV_ID:-}"

if [[ -z "${RUNTIME}" && -n "${ENV_ID}" ]]; then
  RUNTIME="${SCRIPT_DIR}/state/runtime_env/environment-${ENV_ID}.env"
fi
if [[ -z "${RUNTIME}" || ! -f "${RUNTIME}" ]]; then
  echo "Usage: $0 /path/to/environment-<id>.env" >&2
  echo "   or: ENV_ID=3 $0" >&2
  exit 2
fi

cd "${SCRIPT_DIR}"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/venv/bin/activate"

set -a
# shellcheck disable=SC1090
source "${RUNTIME}"
set +a

export FEATHERDASH_CONFIG="${RUNTIME}"

# shellcheck disable=SC1091
source "${SCRIPT_DIR}/portal_maindb_tunnel.sh"
trap cleanup_portal_maindb_tunnel EXIT

echo "========== portal-manage diagnostic =========="
echo "Env: ${FEATHERDASH_ENV_NAME:-unknown}"
echo "VERSION: $(tr -d '\r\n' < "${SCRIPT_DIR}/VERSION" 2>/dev/null || echo unknown)"
echo ""

if ! setup_portal_maindb_tunnel; then
  echo "FAIL: MainDB tunnel setup failed (same as infra_jobs)." >&2
  exit 1
fi

export LOCAL_PGHOST LOCAL_PGPORT LOCAL_MAINDB_SSH_PORT
export PORTAL_TUNNEL_PRECONFIGURED SERVER_METRICS_JUMP_CONNECT_PORT

exec python3 "${SCRIPT_DIR}/scripts/diag_portal_manage.py"