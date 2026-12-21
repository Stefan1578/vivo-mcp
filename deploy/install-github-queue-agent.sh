#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this installer as root." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT_SRC="${ROOT}/src/github-queue-agent.js"
UNIT_SRC="${ROOT}/deploy/vivo-mcp-github-queue.service"
ENV_FILE="/etc/vivo-mcp/github-queue.env"

[[ -f "${AGENT_SRC}" && -f "${UNIT_SRC}" ]] || {
  echo "Run this script from a complete vivo-mcp checkout." >&2
  exit 1
}
systemctl is-active --quiet vivo-mcp.service || {
  echo "vivo-mcp.service must be active before installing the queue agent." >&2
  exit 1
}
[[ -s /etc/vivo-mcp/bearer.token ]] || {
  echo "Missing /etc/vivo-mcp/bearer.token." >&2
  exit 1
}
[[ -f /opt/vivo-mcp/node_modules/@modelcontextprotocol/sdk/client/streamableHttp.js ]] || {
  echo "MCP SDK client not found under /opt/vivo-mcp/node_modules." >&2
  exit 1
}

read -r -p "GitHub fine-grained token (repository Issues read/write only): " -s GH_TOKEN
printf '\n'
[[ ${#GH_TOKEN} -ge 20 ]] || { echo "Token looks invalid." >&2; exit 1; }

install -D -m 0644 "${AGENT_SRC}" /opt/vivo-mcp/src/github-queue-agent.js
install -D -m 0644 "${UNIT_SRC}" /etc/systemd/system/vivo-mcp-github-queue.service
install -d -m 0700 /etc/vivo-mcp
umask 077
cat > "${ENV_FILE}" <<EOF
GH_OWNER=Stefan1578
GH_REPO=vivo-mcp
GH_TOKEN=${GH_TOKEN}
VIVO_MCP_URL=http://127.0.0.1:8765/mcp
MCP_TOKEN_FILE=/etc/vivo-mcp/bearer.token
POLL_MS=5000
EOF
unset GH_TOKEN
chmod 0600 "${ENV_FILE}"

systemctl daemon-reload
systemctl enable --now vivo-mcp-github-queue.service
sleep 2
systemctl --no-pager --full status vivo-mcp-github-queue.service
