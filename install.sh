#!/usr/bin/env bash
set -euo pipefail

# SNMP Lite Server installer & launcher
# - Verifies Python 3.8+
# - Finds an available HTTP/HTTPS port (default 8081+) and UDP trap port (default 1162+ or 162 if root)
# - Initializes snmp.env and self-signed TLS certificates (if openssl is available)
# - Starts trap_server.py and opens the Setup Wizard (#wizard)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== SNMP Lite Server Installer ==="

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required (Python 3.8+)." >&2
  exit 1
fi

python3 -c '
import sys
if sys.version_info < (3, 8):
    sys.exit(f"Error: Python 3.8+ required, found {sys.version.split()[0]}")
print(f"Python OK: {sys.version.split()[0]}")
'

find_free_tcp_port() {
  python3 - "$1" <<'PY'
import socket, sys
start = int(sys.argv[1])
for port in range(start, start + 100):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("0.0.0.0", port))
            print(port)
            sys.exit(0)
        except OSError:
            continue
sys.exit(1)
PY
}

find_free_udp_port() {
  python3 - "$1" <<'PY'
import socket, sys
start = int(sys.argv[1])
for port in range(start, start + 100):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind(("0.0.0.0", port))
            print(port)
            sys.exit(0)
        except OSError:
            continue
sys.exit(1)
PY
}

DEFAULT_HTTP_PORT="${HTTP_PORT:-8081}"
if [ "${EUID:-$(id -u)}" -eq 0 ]; then
  DEFAULT_TRAP_PORT="${TRAP_PORT:-162}"
else
  DEFAULT_TRAP_PORT="${TRAP_PORT:-1162}"
fi

HTTP_PORT="$(find_free_tcp_port "$DEFAULT_HTTP_PORT")" || {
  echo "Error: no free TCP port found starting at $DEFAULT_HTTP_PORT." >&2
  exit 1
}
TRAP_PORT="$(find_free_udp_port "$DEFAULT_TRAP_PORT")" || {
  echo "Error: no free UDP port found starting at $DEFAULT_TRAP_PORT." >&2
  exit 1
}

echo "Selected Web UI port : $HTTP_PORT"
echo "Selected Trap port   : $TRAP_PORT/udp"

if [ ! -f snmp.env ] && [ -f deploy/snmp.env.example ]; then
  cp deploy/snmp.env.example snmp.env
  chmod 600 snmp.env
  echo "Created snmp.env from deploy/snmp.env.example (chmod 600)."
fi

TLS_ARGS=()
SCHEME="http"
if [ -f cert.pem ] && [ -f key.pem ]; then
  TLS_ARGS=(--tls-cert "$SCRIPT_DIR/cert.pem" --tls-key "$SCRIPT_DIR/key.pem")
  SCHEME="https"
elif command -v openssl >/dev/null 2>&1; then
  echo "Generating self-signed TLS certificate (cert.pem / key.pem)..."
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$SCRIPT_DIR/key.pem" -out "$SCRIPT_DIR/cert.pem" \
    -days 825 -subj "/CN=snmp-lite" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
  chmod 600 "$SCRIPT_DIR/key.pem"
  TLS_ARGS=(--tls-cert "$SCRIPT_DIR/cert.pem" --tls-key "$SCRIPT_DIR/key.pem")
  SCHEME="https"
else
  echo "Note: openssl not found; starting over plain HTTP."
fi

WIZARD_URL="${SCHEME}://127.0.0.1:${HTTP_PORT}/#wizard"
echo ""
echo "Starting SNMP Lite Server..."
echo "Setup Wizard URL: $WIZARD_URL"
echo "(Press Ctrl+C to stop)"
echo ""

(
  sleep 1
  if command -v open >/dev/null 2>&1; then
    open "$WIZARD_URL" >/dev/null 2>&1 || true
  elif command -v xdg-open >/dev/null 2>&1 && [ -n "${DISPLAY:-}" ]; then
    xdg-open "$WIZARD_URL" >/dev/null 2>&1 || true
  fi
) &

exec python3 "$SCRIPT_DIR/trap_server.py" \
  --http-host 0.0.0.0 \
  --http-port "$HTTP_PORT" \
  --trap-port "$TRAP_PORT" \
  --db "$SCRIPT_DIR/traps.db" \
  "${TLS_ARGS[@]}"
