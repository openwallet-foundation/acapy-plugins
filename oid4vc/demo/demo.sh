#!/usr/bin/env bash
# Compose wrapper for the demo: passes the public (ngrok) URL to every container.
#
# "up" finds the URL once, then exports it as PUBLIC_URL for docker-compose.yaml:
#   - PUBLIC_URL already set in the environment or in .env (a fixed ngrok domain): used as is.
#   - otherwise: starts ngrok first and reads the URL of its "issuer" tunnel.
# Every other command is passed to compose unchanged.
#
# Usage: ./demo.sh up [options]     e.g. ./demo.sh up -d --build
#        ./demo.sh down [options]   e.g. ./demo.sh down -v
#        ./demo.sh <any compose command>   e.g. ./demo.sh logs -f issuer
set -euo pipefail
cd "$(dirname "$0")"

NGROK_API=${NGROK_API:-http://localhost:4040}
WAIT_ATTEMPTS=${WAIT_ATTEMPTS:-30}
WAIT_INTERVAL=${WAIT_INTERVAL:-2}

if [[ -z "${COMPOSE:-}" ]]; then
  if command -v docker >/dev/null 2>&1; then
    COMPOSE="docker compose"
  else
    COMPOSE="podman compose"
  fi
fi

# Only "up" needs the real URL, but the compose file requires PUBLIC_URL for every command.
if [[ "${1:-}" != "up" ]]; then
  PUBLIC_URL=${PUBLIC_URL:-unused} exec $COMPOSE "$@"
fi
shift

if [[ -z "${PUBLIC_URL:-}" && -f .env ]]; then
  PUBLIC_URL=$(sed -n 's/^PUBLIC_URL=//p' .env | tail -n 1 | tr -d "\"'")
fi

if [[ -z "${PUBLIC_URL:-}" ]]; then
  for tool in curl jq; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required to look up the ngrok URL" >&2; exit 1; }
  done

  # ngrok has no PUBLIC_URL of its own, so it can start before the URL is known.
  PUBLIC_URL=placeholder $COMPOSE up -d ngrok

  echo "Waiting for the 'issuer' ngrok tunnel..." >&2
  for attempt in $(seq 1 "$WAIT_ATTEMPTS"); do
    PUBLIC_URL=$(curl --silent "${NGROK_API}/api/tunnels" \
      | jq -r '.tunnels[]? | select(.name == "issuer") | .public_url // empty' 2>/dev/null || true)
    [[ -n "$PUBLIC_URL" ]] && break
    sleep "$WAIT_INTERVAL"
  done
  if [[ -z "$PUBLIC_URL" ]]; then
    echo "No 'issuer' tunnel at ${NGROK_API}/api/tunnels. Check NGROK_AUTHTOKEN and: $COMPOSE logs ngrok" >&2
    exit 1
  fi
fi

export PUBLIC_URL=${PUBLIC_URL%/}
echo "PUBLIC_URL: $PUBLIC_URL"

exec $COMPOSE up "$@"
