#!/usr/bin/env bash
set -euo pipefail

# Generate an ephemeral signing secret inside the single container if the operator
# did not supply one, so Express <-> FastAPI loopback calls stay authenticated.
if [ -z "${AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET:-}" ]; then
  AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  export AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET
fi

# Start private EvoOntology + RBAC MCP Gateway on loopback only (never exposed externally)
uvicorn gateway.server:app \
  --host 127.0.0.1 \
  --port 8088 \
  --workers 1 \
  --log-level "${EVO_LOG_LEVEL:-info}" &
EVO_PID=$!

# Start public Governance Console + SSO/RBAC API + signed /mcp & /api/evo proxy
npx tsx server.ts &
NODE_PID=$!

cleanup() {
  kill -TERM "$NODE_PID" "$EVO_PID" 2>/dev/null || true
  wait "$NODE_PID" "$EVO_PID" 2>/dev/null || true
}
trap cleanup SIGINT SIGTERM

# Exit container if either process terminates unexpectedly
wait -n "$EVO_PID" "$NODE_PID"
EXIT_CODE=$?
cleanup
exit "$EXIT_CODE"
