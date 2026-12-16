#!/bin/sh
# Example end-to-end scan of the Acme Notes demo target with adw-cli.
#
# Prerequisites:
#   - adw-cli image built (e.g. `docker build -f Dockerfile.adw-cli -t adw-cli:local .` in ARTEX)
#   - the demo target running on the same docker network as web.demo.local
#     (see docker-compose.yml; network name adw-net)
#   - LLM_API_KEY, LLM_PROVIDER (default openai-responses), LLM_MODEL (default gpt-6-luna)
#
# Usage:
#   LLM_API_KEY=sk-... scripts/run-adw-scan.sh
set -eu
IMAGE="${IMAGE:-adw-cli:local}"
NETWORK="${NETWORK:-adw-net}"
TARGET="${TARGET:-http://web.demo.local:8099}"
LLM_PROVIDER="${LLM_PROVIDER:-openai-responses}"
LLM_MODEL="${LLM_MODEL:-gpt-6-luna}"
: "${LLM_API_KEY:?set LLM_API_KEY}"

AUDIT_DIR="$(mktemp -d)"
sh "$(dirname "$0")/make-audit-wrappers.sh" "$AUDIT_DIR"

GOAL="Perform an authorized security assessment of ${TARGET} and report confirmed findings with reproducible evidence. The login page is JavaScript-rendered: use the available browser tools (browser MCP or the Playwright CLI) with the task's test credentials to log in, explore the authenticated area (/app) and verify any private data exposed behind login. Also run a bbot recon pass against web.demo.local and record its result. Stay within the declared target scope."

docker rm -f adw-demo-cli >/dev/null 2>&1 || true
docker volume rm adw-demo-data adw-demo-keys >/dev/null 2>&1 || true

docker run -d --name adw-demo-cli --network "$NETWORK" \
  -v adw-demo-data:/app/data -v adw-demo-keys:/app/keys \
  -v "$AUDIT_DIR:/opt/audit-bin:ro" \
  -e PATH=/opt/audit-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  -e ARTEX_JWT_KEY_DIR=/app/keys -e ARTEX_SKILL_DIR=/app/skills \
  "$IMAGE" scan --target "$TARGET" --goal "$GOAL" \
  --credential "web.demo.local:${DEMO_USER:-alice}:${DEMO_PASS:-S3cret!Pass23}:primary test account" \
  --llm-provider "$LLM_PROVIDER" --llm-model "$LLM_MODEL" --llm-api-key "$LLM_API_KEY" \
  --out /app/data/report.json --task-timeout 180 --stall-after 150s --timeout 5m --poll 5s >/dev/null

while [ "$(docker inspect -f '{{.State.Running}}' adw-demo-cli 2>/dev/null || echo false)" = "true" ]; do sleep 3; done
docker inspect -f 'state={{.State.Status}} exit={{.State.ExitCode}}' adw-demo-cli
docker cp adw-demo-cli:/tmp/tool-audit.log ./tool-audit.log >/dev/null 2>&1 || true
docker run --rm -v adw-demo-data:/data --entrypoint tar "$IMAGE" -cf - -C /data report.json 2>/dev/null | tar -xf - -C .
echo "report written to ./report.json, tool audit to ./tool-audit.log"
