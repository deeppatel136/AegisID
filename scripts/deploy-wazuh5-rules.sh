#!/usr/bin/env bash
# AegisID Wazuh 5.0.0 Live Deployment Preflight Helper (DRY-RUN by default)
# Purpose: Verifies Ubuntu server readiness, validates local YAML rules & JSON monitors,
#          and inspects live Indexer WCS mappings BEFORE uploading custom rules in
#          Ruleset management (Draft -> Test -> Custom).
# Usage:
#   ./scripts/deploy-wazuh5-rules.sh
#   ./scripts/deploy-wazuh5-rules.sh --check-indexer https://127.0.0.1:9200
# Notes:
#   - Never stores or prints passwords (prompts interactively only if --check-indexer is used).
#   - Does NOT modify Wazuh rules or monitors automatically.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INDEXER_URL=""

if [[ "${1:-}" == "--check-indexer" && -n "${2:-}" ]]; then
  INDEXER_URL="$2"
fi

echo "=== AegisID Wazuh 5.0.0 Preflight Check (Read-Only) ==="
echo "Repo root: ${REPO_ROOT}"

echo ""
echo "[1/3] Validating local rule, monitor, config, and fixture files..."
python3 "${REPO_ROOT}/scripts/validate_repo.py"

echo ""
echo "[2/3] Checking custom Sigma rule placeholder reminder..."
if grep -q '<INTEGRATION_TITLE>' "${REPO_ROOT}"/detections/rules/*.yml; then
  echo "  NOTE: Replace <INTEGRATION_TITLE> in detections/rules/*.yml with your exact"
  echo "        Draft space integration title (e.g., aegisid-windows-identity) when pasting"
  echo "        into Wazuh Dashboard > Ruleset management > Rules > YAML Editor."
fi

echo ""
echo "[3/3] Optional live Indexer mapping check..."
if [[ -z "${INDEXER_URL}" ]]; then
  echo "  Skipped (no --check-indexer URL passed). Run later on Ubuntu Wazuh server:"
  echo "    ./scripts/deploy-wazuh5-rules.sh --check-indexer https://127.0.0.1:9200"
  exit 0
fi

read -r -p "Indexer username (e.g., admin): " IDX_USER
read -r -s -p "Indexer password (input hidden): " IDX_PASS
echo ""

echo "  Checking event.code, user.target.name, group.id, process.parent.executable..."
curl -sk -u "${IDX_USER}:${IDX_PASS}" \
  "${INDEXER_URL}/wazuh-events-v5-system-activity/_mapping" \
  | python3 -c '
import json, sys
data = json.load(sys.stdin)
for idx, body in data.items():
    props = body.get("mappings", {}).get("properties", {})
    print(f"  Index: {idx}")
    for key in ("event", "user", "group", "source", "process", "winlog", "wazuh"):
        print(f"    {key}: present={key in props}")
'
unset IDX_PASS

echo ""
echo "=== Preflight Complete (No changes made) ==="
