#!/usr/bin/env bash
set -euo pipefail

BASE=http://localhost:8000

echo "Issue a capability token (write):"
curl -s -X POST -H "Content-Type: application/json" -H "X-Admin-Secret: demo-admin-secret" \
  -d '{"template_key":"CAP_WRITE_RECORD","ttl_minutes":120}' ${BASE}/admin/issue_capability | jq .

echo
echo "Store a record using named capability (CAP_WRITE_RECORD):"
curl -s -X POST ${BASE}/api/vault/store \
  -H "Content-Type: application/json" \
  -H "X-Capability-Code: CAP_WRITE_RECORD" \
  -d '{"username":"alice","ssn":"123-45-6789","credit_card":"4111-1111-1111-1111"}' | jq .

echo
echo "Retrieve record (reads require CAP_READ_RECORD):"
curl -s -H "X-Capability-Code: CAP_READ_RECORD" ${BASE}/api/vault/retrieve/alice | jq .

echo
echo "Demo SQLi detection (safe):"
curl -s -X POST ${BASE}/demo/attempt -H "Content-Type: application/json" -d '{"input":"\' OR 1=1 --"}' | jq .

echo
echo "Tail detection log (if any):"
tail -n 50 sqli_attempts.log || true
