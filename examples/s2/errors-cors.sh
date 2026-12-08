#!/usr/bin/env bash
# S2 – verbose errors and CORS with credentials
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
TOKEN=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -i -s "$BASE/api/v1/reports/abc" -H "Authorization: Bearer $TOKEN"
show curl -s -o /dev/null -D - "$BASE/api/v1/reports" -H "Authorization: Bearer $TOKEN" -H "Origin: https://evil.example"
show curl -i -s -X OPTIONS "$BASE/api/v1/reports" -H "Origin: https://evil.example" -H "Access-Control-Request-Method: DELETE"
