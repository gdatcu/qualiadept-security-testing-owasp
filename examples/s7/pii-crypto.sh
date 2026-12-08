#!/usr/bin/env bash
# S7 – over-fetching, password storage, secrets in URLs and logs
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
ALICE=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -s "$BASE/api/v1/users/1001" -H "Authorization: Bearer $ALICE"
show curl -i -s "$BASE/api/v1/users/2001" -H "Authorization: Bearer $ALICE"
ADMIN=$(login "$ADMIN_EMAIL" "$ADMIN_PW")
show curl -s "$BASE/api/v1/admin/password-audit" -H "Authorization: Bearer $ADMIN"
show curl -i -s "$BASE/api/v1/reports?api_key=fpk_alpha_1001_5c2e9a71d4"
sleep 0.3
show curl -s "$BASE/__lab/logs/access"
