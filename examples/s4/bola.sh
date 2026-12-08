#!/usr/bin/env bash
# S4 – BOLA / IDOR across tenants
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
ALICE=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -s "$BASE/api/v1/reports" -H "Authorization: Bearer $ALICE"
show curl -i -s "$BASE/api/v1/reports/1043402" -H "Authorization: Bearer $ALICE"
show curl -i -s "$BASE/api/v1/invoices/b7e1d9a4-6c3f-4f2b-8e5a-0a9c3d7e2f11" -H "Authorization: Bearer $ALICE"
show curl -i -s "$BASE/api/v1/orders/5002" -H "Authorization: Bearer $ALICE"
VERA=$(login "$VERA_EMAIL" "$VERA_PW")
show curl -i -s "$BASE/api/v1/reports/1043405" -H "Authorization: Bearer $VERA"
