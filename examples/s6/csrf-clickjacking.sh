#!/usr/bin/env bash
# S6 – CSRF on POST /transfers and anti-framing headers
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
ALICE=$(login "$ALICE_EMAIL" "$ALICE_PW")
echo "# cross-site form post: cookie only, no CSRF token, foreign Origin"
show curl -i -s -X POST "$BASE/transfers" -H "Cookie: fp_session=$ALICE" -H "Origin: http://127.0.0.1:9999" --data 'amount=999&toIban=RO66EVIL0000000000000666'
show curl -s "$BASE/api/v1/transfers" -H "Authorization: Bearer $ALICE"
show curl -s -I "$BASE/settings/delete-account"
