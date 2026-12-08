#!/usr/bin/env bash
# S5 – SQL injection detection in filters, ORDER BY and LIMIT
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
ALICE=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -s "$BASE/api/v1/transactions?search=Stripe&status=completed&sort=amount&order=asc&limit=5" -H "Authorization: Bearer $ALICE"
show curl -i -s -G "$BASE/api/v1/transactions" --data-urlencode "search='" -H "Authorization: Bearer $ALICE"
show curl -s -G "$BASE/api/v1/transactions" --data-urlencode "status=x' OR '1'='1" --data-urlencode "limit=3" -H "Authorization: Bearer $ALICE"
show curl -i -s -G "$BASE/api/v1/transactions" --data-urlencode "sort=(CASE WHEN 1=1 THEN amount ELSE id END)" --data-urlencode "limit=3" -H "Authorization: Bearer $ALICE"
show curl -i -s "$BASE/api/v1/transactions?limit=abc" -H "Authorization: Bearer $ALICE"
