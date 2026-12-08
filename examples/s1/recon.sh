#!/usr/bin/env bash
# S1 – recon: what am I testing? (mode, version, unauthenticated surface)
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
show curl -i -s "$BASE/__lab/info"
show curl -i -s "$BASE/api/v1/reports"
TOKEN=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -s "$BASE/api/v1/reports" -H "Authorization: Bearer $TOKEN"
