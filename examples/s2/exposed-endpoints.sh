#!/usr/bin/env bash
# S2 – exposed operational endpoints
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
show curl -i -s "$BASE/.env"
show curl -i -s "$BASE/metrics"
show curl -i -s "$BASE/actuator/health"
show curl -i -s "$BASE/actuator/env"
show curl -i -s -X POST "$BASE/graphql" -H 'Content-Type: application/json' -d '{"query":"{ __schema { types { name } } }"}'
show curl -i -s "$BASE/uploads/"
show curl -i -s -X TRACE "$BASE/"
