#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 2 · Rutele operaționale și de diagnostic, fără autentificare
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
type lab_reset >/dev/null 2>&1 && lab_reset
cd "$HERE"

step 'for p in /.env /.git/HEAD /config.json /metrics /actuator/health /actuator/env /actuator/heapdump /swagger-ui /api-docs /uploads/ /robots.txt; do printf '\''%-20s %s\n'\'' "$p" "$(curl -s -o /dev/null -w '\''%{http_code}'\'' "$BASE$p")"; done'
step 'curl -s "$BASE/.env" | sed -E '\''s/=.+/=***/'\'''
step 'curl -s "$BASE/actuator/env" | jq -c '\''(.propertySources[0].properties | keys?) // .'\'''
step 'curl -s "$BASE/actuator/health"'
step 'curl -s "$BASE/uploads/" | head -n 6'
