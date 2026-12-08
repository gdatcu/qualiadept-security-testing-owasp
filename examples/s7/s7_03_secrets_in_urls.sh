#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 7 · Secrete în URL și în log-uri: cheia API în query string vs. în header
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
source "$HERE/tools/s7_lib.sh"
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
type lab_reset >/dev/null 2>&1 && lab_reset
cd "$HERE"

step 'TOKEN= api GET "/api/v1/reports?api_key=fpk_alpha_1001_5c2e9a71d4" "" "{total, error, message} | with_entries(select(.value != null))"'
step 'curl -s -o /dev/null -w "HTTP %{http_code}\n" "$BASE/api/v1/reports" -H "X-API-Key: fpk_alpha_1001_5c2e9a71d4"'
step 'sleep 0.3; curl -s "$BASE/__lab/logs/access" | grep -F "/api/v1/reports"'
