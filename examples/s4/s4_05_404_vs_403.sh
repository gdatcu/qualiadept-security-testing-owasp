#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 4 · Politica 404 vs 403: ce dezvăluie fiecare răspuns
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
# jwt_part <jwt> <1|2> → decodes the header (1) or the payload (2) locally (never paste tokens into online decoders)
jwt_part() { local s; s=$(printf '%s' "$1" | cut -d. -f"$2" | tr '_-' '/+'); while [ $(( ${#s} % 4 )) -ne 0 ]; do s="$s="; done; printf '%s' "$s" | base64 -d; echo; }
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
type lab_reset >/dev/null 2>&1 && lab_reset
cd "$HERE"
R=$(mktemp)

step 'BOB=$(login bob@beta.finpulse.test '\''Beta#2026'\''); VERA=$(login vera@alpha.finpulse.test '\''Viewer#2026'\''); ADMIN=$(login admin@alpha.finpulse.test '\''Admin#2026'\'')'
step 'curl -s -w "\nHTTP %{http_code} · %{size_download} B\n" "$BASE/api/v1/reports/1043401" -H "Authorization: Bearer $BOB"'
step 'curl -s -w "\nHTTP %{http_code} · %{size_download} B\n" "$BASE/api/v1/reports/9999999" -H "Authorization: Bearer $BOB"'
step 'curl -s -w "\nHTTP %{http_code}\n" "$BASE/api/v1/reports/1043405" -H "Authorization: Bearer $VERA"'
step 'curl -s -w "\nHTTP %{http_code}\n" "$BASE/api/v1/orders/5001" -H "Authorization: Bearer $VERA"'
step 'curl -s -w "\nHTTP %{http_code}\n" "$BASE/api/v1/orders/5001" -H "Authorization: Bearer $ADMIN" | cut -c1-90'
step 'curl -s -w "\nHTTP %{http_code}\n" "$BASE/api/v1/reports/abc" -H "Authorization: Bearer $BOB" | cut -c1-110'
rm -f "$R"
