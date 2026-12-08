#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 4 · Linia de bază: cine este fiecare cont și ce listă de rapoarte vede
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

step 'ALICE=$(login alice@alpha.finpulse.test '\''Alpha#2026'\''); BOB=$(login bob@beta.finpulse.test '\''Beta#2026'\'')'
step 'VERA=$(login vera@alpha.finpulse.test '\''Viewer#2026'\''); ADMIN=$(login admin@alpha.finpulse.test '\''Admin#2026'\'')'
step 'for u in ALICE BOB VERA ADMIN; do printf '\''%-6s '\'' "$u"; curl -s "$BASE/api/v1/profile" -H "Authorization: Bearer ${!u}" | sed -E '\''s/.*"id":([0-9]+).*"role":"([a-z]+)","tenantId":"([a-z-]+)".*/\1 \2 \3/'\''; echo; done'
step 'curl -s "$BASE/api/v1/reports" -H "Authorization: Bearer $ALICE" | grep -oE '\''"id":[0-9]+,"tenantId":"[a-z-]+"|"total":[0-9]+'\'''
step 'curl -s "$BASE/api/v1/reports" -H "Authorization: Bearer $BOB" | grep -oE '\''"id":[0-9]+,"tenantId":"[a-z-]+"|"total":[0-9]+'\'''
step 'curl -s "$BASE/api/v1/reports" -H "Authorization: Bearer $VERA" | grep -oE '\''"id":[0-9]+|"classification":"[a-z]+"'\'' | paste -d'\'' '\'' - -'
rm -f "$R"
