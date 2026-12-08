#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 4 · Baleierea intervalului de ID-uri: ce află un cont din codurile de stare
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

step 'ALICE=$(login alice@alpha.finpulse.test '\''Alpha#2026'\''); VERA=$(login vera@alpha.finpulse.test '\''Viewer#2026'\'')'
step 'WHO=$ALICE; for id in $(seq 1043400 1043407); do code=$(curl -s -o "$R" -w '\''%{http_code}'\'' "$BASE/api/v1/reports/$id" -H "Authorization: Bearer $WHO"); printf '\''%s  HTTP %s  %s\n'\'' "$id" "$code" "$(grep -oE '\''"tenantId":"[a-z-]+"|"classification":"[a-z]+"'\'' "$R" | paste -sd'\'' '\'' -)"; done'
step 'WHO=$VERA; for id in $(seq 1043400 1043407); do code=$(curl -s -o "$R" -w '\''%{http_code}'\'' "$BASE/api/v1/reports/$id" -H "Authorization: Bearer $WHO"); printf '\''%s  HTTP %s  %s\n'\'' "$id" "$code" "$(grep -oE '\''"tenantId":"[a-z-]+"|"classification":"[a-z]+"'\'' "$R" | paste -sd'\'' '\'' -)"; done'
rm -f "$R"
