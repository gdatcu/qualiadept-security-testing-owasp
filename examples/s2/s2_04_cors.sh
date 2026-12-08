#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 2 · CORS: origine străină, preflight cu credențiale, origine din allowlist, Origin: null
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

step 'TOKEN=$(login alice@alpha.finpulse.test '\''Alpha#2026'\'')'
step 'curl -s -o /dev/null -D - "$BASE/api/v1/profile" -H "Authorization: Bearer $TOKEN" -H "Origin: http://attacker.localhost:8081" | grep -iE '\''^(HTTP|access-control|vary)'\'''
step 'curl -si -X OPTIONS "$BASE/api/v1/profile" -H "Origin: http://attacker.localhost:8081" -H "Access-Control-Request-Method: PATCH" -H "Access-Control-Request-Headers: authorization, content-type" | grep -iE '\''^(HTTP|access-control|vary)'\'''
step 'curl -s -o /dev/null -D - "$BASE/api/v1/profile" -H "Authorization: Bearer $TOKEN" -H "Origin: http://localhost:3000" | grep -iE '\''^(HTTP|access-control)'\'''
step 'curl -s -o /dev/null -D - "$BASE/api/v1/profile" -H "Authorization: Bearer $TOKEN" -H "Origin: null" | grep -iE '\''^(HTTP|access-control)'\'''
