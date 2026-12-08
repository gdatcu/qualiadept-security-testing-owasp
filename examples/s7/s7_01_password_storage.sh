#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 7 · Stocarea parolelor: auditul algoritmilor și MD5-ul fără salt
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

step 'ADMIN=$(login admin@alpha.finpulse.test '\''Admin#2026'\'')'
step 'TOKEN=$ADMIN api GET /api/v1/admin/password-audit "" ".[]"'
step 'VERA=$(login vera@alpha.finpulse.test '\''Viewer#2026'\'')'
step 'TOKEN=$VERA api GET /api/v1/admin/password-audit "" "{error,message}"'
step 'TOKEN=$(login alice@alpha.finpulse.test '\''Alpha#2026'\'')'
step 'api GET /api/v1/users/1001 "" ".passwordHash"'
step 'printf '\''%s'\'' '\''Alpha#2026'\'' | md5sum'
