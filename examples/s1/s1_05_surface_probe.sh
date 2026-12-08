#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 1 · Inventarul rapid al suprafeței de atac (coduri de stare, fără token)
# Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
# login <email> <parola> -> afișează token-ul (fallback dacă _lib.sh lipsește)
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
# date curate la fiecare rulare (POST /__lab/reset, doar localhost)
type lab_reset >/dev/null 2>&1 && lab_reset

step 'for p in /api/v1/reports /api/v1/reports/1043401 /api/v1/admin/users /api/v1/profile /api/v1/wallet /graphql /metrics /actuator/health /.env /uploads/; do printf '\''%-26s %s\n'\'' "$p" "$(curl -s -o /dev/null -w '\''%{http_code}'\'' "$BASE$p")"; done'
