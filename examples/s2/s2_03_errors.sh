#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 2 · Erori provocate intenționat: id invalid, JSON stricat, rută inexistentă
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
step 'curl -si "$BASE/api/v1/reports/abc" -H "Authorization: Bearer $TOKEN" | head -n 1'
step 'curl -s "$BASE/api/v1/reports/abc" -H "Authorization: Bearer $TOKEN" | jq '\''{error, message} + (if .stack then {stack: (.stack | split("\n") | .[0:3])} else {} end) + (if .correlationId then {correlationId} else {} end)'\'''
step 'curl -s -X POST "$BASE/api/v1/auth/login" -H '\''Content-Type: application/json'\'' -d '\''{broken'\'' | jq '\''{error, message} + (if .stack then {stack: (.stack | split("\n") | .[0:3])} else {} end) + (if .correlationId then {correlationId} else {} end)'\'''
step 'curl -s -w "\nHTTP %{http_code}\n" "$BASE/api/v1/nu-exista"'
