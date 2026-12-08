#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 6 · DOM XSS: sink-ul din /dashboard și politica CSP
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
# Payload-uri de DETECȚIE, non-distructive (alert(document.domain)); paginile „atacatorului” sunt servite de laborator.
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
type lab_reset >/dev/null 2>&1 && lab_reset
cd "$HERE"

step 'curl -s "$BASE/dashboard" | grep -o "document.getElementById('\''welcome'\'')[^;]*;"'
step 'H=$(curl -sI "$BASE/dashboard" | grep -i '\''^content-security-policy'\''); echo "${H:-(fără Content-Security-Policy)}" | sed -E "s/nonce-[^'\'']+/nonce-<random>/"'
