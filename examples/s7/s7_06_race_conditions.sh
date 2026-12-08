#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 7 · Condiții de cursă (TOCTOU): retrageri și cupon în paralel, sume negative, Idempotency-Key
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

step 'TOKEN=$(login alice@alpha.finpulse.test '\''Alpha#2026'\'')'
step 'api GET /api/v1/wallet'
step 'parallel 5 /api/v1/wallet/withdraw '\''{"amount":80}'\'''
step 'api GET /api/v1/wallet'
step 'parallel 5 /api/v1/coupons/redeem '\''{"code":"WELCOME50"}'\'''
step 'api GET /api/v1/wallet'
step 'lab_reset'
step 'api POST /api/v1/wallet/withdraw '\''{"amount":-500}'\'''
step 'lab_reset'
step 'parallel 1 /api/v1/wallet/withdraw '\''{"amount":30}'\'' "Idempotency-Key: retry-0001"'
step 'parallel 1 /api/v1/wallet/withdraw '\''{"amount":30}'\'' "Idempotency-Key: retry-0001"'
step 'api GET /api/v1/wallet'
