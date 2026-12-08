#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 5 · Baseline: filtrul, sortarea și paginarea legitime
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
# Payload-uri de DETECȚIE, non-distructive (fără DROP/UPDATE/DELETE); shell-ul din /exports este SIMULAT de laborator.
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
step 'curl -s "$BASE/api/v1/transactions?search=Stripe&status=completed&sort=amount&order=asc" -H "Authorization: Bearer $TOKEN" | jq '\''{total, page, limit, items: [.items[] | {id, description, amount, status}]}'\'''
step 'curl -s "$BASE/api/v1/transactions?sort=id&order=asc&page=2&limit=5" -H "Authorization: Bearer $TOKEN" | jq -c '\''{page, limit, total, ids: [.items[].id]}'\'''
