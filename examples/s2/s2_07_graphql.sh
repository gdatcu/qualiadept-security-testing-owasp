#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 2 · GraphQL: introspecția schemei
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

step 'curl -si -X POST "$BASE/graphql" -H '\''Content-Type: application/json'\'' -d '\''{"query":"{ __schema { types { name } } }"}'\'' | head -n 1'
step 'curl -s -X POST "$BASE/graphql" -H '\''Content-Type: application/json'\'' -d '\''{"query":"{ __schema { types { name } } }"}'\'' | jq -c '\''(.data.__schema.types // empty | map(.name)), (.errors // empty)'\'''
step 'curl -s -X POST "$BASE/graphql" -H '\''Content-Type: application/json'\'' -d '\''{"query":"{ __type(name: \"User\") { name fields { name } } }"}'\'' | jq -c '\''.'\'''
