#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 3 · Cookie-ul de sesiune și conținutul JWT-ului
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
type b64url >/dev/null 2>&1 || b64url() { printf '%s' "$1" | base64 | tr -d '\n=' | tr '+/' '-_'; }
# jwt_part <jwt> <1|2> → decodes the header (1) or the payload (2) locally (never paste tokens into online decoders)
jwt_part() { local s; s=$(printf '%s' "$1" | cut -d. -f"$2" | tr '_-' '/+'); while [ $(( ${#s} % 4 )) -ne 0 ]; do s="$s="; done; printf '%s' "$s" | base64 -d; echo; }
# hs256 <data> <secret> → base64url HMAC-SHA256 signature (openssl)
hs256() { printf '%s' "$1" | openssl dgst -sha256 -hmac "$2" -binary | base64 | tr -d '=\n' | tr '+/' '-_'; }
# short → shortens JWTs in the output (eyJhbGciOi…)
short() { sed -E 's/(eyJ[A-Za-z0-9_-]{6})[A-Za-z0-9_.-]*/\1…/g'; }
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
type lab_reset >/dev/null 2>&1 && lab_reset
cd "$HERE"

step 'curl -s -D - -o /dev/null -X POST "$BASE/api/v1/auth/login" -H '\''Content-Type: application/json'\'' -d '\''{"email":"alice@alpha.finpulse.test","password":"Alpha#2026"}'\'' | grep -i '\''^set-cookie'\'' | short'
step 'TOKEN=$(login alice@alpha.finpulse.test '\''Alpha#2026'\'')'
step 'jwt_part "$TOKEN" 1'
step 'jwt_part "$TOKEN" 2'
step 'T2=$(login alice@alpha.finpulse.test '\''Alpha#2026'\''); a=$(jwt_part "$TOKEN" 2 | sed -n '\''s/.*"jti":"\([^"]*\)".*/\1/p'\''); b=$(jwt_part "$T2" 2 | sed -n '\''s/.*"jti":"\([^"]*\)".*/\1/p'\''); [ -n "$a" ] && [ "$a" != "$b" ] && echo "new jti on every login: OK (${a:0:8}… / ${b:0:8}…)"'
