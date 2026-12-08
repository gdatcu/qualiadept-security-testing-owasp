#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 3 · Schimbarea parolei: re-autentificare, politică, revocarea celorlalte sesiuni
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

step 'T1=$(login alice@alpha.finpulse.test '\''Alpha#2026'\''); T2=$(login alice@alpha.finpulse.test '\''Alpha#2026'\'')'
step 'curl -s -w "\nHTTP %{http_code}\n" -X POST "$BASE/api/v1/auth/change-password" -H "Authorization: Bearer $T1" -H '\''Content-Type: application/json'\'' -d '\''{"newPassword":"Alpha#2026-Rotated!"}'\'''
step 'curl -s -w "\nHTTP %{http_code}\n" -X POST "$BASE/api/v1/auth/change-password" -H "Authorization: Bearer $T1" -H '\''Content-Type: application/json'\'' -d '\''{"currentPassword":"ghicit","newPassword":"Alpha#2026-Rotated!"}'\'''
step 'curl -s -w "\nHTTP %{http_code}\n" -X POST "$BASE/api/v1/auth/change-password" -H "Authorization: Bearer $T1" -H '\''Content-Type: application/json'\'' -d '\''{"currentPassword":"Alpha#2026","newPassword":"Password123!"}'\'''
step 'curl -s -w "\nHTTP %{http_code}\n" -X POST "$BASE/api/v1/auth/change-password" -H "Authorization: Bearer $T1" -H '\''Content-Type: application/json'\'' -d '\''{"currentPassword":"Alpha#2026","newPassword":"Alpha#2026-Rotated!"}'\'''
step 'curl -s -w "\nHTTP %{http_code}\n" "$BASE/api/v1/profile" -H "Authorization: Bearer $T2"'
step 'for pw in '\''Alpha#2026'\'' '\''Alpha#2026-Rotated!'\''; do curl -s -o /dev/null -w "login with $pw -> %{http_code}\n" -X POST "$BASE/api/v1/auth/login" -H '\''Content-Type: application/json'\'' -d "{\"email\":\"alice@alpha.finpulse.test\",\"password\":\"$pw\"}"; done'
