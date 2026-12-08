#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 6 · Token anti-CSRF pe TOATE formularele + API-ul JSON din spatele lor (lab v4, ZAP 10202)
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
# Cererile „cross-site” sunt simulate cu curl: cookie-ul de sesiune trimis FĂRĂ token (exact ce ar face browserul pentru o pagină străină).
# Apelurile cu Authorization: Bearer sunt exceptate – browserul nu le atașează singur, deci nu pot fi „călărite” cross-site.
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
step 'curl -s -o /dev/null -D - "$BASE/login" | grep -i '\''^set-cookie: fp_csrf'\'' | sed -E '\''s/[0-9a-f]{48}/<48 hex>/'\'' | grep . || echo '\''(niciun cookie fp_csrf)'\'''
step 'for p in /login /reports/1043401 /upload /profile /transfers; do printf '\''%-18s '\'' "$p"; curl -s "$BASE$p" -H "Authorization: Bearer $TOKEN" | tr -d '\''\n'\'' | grep -oE '\''<form[^>]*method="(post|POST)"[^>]*>(<input type="hidden"[^>]*>)?'\'' | head -n 1 | sed -E '\''s/[0-9a-f]{48}/<48 hex>/'\''; done'
step 'CSRF=$(curl -s "$BASE/reports/1043401" -H "Authorization: Bearer $TOKEN" | grep -o '\''name="csrf_token" value="[0-9a-f]*"'\'' | cut -d'\''"'\'' -f4); echo "csrf_token: ${CSRF:-(lipsește – formularul nu are token)}" | sed -E '\''s/[0-9a-f]{48}/<48 hex>/'\'''
step 'curl -s -w '\''\nHTTP %{http_code}\n'\'' -X PATCH "$BASE/api/v1/profile" -H "Cookie: fp_session=$TOKEN" -H '\''Content-Type: application/json'\'' -d '\''{"displayName":"CSRF-cookie-only"}'\'''
step 'curl -s -w '\''\nHTTP %{http_code}\n'\'' -X POST "$BASE/api/v1/reports/1043401/comments" -H "Cookie: fp_session=$TOKEN" -H '\''Content-Type: application/json'\'' -d '\''{"body":"scris de pagina atacatorului"}'\'' | sed -E '\''s/"createdAt":"[^"]*"/"createdAt":"<data>"/'\'''
step 'curl -s -o /dev/null -w '\''login form-encoded fără token -> HTTP %{http_code}\n'\'' -X POST "$BASE/api/v1/auth/login" --data '\''email=alice@alpha.finpulse.test&password=Alpha%232026'\'''
step 'curl -s -w '\''\nHTTP %{http_code}\n'\'' -X POST "$BASE/api/v1/reports/1043401/comments" -H "Cookie: fp_session=$TOKEN; fp_csrf=$CSRF" -H "X-CSRF-Token: $CSRF" -H '\''Content-Type: application/json'\'' -d '\''{"body":"trimis din formular, cu token"}'\'' | sed -E '\''s/"createdAt":"[^"]*"/"createdAt":"<data>"/'\'''
step 'curl -s -w '\''\nHTTP %{http_code}\n'\'' -X PATCH "$BASE/api/v1/profile" -H "Authorization: Bearer $TOKEN" -H '\''Content-Type: application/json'\'' -d '\''{"displayName":"Alice (Bearer)"}'\'' | sed -E '\''s/,"isVerified".*/,…}/'\'''
step 'curl -s "$BASE/api/v1/reports/1043401/comments" -H "Authorization: Bearer $TOKEN" | jq -c '\''{total, bodies: [.items[].body]}'\'''
