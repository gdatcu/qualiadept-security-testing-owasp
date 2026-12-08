#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 6 · Upload de avatar: SVG, tip falsificat, nume cu ../, dimensiune, servire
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

step 'TOKEN=$(login alice@alpha.finpulse.test '\''Alpha#2026'\'')'
step 'printf '\''<svg xmlns="http://www.w3.org/2000/svg"><script>alert(document.domain)</script></svg>'\'' > /tmp/avatar.svg; printf '\''<html><script>alert(1)</script></html>'\'' > /tmp/fake.png; printf '\''\x89PNG\r\n\x1a\n'\'' > /tmp/ok.png; { printf '\''\x89PNG\r\n\x1a\n'\''; head -c 1100000 /dev/zero; } > /tmp/big.png'
step 'for f in /tmp/avatar.svg /tmp/fake.png /tmp/ok.png /tmp/big.png; do echo "$f: $(stat -c %s "$f") octeți, primii 4 octeți:$(head -c 4 "$f" | od -An -tx1 | tr -s '\'' '\'')"; done'
step 'J='\''if .resolvedPath then .resolvedPath |= sub("^.*/lab/"; "…/lab/") else . end | walk(if type == "string" then sub("[0-9a-f]{8}-[0-9a-f-]{27}"; "<uuid>") else . end)'\'''
step 'curl -s -o /tmp/up.json -w "HTTP %{http_code}\n" -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/avatar.svg;type=image/svg+xml"'
step 'jq "$J" /tmp/up.json'
step 'curl -s -o /tmp/up.json -w "HTTP %{http_code}\n" -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/fake.png;type=image/png"'
step 'jq "$J" /tmp/up.json'
step 'curl -s -o /tmp/up.json -w "HTTP %{http_code}\n" -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/ok.png;type=image/png;filename=../escaped.png"'
step 'jq "$J" /tmp/up.json'
step 'curl -s -o /tmp/up.json -w "HTTP %{http_code}\n" -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/ok.png;type=image/png;filename=../../src/evil.png"'
step 'jq "$J" /tmp/up.json'
step 'curl -s -o /tmp/up.json -w "HTTP %{http_code}\n" -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/big.png;type=image/png"'
step 'jq "$J" /tmp/up.json'
step 'curl -s -o /dev/null -w "HTTP %{http_code} %{content_type}\n" "$BASE/uploads/avatar.svg"'
step 'URL=$(curl -s -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/ok.png;type=image/png;filename=avatar.png" | jq -r '\''.url'\''); echo "$URL" | sed -E '\''s/[0-9a-f]{8}-[0-9a-f-]{27}/<uuid>/'\'''
step 'curl -sI "$BASE$URL" | grep -iE '\''^(content-type|content-disposition|x-content-type-options)'\'' | sed -E '\''s/[0-9a-f]{8}-[0-9a-f-]{27}/<uuid>/'\'''
