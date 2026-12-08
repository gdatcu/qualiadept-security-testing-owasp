#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 8 · Poarta de securitate în formă curl: header-e, matricea RBAC, fără 5xx
# ⚖️ Rulează DOAR pe laboratorul local FinPulse / pe depozitul laboratorului. BASE implicit: http://localhost:3000
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
type lab_reset >/dev/null 2>&1 && lab_reset
cd "$HERE"
# profilul de dependențe urmează modul: :3001 = profilul SECURIZAT, altfel profilul VULNERABIL
case "$BASE" in *:3001*) LAB_DIR="$HERE/../../lab/profiles/secure"; PROFILE=secure ;; *) LAB_DIR="$HERE/../../lab"; PROFILE=vulnerable ;; esac

step 'for p in / /login /dashboard /settings/delete-account; do printf "%-26s %s\n" "$p" "$(curl -s -o /dev/null -D - "$BASE$p" | grep -ioE "^(content-security-policy|x-frame-options|x-content-type-options|x-powered-by)" | tr "A-Z" "a-z" | paste -sd "," -)"; done'
step 'VERA=$(login vera@alpha.finpulse.test '\''Viewer#2026'\''); ADMIN=$(login admin@alpha.finpulse.test '\''Admin#2026'\'')'
step 'for who in anonim VERA ADMIN; do h=""; [ "$who" != anonim ] && h="Authorization: Bearer ${!who}"; printf "%-7s GET /api/v1/admin/users → " "$who"; curl -s -o /dev/null -w "%{http_code}\n" "$BASE/api/v1/admin/users" ${h:+-H "$h"}; done'
step 'TOKEN=$(login alice@alpha.finpulse.test '\''Alpha#2026'\'')'
step 'curl -s -o /tmp/r.json -w "HTTP %{http_code}  " "$BASE/api/v1/reports/abc" -H "Authorization: Bearer $TOKEN"; head -c 100 /tmp/r.json; echo'
step 'curl -s -o /tmp/r.json -w "HTTP %{http_code}  " -X POST "$BASE/api/v1/auth/login" -H "Content-Type: application/json" -d '\''{"email":'\''; head -c 100 /tmp/r.json; echo'
