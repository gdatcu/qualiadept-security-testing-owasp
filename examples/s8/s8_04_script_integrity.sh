#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 8 · Integritatea scripturilor din pagini: surse, nonce, SRI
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

step 'curl -s "$BASE/login" | grep -oE "<script[^>]*>|<link[^>]*>"'
step 'curl -s -o /dev/null -D - "$BASE/login" | grep -i "^content-security-policy" | tr -d "\r" | cut -c1-140'
step 'curl -s "$BASE/login" | grep -c "integrity=" ; echo "(scripturi externe cu SRI: 0 – FinPulse nu încarcă resurse de la terți)"'
