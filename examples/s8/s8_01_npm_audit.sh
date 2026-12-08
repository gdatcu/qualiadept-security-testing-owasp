#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 8 · SCA pentru Node.js: npm audit pe profilul de dependențe al laboratorului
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

step 'echo "profil: $PROFILE"'
step '(cd "$LAB_DIR" && npm ls lodash minimist --package-lock-only 2>/dev/null | tail -n +2)'
step '(cd "$LAB_DIR" && npm audit --package-lock-only --audit-level=high); echo "npm audit exit code: $?"'
step '(cd "$LAB_DIR" && npm audit --package-lock-only --json | jq -c ".metadata.vulnerabilities")'
step '(cd "$LAB_DIR" && npm audit --package-lock-only --json | jq -r ".vulnerabilities | to_entries[] | [.key, .value.severity, .value.range] | @tsv")'
