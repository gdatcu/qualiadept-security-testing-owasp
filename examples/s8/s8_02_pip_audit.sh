#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 8 · SCA pentru Python: pip-audit pe un requirements.txt de demonstrație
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

step 'cat python/requirements-demo.txt'
step 'python3 -m venv /tmp/pip-audit-venv && /tmp/pip-audit-venv/bin/pip install --quiet --disable-pip-version-check pip-audit && /tmp/pip-audit-venv/bin/pip-audit --version'
step '/tmp/pip-audit-venv/bin/pip-audit --no-deps --disable-pip -r python/requirements-demo.txt --desc off; echo "pip-audit exit code: $?"'
step '/tmp/pip-audit-venv/bin/pip-audit --no-deps --disable-pip -r python/requirements-demo.txt -f json 2>/dev/null | jq -c ".dependencies[] | {name, version, vulns: [.vulns[].id]}"'
