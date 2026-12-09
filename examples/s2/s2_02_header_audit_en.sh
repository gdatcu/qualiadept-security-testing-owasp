#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Session 2 · Auditing the security headers with a 30-line script (English output)
# ⚖️ Run ONLY against the local FinPulse lab. Default BASE: http://localhost:3000
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
type lab_reset >/dev/null 2>&1 && lab_reset
cd "$HERE"

step 'bash tools/header_audit_en.sh "$BASE/"'
step 'bash tools/header_audit_en.sh "$BASE/api/v1/auth/login"'
