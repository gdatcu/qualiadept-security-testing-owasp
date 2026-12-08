#!/usr/bin/env bash
# Shared helpers for the FinPulse example scripts (QualiAdept Security Testing).
# Usage inside a script:   source "$(dirname "$0")/../_lib.sh"   (or: source examples/_lib.sh from the repo root)
# ⚖️ Only against your local FinPulse lab (BASE defaults to http://localhost:3000).
BASE="${BASE:-http://localhost:3000}"

# login <email> <password>  → prints the JWT (empty string on failure)
login() {
  curl -s -X POST "$BASE/api/v1/auth/login" \
    -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'
}

# show <command…>  → prints "$ command" and then runs it (so transcripts contain request AND response)
show() {
  printf '\n$'
  printf ' %q' "$@"
  printf '\n'
  "$@"
  printf '\n'
}

# lab_reset → restores the seed data (POST /__lab/reset, localhost only)
lab_reset() {
  curl -s -X POST "$BASE/__lab/reset" > /dev/null
}

# b64url <string> → base64url without padding (for hand-made JWTs in S3)
b64url() {
  printf '%s' "$1" | base64 | tr -d '\n=' | tr '+/' '-_'
}

ALICE_EMAIL='alice@alpha.finpulse.test';  ALICE_PW='Alpha#2026'
ADMIN_EMAIL='admin@alpha.finpulse.test';  ADMIN_PW='Admin#2026'
VERA_EMAIL='vera@alpha.finpulse.test';    VERA_PW='Viewer#2026'
BOB_EMAIL='bob@beta.finpulse.test';       BOB_PW='Beta#2026'
