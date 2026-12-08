#!/usr/bin/env bash
# S3 – cookie flags, logout revocation, password change
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
show curl -s -D - -o /dev/null -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' -d "{\"email\":\"$ALICE_EMAIL\",\"password\":\"$ALICE_PW\"}"
TOKEN=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -i -s -X POST "$BASE/api/v1/auth/logout" -H "Authorization: Bearer $TOKEN"
echo "# the same token AFTER logout:"
show curl -i -s "$BASE/api/v1/profile" -H "Authorization: Bearer $TOKEN"
T1=$(login "$ALICE_EMAIL" "$ALICE_PW"); T2=$(login "$ALICE_EMAIL" "$ALICE_PW")
show curl -i -s -X POST "$BASE/api/v1/auth/change-password" -H "Authorization: Bearer $T1" -H 'Content-Type: application/json' -d "{\"currentPassword\":\"$ALICE_PW\",\"newPassword\":\"Alpha#2026-Rotated!\"}"
echo "# second session (T2) after the password change:"
show curl -i -s "$BASE/api/v1/profile" -H "Authorization: Bearer $T2"
