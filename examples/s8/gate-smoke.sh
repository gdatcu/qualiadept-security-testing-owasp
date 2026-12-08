#!/usr/bin/env bash
# S8 – quick security smoke (what the CI gate checks, in curl form)
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
for p in / /login /dashboard /settings/delete-account; do
  printf '%-28s ' "$p"
  curl -s -I "$BASE$p" | grep -iE '^(content-security-policy|x-frame-options|x-content-type-options|x-powered-by):' | tr -d '\r' | cut -c1-60 | paste -sd '|' -
done
VERA=$(login "$VERA_EMAIL" "$VERA_PW")
printf 'viewer → /api/v1/admin/users : '
curl -s -o /dev/null -w '%{http_code}\n' "$BASE/api/v1/admin/users" -H "Authorization: Bearer $VERA"
printf 'anonymous → /api/v1/admin/users : '
curl -s -o /dev/null -w '%{http_code}\n' "$BASE/api/v1/admin/users"
