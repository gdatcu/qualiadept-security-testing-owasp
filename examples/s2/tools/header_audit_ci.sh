#!/usr/bin/env bash
# header_audit_ci.sh <fișier-cu-URL-uri> – același audit ca header_audit.sh, pentru o listă de URL-uri;
# se termină cu cod 1 dacă orice header lipsește sau are o valoare slabă (oprește jobul de CI).
# ⚖️ Doar pe medii autorizate.
set -u
list="${1:?Utilizare: header_audit_ci.sh <fișier-cu-URL-uri>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fail=0
while IFS= read -r url; do
  [ -z "$url" ] && continue
  case "$url" in \#*) continue ;; esac
  echo "== $url"
  out=$(bash "$HERE/header_audit.sh" "$url")
  printf '%s\n' "$out"
  if printf '%s\n' "$out" | grep -qE '^(✗|!) '; then fail=1; fi
done < "$list"
[ "$fail" -eq 0 ] && echo "REZULTAT: OK" || echo "REZULTAT: EȘEC – header-e lipsă sau slabe"
exit "$fail"
