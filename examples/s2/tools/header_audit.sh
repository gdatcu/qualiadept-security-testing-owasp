#!/usr/bin/env bash
# header_audit.sh <URL> – auditul rapid al header-elor de securitate (QualiAdept · Sesiunea 2)
# ⚖️ Doar pe medii autorizate. Trimite UN singur GET și citește doar header-ele răspunsului.
url="${1:?Utilizare: header_audit.sh <URL>}"
h=$(curl -s -D - -o /dev/null "$url" | tr -d '\r')
val() { printf '%s\n' "$h" | grep -i "^$1:" | head -n 1 | cut -d' ' -f2-; }
check() {  # check <Header> <regex-acceptat> [regex-slab]
  local v; v=$(val "$1")
  if [ -z "$v" ]; then printf '✗ %-26s LIPSEȘTE\n' "$1"
  elif [ -n "${3:-}" ] && printf '%s' "$v" | grep -Eqi -- "$3"; then printf '! %-26s SLAB: %.60s\n' "$1" "$v"
  elif printf '%s' "$v" | grep -Eqi -- "$2"; then printf '✓ %-26s %.60s\n' "$1" "$v"
  else printf '! %-26s NEAȘTEPTAT: %.60s\n' "$1" "$v"; fi
}
printf '%s\n' "$h" | head -n 1
check Content-Security-Policy "default-src 'self'" "unsafe-inline|unsafe-eval|default-src \*"
check Strict-Transport-Security 'max-age=([0-9]{9,}|[4-9][0-9]{7}|3[2-9][0-9]{6}|31[6-9][0-9]{5}|315[4-9][0-9]{4}|3153[6-9][0-9]{3})' 'max-age=0'
check X-Frame-Options '^(DENY|SAMEORIGIN)$'
check X-Content-Type-Options '^nosniff$'
check Referrer-Policy '^(no-referrer|same-origin|strict-origin|strict-origin-when-cross-origin)$' 'unsafe-url'
check Permissions-Policy 'camera=\(\)'
check Cross-Origin-Opener-Policy '^same-origin'
for leak in Server X-Powered-By; do
  v=$(val "$leak"); [ -n "$v" ] && printf '⚠ %-26s %s (fingerprinting)\n' "$leak" "$v"
done
exit 0
