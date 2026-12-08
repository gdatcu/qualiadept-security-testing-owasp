#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 3 · jwt_audit.sh – 6 negative JWT checks for one protected route
# Usage: bash jwt_audit.sh <BASE> <legitimate JWT> [route]      e.g.  bash jwt_audit.sh http://localhost:3001 "$TOKEN" /api/v1/admin/users
# Exit code 1 if ANY forged token is accepted (status != 401) → can stop a CI job.
# ⚖️ Only against your own lab / test environment, only with tokens issued to your test accounts.
set -u
BASE="${1:?BASE}"; TOKEN="${2:?JWT}"; ROUTE="${3:-/api/v1/admin/users}"
b64url() { printf '%s' "$1" | base64 | tr -d '\n=' | tr '+/' '-_'; }
part()   { local s; s=$(printf '%s' "$TOKEN" | cut -d. -f"$1" | tr '_-' '/+'); while [ $(( ${#s} % 4 )) -ne 0 ]; do s="$s="; done; printf '%s' "$s" | base64 -d; }
hs256()  { printf '%s' "$1" | openssl dgst -sha256 -hmac "$2" -binary | base64 | tr -d '=\n' | tr '+/' '-_'; }
H=$(printf '%s' "$TOKEN" | cut -d. -f1); S=$(printf '%s' "$TOKEN" | cut -d. -f3)
PAY=$(part 2)
ADMIN=$(printf '%s' "$PAY" | sed -E 's/"role":"[a-z]+"/"role":"admin"/')
NOW=$(date +%s)
EXPIRED=$(printf '%s' "$PAY" | sed -E "s/\"exp\":[0-9]+/\"exp\":$(( NOW - 3600 ))/")
OTHER_AUD=$(printf '%s' "$PAY" | sed -E 's/"aud":"[^"]*"/"aud":"another-service"/')
HN=$(b64url '{"alg":"none","typ":"JWT"}'); HS=$(b64url '{"alg":"HS256","typ":"JWT"}')
declare -a NAMES TOKENS
NAMES+=("alg none + role admin");             TOKENS+=("$HN.$(b64url "$ADMIN").")
NAMES+=("alg NONE (upper case)");             TOKENS+=("$(b64url '{"alg":"NONE","typ":"JWT"}').$(b64url "$ADMIN").")
NAMES+=("payload changed, original sig");     TOKENS+=("$H.$(b64url "$ADMIN").$S")
NAMES+=("HS256 signed with 'secret'");        TOKENS+=("$HS.$(b64url "$ADMIN").$(hs256 "$HS.$(b64url "$ADMIN")" secret)")
NAMES+=("expired 1h ago, signed 'secret'");   TOKENS+=("$HS.$(b64url "$EXPIRED").$(hs256 "$HS.$(b64url "$EXPIRED")" secret)")
NAMES+=("other audience, signed 'secret'");   TOKENS+=("$HS.$(b64url "$OTHER_AUD").$(hs256 "$HS.$(b64url "$OTHER_AUD")" secret)")
fail=0
printf '%-36s %s\n' "check ($ROUTE)" "status"
for i in "${!NAMES[@]}"; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE$ROUTE" -H "Authorization: Bearer ${TOKENS[$i]}")
  verdict="OK"; [ "$code" != "401" ] && { verdict="ACCEPTED → finding"; fail=1; }
  printf '%-36s %s  %s\n' "${NAMES[$i]}" "$code" "$verdict"
done
exit $fail
