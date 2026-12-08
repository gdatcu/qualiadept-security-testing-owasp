#!/usr/bin/env bash
# S3 – user enumeration and brute-force protection
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
show curl -i -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' -d '{"email":"nobody@alpha.finpulse.test","password":"x"}'
show curl -i -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' -d '{"email":"vera@alpha.finpulse.test","password":"wrong"}'
echo "# 6 more failed attempts for vera – watch for 429 + Retry-After"
for i in 1 2 3 4 5 6; do
  printf 'attempt %s → ' "$i"
  curl -s -o /dev/null -w '%{http_code}\n' -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' -d "{\"email\":\"vera@alpha.finpulse.test\",\"password\":\"wrong-$i\"}"
done
show curl -i -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' -d '{"email":"vera@alpha.finpulse.test","password":"wrong-7"}'
