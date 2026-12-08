#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 4 · Matricea de autorizare (A01 · API1/API3/API5 · WSTG-ATHZ-02/04)
# 10 operații × 5 identități (anonim, viewer, analyst, admin Org Alpha, analyst Org Beta). Necesită bash ≥ 4 (tablouri asociative).
# Compară fiecare cod de stare cu POLITICA SECURIZATĂ documentată și iese cu 1 la orice abatere (bun pentru CI).
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000 (vulnerabil); :3001 = securizat.
set -u
BASE="${BASE:-http://localhost:3000}"
login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
reset() { curl -s -X POST "$BASE/__lab/reset" > /dev/null; }

reset
declare -A TOKEN=(
  [anon]=''
  [vera]="$(login vera@alpha.finpulse.test 'Viewer#2026')"
  [alice]="$(login alice@alpha.finpulse.test 'Alpha#2026')"
  [admin]="$(login admin@alpha.finpulse.test 'Admin#2026')"
  [bob]="$(login bob@beta.finpulse.test 'Beta#2026')"
)
ACTORS=(anon vera alice admin bob)
MODE=$(curl -s "$BASE/__lab/info" | sed -n 's/.*"mode":"\([a-z]*\)".*/\1/p')

# id | method | path | label (afișat) | body | destructive (reset before every cell) | expected: anon vera alice admin bob
CASES=(
  "AZ-01|GET|/api/v1/reports/1043401|/reports/1043401 (A)||no|401 200 200 200 404"
  "AZ-02|GET|/api/v1/reports/1043405|/reports/1043405 (A, conf)||no|401 403 200 200 404"
  "AZ-03|GET|/api/v1/reports/1043402|/reports/1043402 (B)||no|401 404 404 404 200"
  "AZ-04|GET|/api/v1/invoices/b7e1d9a4-6c3f-4f2b-8e5a-0a9c3d7e2f11|/invoices/b7e1d9a4... (B)||no|401 404 404 404 200"
  "AZ-05|GET|/api/v1/orders/5001|/orders/5001 (A, alice)||no|401 403 200 200 404"
  "AZ-06|GET|/api/v1/admin/users|/admin/users||no|401 403 403 200 403"
  "AZ-07|POST|/api/v1/admin/export|/admin/export||no|401 403 403 200 403"
  "AZ-08|DELETE|/api/v1/admin/users/1003|/admin/users/1003 (A)||yes|401 403 403 200 403"
  "AZ-09|DELETE|/api/v1/admin/users/2001|/admin/users/2001 (B)||yes|401 403 403 404 403"
  "AZ-10|PATCH|/api/v1/profile|/profile {\"role\":\"admin\"}|{\"role\":\"admin\"}|yes|401 400 400 400 400"
)

printf 'FinPulse · matricea de autorizare · %s · mod %s\n' "$BASE" "${MODE:-?}"
printf '%-6s %-7s %-27s' 'ID' 'METODA' 'RESURSA (/api/v1)'
for a in "${ACTORS[@]}"; do printf '%-6s' "$a"; done
printf '\n'
dev=0; cells=0
for c in "${CASES[@]}"; do
  IFS='|' read -r id method path label body destructive expected <<< "$c"
  read -r -a exp <<< "$expected"
  printf '%-6s %-7s %-27s' "$id" "$method" "$label"
  for i in "${!ACTORS[@]}"; do
    a=${ACTORS[$i]}
    [ "$destructive" = yes ] && reset
    args=(-s -o /dev/null -w '%{http_code}' -X "$method" "$BASE$path")
    [ -n "${TOKEN[$a]}" ] && args+=(-H "Authorization: Bearer ${TOKEN[$a]}")
    [ -n "$body" ] && args+=(-H 'Content-Type: application/json' -d "$body")
    got=$(curl "${args[@]}")
    cells=$((cells + 1))
    if [ "$got" = "${exp[$i]}" ]; then printf '%-6s' "$got"; else printf '%-6s' "$got*"; dev=$((dev + 1)); fi
  done
  printf '\n'
done
reset
printf '\n* = abatere de la politica securizată (401 anonim · 403 rol · 404 tenant · 400 câmp)\n'
printf 'abateri: %d din %d celule\n' "$dev" "$cells"
[ "$dev" -eq 0 ]
