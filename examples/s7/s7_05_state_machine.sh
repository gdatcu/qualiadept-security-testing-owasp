#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 7 · Mașina de stări a comenzilor: plata fără aprobare și calea corectă
# ⚖️ Rulează DOAR pe laboratorul local FinPulse. BASE implicit: http://localhost:3000
set -u
BASE="${BASE:-http://localhost:3000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/../_lib.sh" ] && source "$HERE/../_lib.sh"
type login >/dev/null 2>&1 || login() { curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$2\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
source "$HERE/tools/s7_lib.sh"
step() { printf 'qa@finpulse-lab:~$ %s\n' "$1"; eval "$1"; printf '\n'; }
type lab_reset >/dev/null 2>&1 && lab_reset
cd "$HERE"

step 'TOKEN=$(login alice@alpha.finpulse.test '\''Alpha#2026'\'')'
step 'ADMIN=$(login admin@alpha.finpulse.test '\''Admin#2026'\'')'
step 'ORDER=$(curl -s -X POST "$BASE/api/v1/orders" -H "Authorization: Bearer $TOKEN" -H '\''Content-Type: application/json'\'' -d '\''{"items":[{"sku":"FP-PLAN-BASIC","quantity":1}]}'\'' | jq -r .id); echo "ORDER=$ORDER"'
step 'api POST /api/v1/orders/$ORDER/submit "" "{id, status}"'
step 'api POST /api/v1/orders/$ORDER/approve "" "{error, message}"'
step 'api POST /api/v1/orders/$ORDER/pay "" "{id, status, charged, error, message} | with_entries(select(.value != null))"'
step 'TOKEN=$ADMIN api POST /api/v1/orders/$ORDER/approve "" "{id, status, approvedBy, error, message} | with_entries(select(.value != null))"'
step 'api POST /api/v1/orders/$ORDER/pay "" "{id, status, charged, error, message} | with_entries(select(.value != null))"'
step 'api POST /api/v1/orders/5002/pay "" "{id, tenantId, status, error, message} | with_entries(select(.value != null))"'
