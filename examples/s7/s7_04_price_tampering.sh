#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 7 · Preț controlat de client și cantități invalide la POST /orders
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
step 'api POST /api/v1/orders '\''{"items":[{"sku":"FP-PLAN-PRO","quantity":1}]}'\'' "{id, status, total}"'
step 'api POST /api/v1/orders '\''{"items":[{"sku":"FP-PLAN-PRO","quantity":1,"unitPrice":0.01}],"total":0.01}'\'' "{id, items, total, error, message} | with_entries(select(.value != null))"'
step 'api POST /api/v1/orders '\''{"items":[{"sku":"FP-PLAN-BASIC","quantity":-3}]}'\'' "{id, total, error, message} | with_entries(select(.value != null))"'
step 'api POST /api/v1/orders '\''{"items":[{"sku":"FP-PLAN-BASIC","quantity":1.5}]}'\'' "{id, total, error, message} | with_entries(select(.value != null))"'
step 'api POST /api/v1/orders '\''{"items":[{"sku":"FP-PLAN-GOLD","quantity":1}]}'\'' "{error, message}"'
