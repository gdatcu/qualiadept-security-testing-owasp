#!/usr/bin/env bash
# QualiAdept · Security Testing (OWASP) · Sesiunea 7 · helper-e pentru laboratoare (examples/s7/tools/s7_lib.sh)
# ⚖️ Doar pe laboratorul local FinPulse (BASE implicit http://localhost:3000). Necesită curl și jq.
BASE="${BASE:-http://localhost:3000}"

# api METODĂ CALE [JSON] [FILTRU_JQ]
#   trimite cererea cu tokenul din $TOKEN și afișează „HTTP <cod> <corp JSON compact>”
api() {
  local method="$1" path="$2" data="${3:-}" filter="${4:-.}" out code
  out=$(mktemp)
  local args=(-g -s -o "$out" -w '%{http_code}' -X "$method" "$BASE$path")
  [ -n "${TOKEN:-}" ] && args+=(-H "Authorization: Bearer $TOKEN")
  [ -n "$data" ] && args+=(-H 'Content-Type: application/json' -d "$data")
  code=$(curl "${args[@]}")
  printf 'HTTP %s ' "$code"
  jq -c "$filter" "$out" 2>/dev/null || cat "$out"
  echo
  rm -f "$out"
}

# parallel N CALE JSON [HEADER]
#   trimite N cereri POST identice SIMULTAN și afișează codul + corpul fiecăreia
#   (test de concurență, nu de încărcare: maximum 10 cereri)
parallel() {
  local n="$1" path="$2" data="$3" extra="${4:-}" dir i
  [ "$n" -le 10 ] || { echo 'maximum 10 cereri: test de concurență, nu test de încărcare'; return 1; }
  dir=$(mktemp -d)
  for i in $(seq 1 "$n"); do
    curl -s -o "$dir/$i.json" -w '%{http_code}' -X POST "$BASE$path" \
      -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
      ${extra:+-H "$extra"} -d "$data" > "$dir/$i.code" &
  done
  wait
  for i in $(seq 1 "$n"); do printf '#%s HTTP %s %s\n' "$i" "$(cat "$dir/$i.code")" "$(cat "$dir/$i.json")"; done
  rm -rf "$dir"
}

# preview URL  → GET /api/v1/link-preview?url=URL (orice rol); afișează doar câmpurile utile
preview() {
  api GET "/api/v1/link-preview?url=$1" '' \
    '{status, title, location, bodySnippet: (.bodySnippet // null | if . then .[0:110] else . end), redirects, error, message} | with_entries(select(.value != null))'
}

# webhook URL  → POST /api/v1/webhooks/test {"url": URL} (doar admin)
webhook() {
  api POST /api/v1/webhooks/test "{\"url\":\"$1\"}" \
    '{status, contentType, bodySnippet, error, message} | with_entries(select(.value != null))'
}
