#!/usr/bin/env bash
# S6 – avatar upload: SVG, spoofed type, size, filename
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
ALICE=$(login "$ALICE_EMAIL" "$ALICE_PW")
TMP=$(mktemp -d)
printf '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(document.domain)</script></svg>' > "$TMP/avatar.svg"
printf '<html><script>alert(1)</script></html>' > "$TMP/fake.png"
printf '\x89PNG\r\n\x1a\n' > "$TMP/ok.png"
show curl -i -s -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $ALICE" -F "file=@$TMP/avatar.svg;type=image/svg+xml"
show curl -i -s -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $ALICE" -F "file=@$TMP/fake.png;type=image/png"
show curl -i -s -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $ALICE" -F "file=@$TMP/ok.png;type=image/png;filename=../escaped.png"
show curl -i -s -X POST "$BASE/api/v1/upload/avatar" -H "Authorization: Bearer $ALICE" -F "file=@$TMP/ok.png;type=image/png;filename=../../src/evil.png"
show curl -s -I "$BASE/uploads/avatar.svg"
rm -rf "$TMP"
