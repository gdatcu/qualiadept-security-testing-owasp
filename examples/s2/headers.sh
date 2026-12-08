#!/usr/bin/env bash
# S2 – HTTP forensics: security headers and fingerprinting
# ⚖️ Doar pe medii autorizate – rulează numai împotriva laboratorului FinPulse local.
set -u
source "$(dirname "$0")/../_lib.sh"
lab_reset
show curl -s -I "$BASE/"
show curl -s -I "$BASE/login"
