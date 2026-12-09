# qualiadept-security-testing-owasp

[![security-gates](https://github.com/gdatcu/qualiadept-security-testing-owasp/actions/workflows/security-gates.yml/badge.svg)](https://github.com/gdatcu/qualiadept-security-testing-owasp/actions/workflows/security-gates.yml)
[![vulnerable-demo](https://github.com/gdatcu/qualiadept-security-testing-owasp/actions/workflows/vulnerable-demo.yml/badge.svg)](https://github.com/gdatcu/qualiadept-security-testing-owasp/actions/workflows/vulnerable-demo.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**FinPulse** – laborator de Security Testing pentru cursul QualiAdept *„Security Testing Aplicat pentru Ingineri QA (OWASP Top 10)”*.
**FinPulse** – the hands-on lab of the QualiAdept course *“Applied Security Testing for QA Engineers (OWASP Top 10)”*.
Curs gratuit / free course: https://qualiadept.eu/ro/sessions/security-testing-owasp/syllabus.html · EN: https://qualiadept.eu/en/sessions/security-testing-owasp/syllabus.html

> ⚖️ **Doar pe medii autorizate / Authorised environments only.** FinPulse este intenționat vulnerabil. Rulează-l numai pe `localhost`: `npm start` ascultă implicit doar pe `127.0.0.1` (variabila `HOST` schimbă adresa – nu o schimba pe un calculator din rețea), iar porturile din `docker-compose.yml` sunt publicate tot pe `127.0.0.1`. Toate payload-urile din curs sunt de **detecție**, nedistructive. Modul vulnerabil NU execută comenzi reale (shell simulat) și NU face trafic în afara laboratorului (rezolver SSRF fals). Nu folosi tehnicile împotriva sistemelor terților.

## RO – Pe scurt
| Folder | Ce conține |
|---|---|
| `lab/` | aplicația FinPulse (Node.js 22 LTS + Express 5, dependențe 100% JavaScript – fără build nativ) |
| `security-tests/` | suita Playwright + TypeScript (S1–S8): verde pe **secure**, „expected failures” documentate pe **vulnerable** |
| `examples/` | scripturile curl din curs (`examples/s<N>/*.sh`) – rulate în CI în ambele moduri → transcrieri |
| `.github/workflows/` | `security-gates.yml` (blocant), `vulnerable-demo.yml` (ne-blocant), `transcripts.yml`, `lockfiles.yml` |
| `docs/` | Sign-Off QualiAdept, șablon raport de vulnerabilitate (CVSS 4.0), șabloane de prompt AI |

### Descărcare / Get the lab
```bash
git clone https://github.com/gdatcu/qualiadept-security-testing-owasp.git
cd qualiadept-security-testing-owasp
```
Fără Git: butonul verde **Code → Download ZIP** de pe pagina repo-ului. Ai nevoie de **Node.js 22 LTS** (sau Docker Desktop).
Without Git: green **Code → Download ZIP** button. You need **Node.js 22 LTS** (or Docker Desktop).

> 🍴 Lucrezi la misiunile din curs? Fă un **fork** – workflow-urile GitHub Actions rulează și în contul tău, iar porțile de securitate îți arată imediat dacă o remediere a funcționat. / Working on the course missions? **Fork** it – the GitHub Actions workflows run in your account too.

### Pornire / Start
```bash
cd lab
npm ci
npm start                                   # http://localhost:3000  – mod VULNERABLE (implicit)
FINPULSE_MODE=secure PORT=3001 npm start    # Linux/macOS – mod SECURE
# Windows PowerShell:  $env:FINPULSE_MODE="secure"; $env:PORT="3001"; npm start
npm run reset                               # readuce datele la seed (sau POST /__lab/reset)
docker compose up --build                   # vulnerabil pe :3000, securizat pe :3001
```
Conturi: `alice@alpha.finpulse.test` / `Alpha#2026` (analyst, Org Alpha) · `admin@alpha.finpulse.test` / `Admin#2026` (admin, Org Alpha) · `vera@alpha.finpulse.test` / `Viewer#2026` (viewer, Org Alpha) · `bob@beta.finpulse.test` / `Beta#2026` (analyst, Org Beta).
Modul se vede în bannerul UI (roșu VULNERABLE / verde SECURE) și în header-ul `X-FinPulse-Mode`.

### Teste
```bash
cd security-tests && npm ci && npx playwright install chromium
npx playwright test --project=secure        # lab pe :3001 – totul trebuie să fie verde
npx playwright test --project=vulnerable    # lab pe :3000 – fiecare vulnerabilitate apare ca "expected failure"
```

## EN – Overview
Same routes in both modes; `FINPULSE_MODE=secure` switches on the fixes taught in the course. The table maps every session to its lab area:

| Session | OWASP 2021 (2025) | FinPulse area | Tests |
|---|---|---|---|
| S1 Threat modeling & attack surface | all | `/__lab/info`, auth on every route | `tests/s1` |
| S2 HTTP forensics & configuration | A05 (A02:2025) | headers/CSP/HSTS, stack traces, CORS, `/.env`, `/metrics`, `/actuator/*`, GraphQL introspection, `/uploads/` listing, TRACE | `tests/s2` |
| S3 Authentication, sessions, JWT | A07 (A07:2025) | login enumeration, 429 rate limit, cookie flags, logout/password-change revocation, reset tokens (secure: one valid link per user – FP-SEC-306 fixed in lab v4), JWT `alg:none` / weak secret / `exp` | `tests/s3` |
| S4 Access control | A01 (A01:2025) · API1/API3/API5 | BOLA on reports/invoices/orders, mass assignment, BFLA on `/admin/*` | `tests/s4` |
| S5 Server-side injection | A03 (A05:2025) | SQLi (WHERE/ORDER BY/LIMIT, sql.js), NoSQL operators, OS command injection (simulated shell) | `tests/s5` |
| S6 Client side | A03 / A05 / A04 | stored/reflected/DOM/attribute XSS, upload (SVG, magic bytes, size, path), CSRF (secure: anti-CSRF token on every form + cookie-authenticated API calls, Bearer calls exempt – lab v4), clickjacking | `tests/s6` |
| S7 Crypto/PII, business logic, SSRF | A02 (A04:2025), A04 (A06:2025), A10 (→A01:2025) | over-fetching, MD5 vs Argon2id, secrets in URL/logs, order state machine, TOCTOU races, SSRF to a fake metadata service | `tests/s7` |
| S8 Automation & sign-off | A06 (A03:2025), A08, A09 | npm audit, Trivy, ZAP baseline, Dependabot, Playwright gate, docs | `tests/s8`, workflows |

### CI
- **security-gates** (blocking): unit tests + self-check, `npm audit --audit-level=high` (secure profile), Trivy fs, Playwright `--project=secure`, ZAP baseline (`.zap/rules.tsv`), Docker build + smoke.
- **vulnerable-demo** (non-blocking): the same tools against the vulnerable build – they must find lodash/minimist advisories and every known vulnerability (Playwright `test.fail()` annotations).
- **transcripts**: on every push to `examples/**` (or manual dispatch) runs all `examples/s*/*.sh` against both modes and uploads the artifact `transcripts` → `transcripts/s<N>/<script>.vulnerable.txt` and `.secure.txt`.
- All third-party actions are pinned to commit SHAs (see the March 2026 `trivy-action` tag-hijack incident, CVE-2026-33634).

### Dependency profiles
`lab/package.json` = **vulnerable profile** (pins `lodash@4.17.15`, `minimist@1.2.5` on purpose so SCA tools have real findings).
`lab/profiles/secure/package.json` = **secure profile** (same packages, fixed versions) – `npm run audit:secure`, the security gate and the `finpulse-secure` Docker image use it.

## Licență / License
MIT for the code. Seed data, secrets, IBANs, CNP-like numbers and credentials are **fake**.
