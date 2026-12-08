# QualiAdept Security Sign-Off – template (RO / EN)

> Completează un Sign-Off pentru fiecare release/feature care atinge date, autentificare, plăți sau integrări.
> Fill in one Sign-Off per release/feature that touches data, authentication, payments or integrations.

| Câmp / Field | Valoare / Value |
|---|---|
| Produs / Product | FinPulse |
| Release / Build | `v1.0.0` · commit `<sha>` |
| Mediu testat / Environment | local lab · `FINPULSE_MODE=secure` · `http://localhost:3001` |
| Perioadă / Test window | `2026-12-__` → `2026-12-__` |
| Tester(i) | `<nume>` |
| Scope (in) | API `/api/v1/*`, web UI, uploads, webhooks |
| Scope (out) | infrastructură cloud reală, terți / real cloud, third parties |
| Autorizare / Authorisation | link la aprobare (ticket) – **obligatoriu** |

## 1. Rezumat executiv / Executive summary
- Decizie / Decision: **GO** / **GO cu condiții / GO with conditions** / **NO-GO**
- Motiv în 2 fraze / Reason in two sentences.

## 2. Dovezi automate / Automated evidence
| Gate | Rezultat / Result | Link run CI |
|---|---|---|
| Unit + self-check (no child_process) | ✅/❌ | `<url>` |
| npm audit (secure profile, `--audit-level=high`) | ✅/❌ | `<url>` |
| Trivy fs (HIGH/CRITICAL) | ✅/❌ | `<url>` |
| Playwright security suite – project `secure` | `<passed>/<total>` | `<url>` |
| OWASP ZAP baseline (rules `.zap/rules.tsv`) | ✅/❌ (`<n>` WARN) | `<url>` |
| Docker build & smoke | ✅/❌ | `<url>` |

## 3. Acoperire OWASP / OWASP coverage
| OWASP Top 10 2021 (2025) | Teste / Tests | Rezultat | Observații |
|---|---|---|---|
| A01 Broken Access Control (A01:2025) | `tests/s4/*`, `tests/s7` (users) | | |
| A02 Cryptographic Failures (A04:2025) | `tests/s7` (password-audit, api_key) | | |
| A03 Injection (A05:2025) | `tests/s5/*`, `tests/s6` (XSS) | | |
| A04 Insecure Design (A06:2025) | `tests/s7` (orders, races) | | |
| A05 Security Misconfiguration (A02:2025) | `tests/s2/*`, `tests/s8` | | |
| A06 Vulnerable Components (A03:2025 Supply Chain) | npm audit, Trivy, Dependabot | | |
| A07 Identification & Authentication Failures (A07:2025) | `tests/s3/*` | | |
| A08 Software & Data Integrity (A08:2025) | pinned actions (SHA), lockfiles | | |
| A09 Logging & Monitoring (A09:2025) | `tests/s7` (log masking) | | |
| A10 SSRF (→ A01:2025) | `tests/s7` (SSRF) | | |
| — (A10:2025 Mishandling of Exceptional Conditions) | `tests/s8` (no 5xx / stack traces) | | |

## 4. Constatări deschise / Open findings
| ID | Titlu | CVSS 4.0 (vector + scor) | Severitate | Owner | Termen / Due | Status |
|---|---|---|---|---|---|---|
| FP-SEC-___ | | `CVSS:4.0/...` | | | | open / risk accepted |

## 5. Riscuri acceptate / Accepted risks
Pentru fiecare: cine a acceptat, până când, ce compensează riscul. / For each: who accepted, until when, compensating control.

## 6. Semnături / Sign-off
| Rol / Role | Nume | Data | Semnătură |
|---|---|---|---|
| QA Security Tester | | | |
| Tech Lead | | | |
| Product Owner | | | |
