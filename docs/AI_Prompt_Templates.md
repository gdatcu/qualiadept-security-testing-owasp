# Șabloane de prompt AI pentru Security Testing / AI prompt templates (QualiAdept)

> **Guardrails:** nu lipi secrete, tokenuri, date personale reale sau cod proprietar într-un AI public. Folosește doar datele FAKE din laboratorul FinPulse. Tratează răspunsul AI ca pe o ipoteză: fiecare idee se verifică cu un test reproductibil.
> Never paste secrets, tokens, real personal data or proprietary code into a public AI. Treat every AI answer as a hypothesis to verify.

## 1. Threat brainstorming (STRIDE-lite) – S1
```
Rol: ești un security tester senior. Context: aplicație SaaS multi-tenant „FinPulse” (rapoarte financiare,
facturi, portofel, upload avatar, webhooks). Actori: viewer < analyst < admin, două organizații (tenants).
Sarcină: pentru fluxul <DESCRIE FLUXUL> listează amenințări pe categorii STRIDE. Pentru fiecare: actor,
punct de intrare (rută HTTP), precondiții, impact, cum o TESTEZ (request concret), și categoria OWASP Top 10
2021 + API Security Top 10 2023. Format: tabel Markdown. Nu inventa rute: folosește doar lista de mai jos.
Rute: <LIPEȘTE DIN LAB_SPEC / OpenAPI>
```

## 2. Abuse cases din user stories – S1/S4
```
Transformă user story-ul de mai jos în 8–10 abuse cases („Ca atacator autentificat în tenantul A, vreau…”).
Include: BOLA/IDOR, BFLA, mass assignment, race condition, business logic. Pentru fiecare dă criteriul de
acceptanță SECURIZAT (status HTTP + corp de eroare) pe care îl pot transforma într-un test Playwright.
User story: <TEXT>
```

## 3. Generare de teste de regresie – S8
```
Scrie un test Playwright Test (TypeScript) care verifică că <CONTROL> funcționează. Folosește fixture-ul
`lab` (lab.as(user) returnează headere Authorization) și `request`. Aserțiunile descriu comportamentul
SECURE; în proiectul „vulnerable” testul e marcat cu knownVulnerability(labMode, '<ID>').
Nu folosi API-uri Playwright inexistente; dacă nu ești sigur, spune explicit.
```

## 4. Triaj de rezultate scanner – S8
```
Mai jos este un extras din raportul ZAP baseline / Trivy / npm audit. Pentru fiecare constatare:
(1) e adevărat pozitiv în contextul nostru? de ce, (2) ce test manual o confirmă, (3) severitate propusă,
(4) remediere minimă. Marchează clar ce NU poți stabili din datele primite.
<EXTRAS FĂRĂ SECRETE>
```

## 5. Raport de vulnerabilitate – S8
```
Pe baza notițelor de mai jos, completează șablonul QualiAdept de raport (docs/Vulnerability_Report_Template_CVSS4.md).
Propune vectorul CVSS 4.0 cu justificare pentru fiecare metrică, dar NU calcula scorul – îl calculez în
calculatorul FIRST. Păstrează pașii de reproducere exact cum sunt.
<NOTIȚE>
```

## 6. Review de cod orientat pe securitate – S5/S6
```
Analizează funcția de mai jos pentru injecții (SQL/NoSQL/OS), XSS și validare lipsă. Pentru fiecare problemă:
linia, payload-ul de DETECȚIE nedistructiv cu care o confirm în laboratorul local, și fix-ul (interogare
parametrizată, allowlist, encoding contextual). Fără payload-uri distructive.
<COD>
```
