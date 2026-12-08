# FinPulse security regression suite (Playwright + TypeScript)

```bash
npm ci
npx playwright install chromium
npx playwright test --project=secure       # FinPulse secure on http://localhost:3001 (SECURE_URL to override)
npx playwright test --project=vulnerable   # FinPulse vulnerable on http://localhost:3000 (VULN_URL to override)
npx playwright show-report
```
Every assertion describes the **secure** behaviour. Tests that detect a known vulnerability start with
`knownVulnerability(labMode, '<id>')` → `test.fail()` in the vulnerable project: the run stays green while the HTML report lists
each finding as an *expected failure*. If a vulnerability disappears from the vulnerable build, the test turns red ("expected to fail, but passed").
Tests reset the lab (`POST /__lab/reset`) before each test and run with `workers: 1`.
