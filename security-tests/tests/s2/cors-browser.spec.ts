import { test, expect, USERS, knownVulnerability } from '../../lib/fixtures';

// QualiAdept · Security Testing (OWASP) · Sesiunea 2, capitolul 6
// CORS cu credențiale demonstrat într-un browser REAL (Chromium): o pagină de pe alt origin
// (http://localhost:8081, servită de Playwright prin page.route – niciun server real) încearcă
// să citească profilul utilizatorului autentificat cu fetch(..., { credentials: 'include' }).
// Aserțiunile descriu comportamentul SECURIZAT; în proiectul "vulnerable" testul este un eșec așteptat.
const EVIL = 'http://localhost:8081';

test.describe('S2 · CORS cu credențiale în browser (FP-SEC-201)', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('o pagină de pe alt origin NU poate citi profilul victimei', async ({ page, context, lab, baseURL, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-201 CORS reflects any Origin with credentials');
    const token = await lab.login(USERS.alice);
    // victima este autentificată în FinPulse (cookie-ul de sesiune există în browser)
    await context.addCookies([{ name: 'fp_session', value: token, url: baseURL! }]);
    // „site-ul atacatorului”: o pagină goală, livrată local de Playwright
    await page.route(`${EVIL}/**`, (route) =>
      route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>evil</title><p>pagina atacatorului</p>' }),
    );
    await page.goto(`${EVIL}/steal.html`);
    const result = await page.evaluate(async (api) => {
      try {
        const r = await fetch(`${api}/api/v1/profile`, { credentials: 'include' });
        return { read: true, status: r.status, body: (await r.text()).slice(0, 200) };
      } catch (e) {
        return { read: false, error: String(e) };
      }
    }, baseURL);
    // securizat: browserul blochează citirea (TypeError: Failed to fetch), pentru că lipsește Access-Control-Allow-Origin
    expect(result.read, JSON.stringify(result)).toBe(false);
  });

  test('aplicația însăși (origine din allowlist) citește profilul normal', async ({ page, context, lab, baseURL }) => {
    const token = await lab.login(USERS.alice);
    await context.addCookies([{ name: 'fp_session', value: token, url: baseURL! }]);
    await page.goto(`${baseURL}/login`);
    const status = await page.evaluate(async () => (await fetch('/api/v1/profile', { credentials: 'include' })).status);
    expect(status).toBe(200);
  });
});
