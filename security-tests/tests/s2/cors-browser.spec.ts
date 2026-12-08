import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, expect, USERS, knownVulnerability } from '../../lib/fixtures';

// QualiAdept · Security Testing (OWASP) · Sesiunea 2, capitolul 6
// CORS cu credențiale demonstrat într-un browser REAL (Chromium): o pagină de pe alt origin
// (http://localhost:<port aleator>, servită de un mini-server HTTP pornit de test pe 127.0.0.1)
// încearcă să citească profilul utilizatorului autentificat cu fetch(..., { credentials: 'include' }).
// De ce un server real și nu page.route(): o pagină „fulfill”-uită de Playwright nu are adresă IP,
// iar Chromium (Local Network Access) o tratează ca site public și blochează orice cerere către localhost –
// testul ar trece și în modul vulnerabil fără să dovedească nimic (constatat în CI, lab v3).
// Aserțiunile descriu comportamentul SECURIZAT; în proiectul "vulnerable" testul este un eșec așteptat.
let evilServer: Server;
let EVIL = '';

test.beforeAll(async () => {
  evilServer = createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>evil</title><p>pagina atacatorului</p>');
  });
  await new Promise<void>((resolve) => evilServer.listen(0, '127.0.0.1', () => resolve()));
  EVIL = `http://localhost:${(evilServer.address() as AddressInfo).port}`;
});

test.afterAll(async () => {
  await new Promise<void>((resolve) => evilServer.close(() => resolve()));
});

test.describe('S2 · CORS cu credențiale în browser (FP-SEC-201)', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('o pagină de pe alt origin NU poate citi profilul victimei', async ({ page, context, lab, baseURL, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-201 CORS reflects any Origin with credentials');
    const token = await lab.login(USERS.alice);
    // victima este autentificată în FinPulse (cookie-ul de sesiune există în browser)
    await context.addCookies([{ name: 'fp_session', value: token, url: baseURL! }]);
    // „site-ul atacatorului”: alt origin (alt port) pe același calculator → same-site, deci cookie-ul Lax pleacă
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
