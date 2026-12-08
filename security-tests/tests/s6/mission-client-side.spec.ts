import { test, expect, USERS, IDS, PNG_1PX, knownVulnerability, setCookies } from '../../lib/fixtures';

// QualiAdept · Security Testing (OWASP) · Sesiunea 6 – soluția de referință a misiunii practice
// Matrice de DETECȚIE client-side: același set de payload-uri inofensive (setează doar window.__xss) în toate contextele de ieșire,
// upload cu nume și tipuri ostile, CSRF fără token valid, header-e anti-framing pe toate paginile HTML, atributele cookie-ului de sesiune.
// Oracolul descrie comportamentul SECURIZAT. ⚖️ Doar pe laboratorul FinPulse local.

const PAYLOADS = [
  '<img src=x onerror="window.__xss=1">',
  // ≤ 80 caractere: aceeași listă e folosită și pentru displayName (limita DTO din modul securizat = 1–80)
  '<svg><animate onbegin="window.__xss=1" attributeName=x dur=1s></animate></svg>',
  '<details open ontoggle="window.__xss=1">x</details>',
  '"><img src=x onerror=window.__xss=1>',
];
const fired = (page: import('@playwright/test').Page) => page.evaluate(() => (window as unknown as { __xss?: number }).__xss);

test.describe('S6 · misiune: matricea client-side', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('stored XSS: niciun payload din comentarii nu se execută în pagina raportului', async ({ lab, request, page, baseURL, labMode }) => {
    knownVulnerability(labMode, 'A03 stored XSS (comments)');
    const token = await lab.login(USERS.alice);
    for (const body of PAYLOADS) {
      const r = await request.post(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: { Authorization: `Bearer ${token}` }, data: { body } });
      expect(r.status()).toBe(201);
    }
    await page.context().addCookies([{ name: 'fp_session', value: token, url: baseURL! }]);
    await page.goto(`/reports/${IDS.reportAlpha}`);
    await expect(page.locator('.comment')).toHaveCount(2 + PAYLOADS.length);
    await page.waitForTimeout(1200);
    expect(await fired(page)).toBeUndefined();
  });

  test('reflected XSS: /search nu execută niciun payload', async ({ page, labMode }) => {
    knownVulnerability(labMode, 'A03 reflected XSS (/search)');
    for (const q of PAYLOADS) {
      await page.goto(`/search?q=${encodeURIComponent(q)}`);
      await page.waitForTimeout(300);
      expect(await fired(page), q).toBeUndefined();
    }
  });

  test('DOM XSS: #welcome= este afișat ca text pentru toate payload-urile', async ({ page, labMode }) => {
    knownVulnerability(labMode, 'A03 DOM XSS (/dashboard)');
    for (const p of PAYLOADS) {
      await page.goto('about:blank');
      await page.goto(`/dashboard#welcome=${encodeURIComponent(p)}`);
      await page.waitForTimeout(300);
      expect(await fired(page), p).toBeUndefined();
      await expect(page.locator('#welcome')).toHaveText(p);
    }
  });

  test('XSS în atribut: displayName nu iese din value="" pe /profile', async ({ lab, request, page, baseURL, labMode }) => {
    knownVulnerability(labMode, 'A03 XSS in attribute context (/profile)');
    const token = await lab.login(USERS.alice);
    await page.context().addCookies([{ name: 'fp_session', value: token, url: baseURL! }]);
    for (const displayName of PAYLOADS) {
      const r = await request.patch('/api/v1/profile', { headers: { Authorization: `Bearer ${token}` }, data: { displayName } });
      expect(r.status()).toBe(200);
      await page.goto('/profile');
      await page.waitForTimeout(300);
      expect(await fired(page), displayName).toBeUndefined();
      await expect(page.locator('#displayName')).toHaveValue(displayName);
    }
  });

  test('upload: tipurile periculoase și fișierele prea mari sunt respinse', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'Unrestricted upload (type / size)');
    const headers = await lab.as(USERS.alice);
    const cases: Array<[string, string, Buffer, number]> = [
      ['avatar.svg', 'image/svg+xml', Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'), 415],
      ['avatar.png', 'image/png', Buffer.from('<html><script>alert(1)</script></html>'), 415],
      ['avatar.html', 'text/html', Buffer.from('<script>alert(1)</script>'), 415],
      ['avatar.png.svg', 'image/png', Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>'), 415],
      ['big.png', 'image/png', Buffer.concat([PNG_1PX, Buffer.alloc(1024 * 1024 + 10, 0)]), 413],
    ];
    for (const [name, mimeType, buffer, status] of cases) {
      const r = await request.post('/api/v1/upload/avatar', { headers, multipart: { file: { name, mimeType, buffer } } });
      expect(r.status(), name).toBe(status);
    }
  });

  test('upload: numele trimise de client nu decid calea (traversal, backslash, extensii duble)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'Upload keeps client filename (path traversal)');
    const headers = await lab.as(USERS.alice);
    for (const name of ['../escaped.png', '..\\escaped.png', '../../src/app.png', 'avatar.png;.html', '.htaccess.png']) {
      const r = await request.post('/api/v1/upload/avatar', { headers, multipart: { file: { name, mimeType: 'image/png', buffer: PNG_1PX } } });
      expect(r.status(), name).toBe(201);
      const body = await r.json();
      expect(body.storedAs, name).toMatch(/^data\/uploads\/[0-9a-f-]{36}\.png$/);
      expect(JSON.stringify(body), name).not.toContain('resolvedPath');
    }
  });

  test('CSRF: orice POST /transfers fără perechea token + cookie validă primește 403', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'CSRF on POST /transfers');
    const token = await lab.login(USERS.alice);
    const form = { amount: '999', toIban: 'RO66EVIL0000000000000666' };
    const attempts: Array<[string, Record<string, string>]> = [
      ['fără token', { Cookie: `fp_session=${token}` }],
      ['token greșit', { Cookie: `fp_session=${token}; fp_csrf=${'a'.repeat(48)}` }],
      ['token doar în cookie', { Cookie: `fp_session=${token}; fp_csrf=${'b'.repeat(48)}` }],
    ];
    for (const [label, headers] of attempts) {
      const data = label === 'token greșit' ? { ...form, csrf_token: 'c'.repeat(48) } : form;
      const r = await request.post('/transfers', { headers: { ...headers, Origin: 'http://127.0.0.1:9999' }, form: data, maxRedirects: 0 });
      expect(r.status(), label).toBe(403);
    }
    const { total } = await (await request.get('/api/v1/transfers', { headers: { Authorization: `Bearer ${token}` } })).json();
    expect(total).toBe(0);
  });

  test('clickjacking: toate paginile HTML refuză încadrarea', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'Clickjacking (no frame-ancestors / XFO)');
    for (const path of ['/', '/login', '/dashboard', `/reports/${IDS.reportAlpha}`, '/search?q=x', '/upload', '/settings/delete-account']) {
      const r = await request.get(path, { maxRedirects: 0 });
      expect(r.headers()['x-frame-options'], path).toBe('DENY');
      expect(r.headers()['content-security-policy'], path).toContain("frame-ancestors 'none'");
    }
  });

  test('cookie-ul de sesiune: HttpOnly, Secure și SameSite', async ({ lab, labMode }) => {
    knownVulnerability(labMode, 'Session cookie without HttpOnly / Secure / SameSite');
    const r = await lab.loginResponse(USERS.alice.email, USERS.alice.password);
    const cookie = setCookies(r).find((c) => c.startsWith('fp_session='))!;
    expect(cookie).toMatch(/;\s*HttpOnly/i);
    expect(cookie).toMatch(/;\s*Secure/i);
    expect(cookie).toMatch(/;\s*SameSite=(Lax|Strict)/i);
  });
});
