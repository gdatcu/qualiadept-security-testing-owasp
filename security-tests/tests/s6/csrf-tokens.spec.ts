import { test, expect, knownVulnerability, USERS, IDS, PNG_1PX, setCookies } from '../../lib/fixtures';

// S6 – anti-CSRF tokens on EVERY HTML form (lab v4; closes ZAP baseline alert 10202 "Absence of Anti-CSRF Tokens").
// Scheme (secure mode): double-submit cookie, the same one POST /transfers has used since lab v1 –
//   cookie fp_csrf (HttpOnly; Secure; SameSite=Strict) + <input type="hidden" name="csrf_token"> in the form,
//   the page script echoes it in the X-CSRF-Token header (fetch) or the form field csrf_token (no-JS fallback).
// Enforced for POST/PUT/PATCH/DELETE on /api/v1 authenticated with the fp_session COOKIE.
// Exempt: "Authorization: Bearer …" / "X-API-Key" calls – the browser never attaches them by itself, so a
// cross-site page cannot ride on them (CSRF needs ambient credentials). ⚖️ Only against the local FinPulse lab.
const FORM_PAGES = ['/login', `/reports/${IDS.reportAlpha}`, '/upload', '/profile', '/transfers'];
const tokenOf = (html: string): string | undefined => /name="csrf_token" value="([0-9a-f]{48})"/.exec(html)?.[1];

test.describe('S6 · anti-CSRF tokens on all forms (ZAP 10202)', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('every POST form carries a csrf_token that matches the fp_csrf cookie', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-604 forms without anti-CSRF token (ZAP 10202)');
    const token = await lab.login(USERS.alice);
    for (const path of FORM_PAGES) {
      const r = await request.get(path, { headers: { Authorization: `Bearer ${token}` }, maxRedirects: 0 });
      expect(r.status(), path).toBe(200);
      const html = await r.text();
      expect(html, path).toMatch(/<form[^>]*method="post"/i);
      const hidden = tokenOf(html);
      expect(hidden, `${path}: hidden csrf_token`).toBeTruthy();
      const cookie = setCookies(r).find((c) => c.startsWith('fp_csrf=')) ?? '';
      expect(cookie, path).toContain(`fp_csrf=${hidden}`);
      expect(cookie, path).toMatch(/;\s*HttpOnly/i);
      expect(cookie, path).toMatch(/;\s*Secure/i);
      expect(cookie, path).toMatch(/;\s*SameSite=Strict/i);
    }
  });

  test('cookie-authenticated API calls without X-CSRF-Token → 403', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-604 CSRF on the JSON endpoints behind the forms');
    const token = await lab.login(USERS.alice);
    const cookieOnly = { Cookie: `fp_session=${token}` };
    const wrong = { Cookie: `fp_session=${token}; fp_csrf=${'a'.repeat(48)}`, 'X-CSRF-Token': 'b'.repeat(48) };
    const calls = [
      ['PATCH /api/v1/profile', () => request.patch('/api/v1/profile', { headers: cookieOnly, data: { displayName: 'CSRF' } })],
      ['POST comments', () => request.post(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: cookieOnly, data: { body: 'csrf' } })],
      ['POST comments (wrong token)', () => request.post(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: wrong, data: { body: 'csrf' } })],
      ['POST upload (multipart)', () => request.post('/api/v1/upload/avatar', {
        headers: cookieOnly, multipart: { file: { name: 'a.png', mimeType: 'image/png', buffer: PNG_1PX } },
      })],
      ['POST logout', () => request.post('/api/v1/auth/logout', { headers: cookieOnly })],
    ] as const;
    for (const [label, call] of calls) {
      const r = await call();
      expect(r.status(), label).toBe(403);
      expect(await r.json(), label).toEqual({ error: 'csrf', message: 'Invalid CSRF token' });
    }
    // nothing was changed
    const h = { Authorization: `Bearer ${token}` };
    expect((await (await request.get('/api/v1/profile', { headers: h })).json()).displayName).not.toBe('CSRF');
    expect((await (await request.get(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: h })).json()).total).toBe(2);
  });

  test('login CSRF: a form-encoded (cross-site style) login without token → 403', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-604 login CSRF (form-encoded login accepted without token)');
    const r = await request.post('/api/v1/auth/login', { form: { email: USERS.alice.email, password: USERS.alice.password } });
    expect(r.status()).toBe(403);
    expect(setCookies(r).find((c) => c.startsWith('fp_session='))).toBeUndefined();
  });

  test('the token from the page makes the same calls succeed (header and no-JS form field)', async ({ lab, request, labMode }) => {
    test.skip(labMode === 'vulnerable', 'the token only exists in secure mode');
    const token = await lab.login(USERS.alice);
    const page = await request.get(`/reports/${IDS.reportAlpha}`, { headers: { Cookie: `fp_session=${token}` } });
    const csrf = tokenOf(await page.text())!;
    expect(csrf).toBeTruthy();
    const headers = { Cookie: `fp_session=${token}; fp_csrf=${csrf}`, 'X-CSRF-Token': csrf };
    expect((await request.patch('/api/v1/profile', { headers, data: { displayName: 'Alice Pop' } })).status()).toBe(200);
    expect((await request.post(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers, data: { body: 'cu token' } })).status()).toBe(201);
    expect((await request.post('/api/v1/upload/avatar', {
      headers, multipart: { file: { name: 'a.png', mimeType: 'image/png', buffer: PNG_1PX } },
    })).status()).toBe(201);
    // no-JS fallback: the token travels as the csrf_token form field (urlencoded and multipart)
    const cookieOnly = { Cookie: `fp_session=${token}; fp_csrf=${csrf}` };
    expect((await request.post(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: cookieOnly, form: { body: 'fără JS', csrf_token: csrf } })).status()).toBe(201);
    expect((await request.post('/api/v1/upload/avatar', {
      headers: cookieOnly, multipart: { csrf_token: csrf, file: { name: 'b.png', mimeType: 'image/png', buffer: PNG_1PX } },
    })).status()).toBe(201);
  });

  test('Bearer-token API calls are exempt (no ambient credential → no CSRF)', async ({ lab, request }) => {
    const h = await lab.as(USERS.alice);
    expect((await request.patch('/api/v1/profile', { headers: h, data: { displayName: 'Alice Bearer' } })).status()).toBe(200);
    expect((await request.post(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: h, data: { body: 'bearer' } })).status()).toBe(201);
  });

  test('the real UI forms still work in the browser (login → comment → profile → avatar)', async ({ page }) => {
    await page.goto('/login');
    await page.fill('#email', USERS.alice.email);
    await page.fill('#password', USERS.alice.password);
    await Promise.all([page.waitForURL('**/dashboard'), page.click('#login-btn')]);
    await page.goto(`/reports/${IDS.reportAlpha}`);
    await expect(page.locator('.comment')).toHaveCount(2);
    await page.fill('#comment-body', 'Comentariu trimis din formular');
    await page.click('#comment-form button[type="submit"]');
    await expect(page.locator('.comment')).toHaveCount(3);
    await page.goto('/profile');
    await page.fill('#displayName', 'Alice din formular');
    await page.click('#profile-form button[type="submit"]');
    await expect(page.locator('#profile-msg')).toHaveText('Salvat');
    await page.goto('/upload');
    await page.setInputFiles('#file', { name: 'avatar.png', mimeType: 'image/png', buffer: PNG_1PX });
    await page.click('#upload-form button[type="submit"]');
    await expect(page.locator('#upload-result')).toContainText('data/uploads/');
  });
});
