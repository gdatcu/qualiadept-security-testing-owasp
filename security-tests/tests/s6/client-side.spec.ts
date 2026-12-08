import { test, expect, knownVulnerability, USERS, IDS, PNG_1PX } from '../../lib/fixtures';

// S6 – XSS (stored, reflected, DOM, attribute), upload, CSRF, clickjacking
test.describe('S6 · client-side security', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  const XSS = '<img src=x onerror="window.__xss=1">';

  test('seed comment keeps legitimate formatting', async ({ lab, request }) => {
    const r = await request.get(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: await lab.as(USERS.alice) });
    const { items } = await r.json();
    expect(items[0].body).toContain('<b>septembrie</b>');
  });

  test('stored XSS: comment HTML is sanitised by the API', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 stored XSS (API)');
    const h = await lab.as(USERS.alice);
    const created = await request.post(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: h, data: { body: `Salut ${XSS} <b>ok</b>` } });
    expect(created.status()).toBe(201);
    const { items } = await (await request.get(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: h })).json();
    const last = items[items.length - 1].body as string;
    expect(last).not.toContain('<img');
    expect(last).toContain('&lt;img');
    expect(last).toContain('<b>ok</b>');
  });

  test('stored XSS: payload does not execute in the report page', async ({ lab, request, page, baseURL, labMode }) => {
    knownVulnerability(labMode, 'A03 stored XSS (browser)');
    const token = await lab.login(USERS.alice);
    await request.post(`/api/v1/reports/${IDS.reportAlpha}/comments`, { headers: { Authorization: `Bearer ${token}` }, data: { body: XSS } });
    await page.context().addCookies([{ name: 'fp_session', value: token, url: baseURL! }]);
    await page.goto(`/reports/${IDS.reportAlpha}`);
    await expect(page.locator('.comment')).toHaveCount(3);
    await page.waitForTimeout(500);
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  });

  test('reflected XSS: /search encodes q', async ({ request, page, labMode }) => {
    knownVulnerability(labMode, 'A03 reflected XSS');
    const q = '<script>window.__xss=1</script>';
    const html = await (await request.get(`/search?q=${encodeURIComponent(q)}`)).text();
    expect(html).toContain('Rezultate pentru: &lt;script&gt;window.__xss=1&lt;/script&gt;');
    await page.goto(`/search?q=${encodeURIComponent(q)}`);
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  });

  test('DOM XSS: #welcome= is rendered as text', async ({ page, labMode }) => {
    knownVulnerability(labMode, 'A03 DOM XSS (location.hash → innerHTML)');
    await page.goto(`/dashboard#welcome=${encodeURIComponent(XSS)}`);
    await page.waitForTimeout(500);
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    await expect(page.locator('#welcome')).toHaveText(XSS);
  });

  test('attribute XSS: displayName is encoded inside value=""', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 XSS in attribute context');
    const h = await lab.as(USERS.alice);
    const evil = '"><img src=x onerror=window.__xss=1>';
    // secure mode accepts the string (it is valid text) but must encode it on output
    await request.patch('/api/v1/profile', { headers: h, data: { displayName: evil } });
    const html = await (await request.get('/profile', { headers: h })).text();
    expect(html).not.toContain('value=""><img');
    expect(html).toContain('value="&quot;&gt;&lt;img src=x onerror=window.__xss=1&gt;"');
  });

  test('upload: SVG (with script) is refused – 415', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'Unrestricted upload (SVG)');
    const svg = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(document.domain)</script></svg>';
    const r = await request.post('/api/v1/upload/avatar', {
      headers: await lab.as(USERS.alice),
      multipart: { file: { name: 'avatar.svg', mimeType: 'image/svg+xml', buffer: Buffer.from(svg) } },
    });
    expect(r.status()).toBe(415);
    expect(await r.json()).toEqual({ error: 'unsupported_media_type', message: 'Only PNG, JPEG or GIF images are allowed' });
  });

  test('upload: extension/Content-Type spoofing is detected by magic bytes', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'Upload trusts extension + Content-Type');
    const r = await request.post('/api/v1/upload/avatar', {
      headers: await lab.as(USERS.alice),
      multipart: { file: { name: 'avatar.png', mimeType: 'image/png', buffer: Buffer.from('<html><script>alert(1)</script></html>') } },
    });
    expect(r.status()).toBe(415);
  });

  test('upload: > 1 MB → 413', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'Upload without size limit');
    const big = Buffer.concat([PNG_1PX, Buffer.alloc(1024 * 1024 + 10, 0)]);
    const r = await request.post('/api/v1/upload/avatar', {
      headers: await lab.as(USERS.alice),
      multipart: { file: { name: 'big.png', mimeType: 'image/png', buffer: big } },
    });
    expect(r.status()).toBe(413);
    expect(await r.json()).toEqual({ error: 'payload_too_large', message: 'File exceeds 1 MB' });
  });

  test('upload: valid PNG gets a random server-side name and is served as attachment', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'Upload keeps client filename / served inline');
    const h = await lab.as(USERS.alice);
    const r = await request.post('/api/v1/upload/avatar', {
      headers: h,
      multipart: { file: { name: '../../src/avatar.png', mimeType: 'image/png', buffer: PNG_1PX } },
    });
    expect(r.status()).toBe(201);
    const body = await r.json();
    expect(body.storedAs).toMatch(/^data\/uploads\/[0-9a-f-]{36}\.png$/);
    const served = await request.get(body.url);
    expect(served.headers()['content-disposition']).toContain('attachment');
    expect(served.headers()['x-content-type-options']).toBe('nosniff');
  });

  test('CSRF: cookie-authenticated form POST without token → 403', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'CSRF on POST /transfers');
    const token = await lab.login(USERS.alice);
    const r = await request.post('/transfers', {
      headers: { Cookie: `fp_session=${token}`, Origin: 'http://127.0.0.1:9999' },
      form: { amount: '999', toIban: 'RO66EVIL0000000000000666' },
      maxRedirects: 0,
    });
    expect(r.status()).toBe(403);
    expect(await r.json()).toEqual({ error: 'csrf', message: 'Invalid CSRF token' });
  });

  test('CSRF: the real form (with its token) still works', async ({ lab, request, labMode }) => {
    test.skip(labMode === 'vulnerable', 'token only exists in secure mode');
    const token = await lab.login(USERS.alice);
    const page = await request.get('/transfers', { headers: { Authorization: `Bearer ${token}` } });
    const html = await page.text();
    const csrf = /name="csrf_token" value="([0-9a-f]+)"/.exec(html)?.[1];
    expect(csrf).toBeTruthy();
    const r = await request.post('/transfers', {
      headers: { Cookie: `fp_session=${token}; fp_csrf=${csrf}` },
      form: { amount: '10', toIban: 'RO49AAAA1B31007593840000', csrf_token: csrf! },
    });
    expect(r.status()).toBe(200);
    expect(await r.text()).toContain('Transfer executat');
  });

  test('CSRF: the attacker page cannot move money (browser, cross-site)', async ({ lab, page, request, baseURL, labMode }) => {
    test.skip(labMode === 'vulnerable', 'browser cookie defaults (Lax-by-default) make the vulnerable result browser-dependent; see the API test');
    await page.goto('/login');
    await page.fill('#email', USERS.alice.email);
    await page.fill('#password', USERS.alice.password);
    await Promise.all([page.waitForURL('**/dashboard'), page.click('#login-btn')]);
    const port = new URL(baseURL!).port;
    await page.goto(`http://127.0.0.1:${port}/__lab/evil/csrf.html?target=${encodeURIComponent(`http://localhost:${port}`)}`);
    await page.waitForLoadState('load');
    const h = await lab.as(USERS.alice);
    const { total } = await (await request.get('/api/v1/transfers', { headers: h })).json();
    expect(total).toBe(0);
  });

  test('clickjacking: sensitive page cannot be framed', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'Clickjacking (no frame-ancestors / XFO)');
    const r = await request.get('/settings/delete-account');
    expect(r.headers()['x-frame-options']).toBe('DENY');
    expect(r.headers()['content-security-policy']).toContain("frame-ancestors 'none'");
  });
});
