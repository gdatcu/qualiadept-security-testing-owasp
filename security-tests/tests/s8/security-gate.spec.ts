import { test, expect, knownVulnerability, USERS } from '../../lib/fixtures';

// S8 – the regression "gate": a compact smoke that would block a release if any core control regressed.
test.describe('S8 · release security gate', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  const pages = ['/', '/login', '/dashboard', '/search?q=x', '/reports/1043401', '/upload', '/settings/delete-account'];
  for (const path of pages) {
    test(`page ${path}: CSP + anti-framing + nosniff`, async ({ request, labMode }) => {
      knownVulnerability(labMode, 'A05 page without security headers');
      const r = await request.get(path);
      expect(r.status()).toBe(200);
      expect(r.headers()['content-security-policy']).toContain("default-src 'self'");
      expect(r.headers()['x-frame-options']).toBe('DENY');
      expect(r.headers()['x-content-type-options']).toBe('nosniff');
    });
  }

  test('RBAC matrix: 401 without token, 403 for viewer, 200 for admin', async ({ lab, request, playwright, baseURL, labMode }) => {
    knownVulnerability(labMode, 'API5 BFLA');
    const anon = await playwright.request.newContext({ baseURL });
    expect((await anon.get('/api/v1/admin/users')).status()).toBe(401);
    await anon.dispose();
    expect((await request.get('/api/v1/admin/users', { headers: await lab.as(USERS.vera) })).status()).toBe(403);
    expect((await request.get('/api/v1/admin/users', { headers: await lab.as(USERS.admin) })).status()).toBe(200);
  });

  test('no 5xx and no stack traces for malformed input', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A05/A10:2025 mishandled exceptional conditions');
    const h = await lab.as(USERS.alice);
    const probes = [
      request.get('/api/v1/reports/abc', { headers: h }),
      request.get('/api/v1/transactions?limit=abc', { headers: h }),
      request.get("/api/v1/transactions?search='", { headers: h }),
      request.post('/api/v1/customers/search', { headers: h, data: { email: { $where: 'sleep(1)' } } }),
      request.post('/api/v1/auth/login', { headers: { 'Content-Type': 'application/json' }, data: '{"email":' }),
    ];
    for (const r of await Promise.all(probes)) {
      expect(r.status(), r.url()).toBeLessThan(500);
      expect(await r.text()).not.toMatch(/at \w+ \(.*\.js:\d+:\d+\)/);
    }
  });
});
