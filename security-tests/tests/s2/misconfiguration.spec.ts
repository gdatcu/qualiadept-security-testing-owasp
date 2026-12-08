import { test, expect, knownVulnerability } from '../../lib/fixtures';

// S2 – A05 Security Misconfiguration (WSTG-CONF-*, ASVS V3/V13)
test.describe('S2 · HTTP headers, errors, CORS, exposed endpoints', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  for (const path of ['/', '/login', '/api/v1/auth/login']) {
    test(`security headers present on ${path}`, async ({ request, labMode }) => {
      knownVulnerability(labMode, 'A05 missing security headers');
      const r = path.startsWith('/api') ? await request.post(path, { data: {} }) : await request.get(path);
      const h = r.headers();
      expect(h['content-security-policy']).toContain("frame-ancestors 'none'");
      expect(h['content-security-policy']).toContain("object-src 'none'");
      expect(h['content-security-policy']).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+'/);
      expect(h['strict-transport-security']).toBe('max-age=31536000; includeSubDomains');
      expect(h['x-frame-options']).toBe('DENY');
      expect(h['x-content-type-options']).toBe('nosniff');
      expect(h['referrer-policy']).toBe('strict-origin-when-cross-origin');
      expect(h['permissions-policy']).toBe('camera=(), microphone=(), geolocation=()');
      expect(h['cross-origin-opener-policy']).toBe('same-origin');
    });
  }

  test('no technology fingerprinting headers', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A05 X-Powered-By / Server version');
    const r = await request.get('/');
    expect(r.headers()['x-powered-by']).toBeUndefined();
    expect(r.headers()['server'] ?? '').not.toMatch(/\d/);
  });

  test('CSP nonce changes on every response', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A05 no CSP');
    const a = (await request.get('/login')).headers()['content-security-policy'];
    const b = (await request.get('/login')).headers()['content-security-policy'];
    expect(a).toBeTruthy();
    expect(a).not.toEqual(b);
  });

  test('errors are generic – no stack trace (GET /api/v1/reports/abc)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A05 verbose errors / stack trace');
    const headers = await lab.as({ email: 'alice@alpha.finpulse.test', password: 'Alpha#2026' });
    const r = await request.get('/api/v1/reports/abc', { headers });
    expect(r.status()).toBe(400);
    const body = await r.json();
    expect(body).toEqual({ error: 'bad_request', message: 'Invalid report id' });
    expect(JSON.stringify(body)).not.toContain('.js:');
  });

  test('CORS: a foreign origin is NOT reflected', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A05 CORS reflects any Origin with credentials');
    const r = await request.get('/api/v1/reports', { headers: { Origin: 'https://evil.example' } });
    expect(r.headers()['access-control-allow-origin']).toBeUndefined();
    const pre = await request.fetch('/api/v1/reports', {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'DELETE' },
    });
    expect(pre.headers()['access-control-allow-origin']).toBeUndefined();
  });

  test('CORS: the allowlisted origin works with credentials', async ({ request }) => {
    const r = await request.get('/api/v1/reports', { headers: { Origin: 'http://localhost:3000' } });
    expect(r.headers()['access-control-allow-origin']).toBe('http://localhost:3000');
    expect(r.headers()['access-control-allow-credentials']).toBe('true');
  });

  const hidden: Array<[string, string]> = [
    ['/.env', 'exposed .env'],
    ['/metrics', 'exposed /metrics'],
    ['/actuator/env', 'exposed /actuator/env'],
    ['/uploads/', 'directory listing'],
  ];
  for (const [path, id] of hidden) {
    test(`${path} is not exposed`, async ({ request, labMode }) => {
      knownVulnerability(labMode, `A05 ${id}`);
      const r = await request.get(path);
      expect(r.status()).toBe(404);
    });
  }

  test('/actuator/health only reports status', async ({ request }) => {
    const r = await request.get('/actuator/health');
    expect(r.status()).toBe(200);
    expect(await r.json()).toEqual({ status: 'UP' });
  });

  test('GraphQL introspection is disabled', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A05 GraphQL introspection enabled');
    const r = await request.post('/graphql', { data: { query: '{ __schema { types { name } } }' } });
    expect(r.status()).toBe(400);
    expect(await r.json()).toEqual({ errors: [{ message: 'GraphQL introspection is disabled' }] });
  });

  test('TRACE is not allowed', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A05 TRACE enabled');
    const r = await request.fetch('/', { method: 'TRACE' });
    expect(r.status()).toBe(405);
  });
});
