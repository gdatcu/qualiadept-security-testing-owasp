import { test, expect, USERS, knownVulnerability } from '../../lib/fixtures';

// QualiAdept · Security Testing (OWASP) · Sesiunea 2 – soluția de referință a misiunii practice
// Răspunsurile cu date personale nu trebuie păstrate în cache (WSTG-ATHN-06, matricea S2: CF-12).
test.describe('S2 · misiune: Cache-Control pe date personale', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('GET /api/v1/profile are Cache-Control: no-store', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A05 sensitive response cacheable (no Cache-Control: no-store)');
    const headers = await lab.as(USERS.alice);
    const r = await request.get('/api/v1/profile', { headers });
    expect(r.status()).toBe(200);
    expect(r.headers()['cache-control'] ?? '').toContain('no-store');
  });

  test('header-ele de securitate apar și pe un răspuns 404', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A05 missing security headers on error responses');
    const r = await request.get('/api/v1/nu-exista');
    expect(r.status()).toBe(404);
    expect(r.headers()['x-content-type-options']).toBe('nosniff');
    expect(r.headers()['content-security-policy']).toContain("default-src 'self'");
  });

  test('Origin: null nu este reflectat', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A05 CORS trusts the null origin');
    const r = await request.get('/api/v1/reports', { headers: { Origin: 'null' } });
    expect(r.headers()['access-control-allow-origin']).toBeUndefined();
  });
});
