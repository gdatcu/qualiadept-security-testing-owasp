import { test, expect, knownVulnerability, USERS } from '../../lib/fixtures';

// S7 – practical mission (reference solution): extra SSRF encodings, cross-tenant payment,
// no caching of PII, money amounts with more than 2 decimals.
// ⚖️ Only against the local FinPulse lab (projects "secure" :3001 / "vulnerable" :3000).
test.describe('S7 mission · SSRF encodings & business invariants', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  const encodings = [
    'http://0x7f000001/__lab/info',          // 127.0.0.1 in hex
    'http://127.1/__lab/info',               // short IPv4 form
    'http://0.0.0.0/__lab/info',             // unspecified address
    'http://[::1]/__lab/info',               // IPv6 loopback
    'http://metadata.google.internal/computeMetadata/v1/', // cloud metadata by name
    'http://192.168.0.10/',                  // private network
    'http://user:pass@example.com/',         // credentials in the URL
  ];
  for (const url of encodings) {
    test(`link preview refuses ${url}`, async ({ lab, request, labMode }) => {
      knownVulnerability(labMode, 'A10 SSRF – alternative encodings');
      const r = await request.get(`/api/v1/link-preview?url=${encodeURIComponent(url)}`, { headers: await lab.as(USERS.alice) });
      expect(r.status()).toBe(400);
      expect(await r.json()).toEqual({ error: 'ssrf_blocked', message: 'Destination not allowed' });
    });
  }

  test('an analyst cannot pay an order of another tenant (404)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API1 BOLA on /orders/:id/pay');
    const r = await request.post('/api/v1/orders/5002/pay', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(404);
  });

  test('responses with PII are not cacheable (Cache-Control: no-store)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A02 PII cacheable');
    const r = await request.get('/api/v1/users/1001', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(200);
    expect(r.headers()['cache-control'] ?? '').toContain('no-store');
  });

  test('a withdrawal with 3 decimals is rejected (400)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A04 amount precision not validated');
    const h = await lab.as(USERS.alice);
    const r = await request.post('/api/v1/wallet/withdraw', { headers: h, data: { amount: 10.005 } });
    expect(r.status()).toBe(400);
    expect((await (await request.get('/api/v1/wallet', { headers: h })).json()).balance).toBe(100);
  });
});
