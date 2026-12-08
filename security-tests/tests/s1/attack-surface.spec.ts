import { test, expect, USERS } from '../../lib/fixtures';

// S1 – Threat modeling & attack surface: the suite first proves WHAT it is talking to (mode, version) and
// that every entry point in the Attack Surface Matrix demands authentication.
test.describe('S1 · attack surface baseline', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('lab identifies itself and its mode (header + /__lab/info)', async ({ request, labMode }) => {
    const r = await request.get('/__lab/info');
    expect(r.status()).toBe(200);
    expect(await r.json()).toEqual({ app: 'FinPulse', version: '1.0.0', mode: labMode });
    expect(r.headers()['x-finpulse-mode']).toBe(labMode);
  });

  const protectedRoutes: Array<[string, string]> = [
    ['GET', '/api/v1/reports'],
    ['GET', '/api/v1/reports/1043401'],
    ['GET', '/api/v1/invoices/3f9a6c2e-1b7d-4e8a-9c21-5d0e7f4a1b01'],
    ['GET', '/api/v1/orders/5001'],
    ['GET', '/api/v1/profile'],
    ['GET', '/api/v1/admin/users'],
    ['GET', '/api/v1/transactions'],
    ['GET', '/api/v1/wallet'],
    ['GET', '/api/v1/users/1001'],
    ['POST', '/api/v1/exports'],
    ['POST', '/api/v1/customers/search'],
  ];
  for (const [method, path] of protectedRoutes) {
    test(`unauthenticated ${method} ${path} → 401`, async ({ playwright, baseURL }) => {
      const anon = await playwright.request.newContext({ baseURL });
      const r = await anon.fetch(path, { method, data: method === 'POST' ? {} : undefined });
      expect(r.status()).toBe(401);
      expect(await r.json()).toMatchObject({ error: 'unauthorized' });
      await anon.dispose();
    });
  }

  test('all four seed accounts log in with the documented role and tenant', async ({ lab }) => {
    for (const u of Object.values(USERS)) {
      const r = await lab.loginResponse(u.email, u.password);
      expect(r.status()).toBe(200);
      const body = await r.json();
      expect(body.user).toMatchObject({ id: u.id, email: u.email, role: u.role, tenantId: u.tenantId });
      expect(body.token.split('.')).toHaveLength(3);
    }
  });
});
