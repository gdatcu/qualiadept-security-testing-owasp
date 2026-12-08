import { test, expect, USERS, knownVulnerability } from '../../lib/fixtures';

// QualiAdept · Security Testing (OWASP) · Sesiunea 1, capitolele 8–9
// Rândurile ASM-06 și ASM-07 din Attack Surface Matrix: funcțiile de admin văzute de alte roluri (BFLA, A01 / API5).
// Aserțiunile descriu comportamentul SECURIZAT; în proiectul "vulnerable" testele sunt marcate ca eșec așteptat.
test.describe('S1 · funcțiile de admin (ASM-06, ASM-07)', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('viewer primește 403 pe rutele /api/v1/admin/*', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-101 BFLA: /api/v1/admin/* hidden only in the UI');
    const headers = await lab.as(USERS.vera);
    const list = await request.get('/api/v1/admin/users', { headers });
    expect(list.status(), 'GET /api/v1/admin/users').toBe(403);
    const exp = await request.post('/api/v1/admin/export', { headers });
    expect(exp.status(), 'POST /api/v1/admin/export').toBe(403);
    expect(await exp.json()).toMatchObject({ error: 'forbidden' });
  });

  test('analistul (alt rol decât admin) primește tot 403', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-101 BFLA for the analyst role');
    const headers = await lab.as(USERS.alice);
    expect((await request.post('/api/v1/admin/export', { headers })).status()).toBe(403);
  });

  test('adminul exportă doar utilizatorii propriului tenant', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'cross-tenant export in /api/v1/admin/export');
    const headers = await lab.as(USERS.admin);
    const r = await request.post('/api/v1/admin/export', { headers });
    expect(r.status()).toBe(200);
    const csv = await r.text();
    expect(csv).toContain(USERS.alice.email);
    expect(csv).not.toContain(USERS.bob.email);
  });
});
