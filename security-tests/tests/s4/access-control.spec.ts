import { test, expect, knownVulnerability, USERS, IDS } from '../../lib/fixtures';

// S4 – A01 Broken Access Control · OWASP API1 (BOLA), API3 (property level / mass assignment), API5 (BFLA)
test.describe('S4 · tenant isolation, RBAC, mass assignment', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('report list is scoped to the caller tenant', async ({ lab, request }) => {
    const r = await request.get('/api/v1/reports', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(200);
    const { items } = await r.json();
    expect(items.length).toBeGreaterThan(0);
    for (const rep of items) expect(rep.tenantId).toBe('t-alpha');
  });

  test('BOLA: alice cannot read an Org Beta report (404)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API1 BOLA /reports/:id');
    const r = await request.get(`/api/v1/reports/${IDS.reportBeta}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(404);
    expect(await r.json()).toEqual({ error: 'not_found', message: 'Resource not found' });
  });

  test('BOLA: bob cannot read an Org Alpha report (404)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API1 BOLA /reports/:id (other direction)');
    const r = await request.get(`/api/v1/reports/${IDS.reportAlpha}`, { headers: await lab.as(USERS.bob) });
    expect(r.status()).toBe(404);
  });

  test('RBAC: viewer reads internal but not confidential reports (403)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A01 classification not enforced');
    const h = await lab.as(USERS.vera);
    expect((await request.get(`/api/v1/reports/${IDS.reportAlpha}`, { headers: h })).status()).toBe(200);
    const r = await request.get(`/api/v1/reports/${IDS.reportAlphaConfidential}`, { headers: h });
    expect(r.status()).toBe(403);
    expect(await r.json()).toEqual({ error: 'forbidden', message: 'Insufficient permissions' });
  });

  test('BOLA with UUIDs: invoice of another tenant → 404', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API1 BOLA /invoices/:uuid');
    const h = await lab.as(USERS.alice);
    expect((await request.get(`/api/v1/invoices/${IDS.invoiceAlpha}`, { headers: h })).status()).toBe(200);
    expect((await request.get(`/api/v1/invoices/${IDS.invoiceBeta}`, { headers: h })).status()).toBe(404);
  });

  test('BOLA: order of another tenant → 404', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API1 BOLA /orders/:id');
    const r = await request.get(`/api/v1/orders/${IDS.orderBeta}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(404);
  });

  test('mass assignment: role cannot be changed via PATCH /profile', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API3 mass assignment');
    const h = await lab.as(USERS.alice);
    const r = await request.patch('/api/v1/profile', { headers: h, data: { displayName: 'Alice P.', role: 'admin' } });
    expect(r.status()).toBe(400);
    expect(await r.json()).toEqual({ error: 'bad_request', message: 'Field not allowed: role' });
    const me = await (await request.get('/api/v1/profile', { headers: h })).json();
    expect(me.role).toBe('analyst');
  });

  for (const field of ['tenantId', 'isVerified', 'creditLimit']) {
    test(`mass assignment: ${field} is not writable`, async ({ lab, request, labMode }) => {
      knownVulnerability(labMode, `API3 mass assignment (${field})`);
      const value = field === 'tenantId' ? 't-beta' : field === 'isVerified' ? false : 999999;
      const r = await request.patch('/api/v1/profile', { headers: await lab.as(USERS.alice), data: { [field]: value } });
      expect(r.status()).toBe(400);
    });
  }

  test('allowed profile fields can be updated', async ({ lab, request }) => {
    const r = await request.patch('/api/v1/profile', { headers: await lab.as(USERS.alice), data: { displayName: 'Alice P.', phone: '+40 700 000 999' } });
    expect(r.status()).toBe(200);
    expect(await r.json()).toMatchObject({ displayName: 'Alice P.', phone: '+40 700 000 999', role: 'analyst' });
  });

  test('BFLA: viewer cannot list users (403)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API5 BFLA /admin/users');
    const r = await request.get('/api/v1/admin/users', { headers: await lab.as(USERS.vera) });
    expect(r.status()).toBe(403);
  });

  test('admin user list contains only the admin tenant', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A01 cross-tenant user list');
    const r = await request.get('/api/v1/admin/users', { headers: await lab.as(USERS.admin) });
    expect(r.status()).toBe(200);
    const { items } = await r.json();
    expect(items.map((u: { tenantId: string }) => u.tenantId)).not.toContain('t-beta');
  });

  test('BFLA: analyst cannot delete users (403)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API5 BFLA DELETE /admin/users/:id');
    const r = await request.delete('/api/v1/admin/users/1003', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(403);
  });

  test('BFLA: analyst cannot export all users (403)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API5 BFLA POST /admin/export');
    const r = await request.post('/api/v1/admin/export', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(403);
  });

  test('admin export is tenant-scoped CSV', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A01 export leaks other tenants');
    const r = await request.post('/api/v1/admin/export', { headers: await lab.as(USERS.admin) });
    expect(r.status()).toBe(200);
    const csv = await r.text();
    expect(csv).toContain('alice@alpha.finpulse.test');
    expect(csv).not.toContain('beta.finpulse.test');
  });
});
