import { test, expect, knownVulnerability, USERS } from '../../lib/fixtures';

// S5 – A03 Injection: SQL (WHERE, ORDER BY, LIMIT), NoSQL operators, OS command (simulated shell)
test.describe('S5 · server-side injection', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('legitimate filter + sort + pagination works', async ({ lab, request }) => {
    const r = await request.get('/api/v1/transactions?search=Stripe&status=completed&sort=amount&order=asc&page=1&limit=10', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(200);
    const body = await r.json();
    expect(body).toMatchObject({ page: 1, limit: 10 });
    expect(body.total).toBe(2);
    for (const t of body.items) {
      expect(t.tenantId).toBe('t-alpha');
      expect(t.status).toBe('completed');
    }
    expect(body.items[0].amount).toBeLessThanOrEqual(body.items[1].amount);
  });

  test("SQLi probe: search=' does not break the query", async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 SQL injection (search)');
    const r = await request.get(`/api/v1/transactions?search=${encodeURIComponent("'")}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(200);
    expect((await r.json()).items).toEqual([]);
  });

  test("SQLi: status=x' OR '1'='1 is rejected and never returns another tenant", async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 SQL injection (status) → cross-tenant data');
    const r = await request.get(`/api/v1/transactions?limit=100&status=${encodeURIComponent("x' OR '1'='1")}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(400);
    expect(await r.json()).toEqual({ error: 'bad_request', message: 'Invalid status' });
  });

  test('SQLi in ORDER BY: expression is rejected by the column allowlist', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 SQL injection (ORDER BY)');
    const r = await request.get(`/api/v1/transactions?sort=${encodeURIComponent('(CASE WHEN 1=1 THEN amount ELSE id END)')}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(400);
    expect(await r.json()).toEqual({ error: 'bad_request', message: 'Invalid sort column' });
  });

  test('type validation: limit=abc → 400', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 unvalidated LIMIT');
    const r = await request.get('/api/v1/transactions?limit=abc', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(400);
    expect(await r.json()).toEqual({ error: 'bad_request', message: 'limit must be an integer 1-100' });
  });

  test('NoSQL: legitimate e-mail search returns exactly one own-tenant customer', async ({ lab, request }) => {
    const r = await request.post('/api/v1/customers/search', { headers: await lab.as(USERS.alice), data: { email: 'billing@contoso.example' } });
    expect(r.status()).toBe(200);
    const body = await r.json();
    expect(body.total).toBe(1);
    expect(body.items[0].id).toBe('cus-a-01');
  });

  for (const payload of [{ email: { $ne: null } }, { email: { $regex: '^b' } }]) {
    test(`NoSQL operator injection ${JSON.stringify(payload)} → 400`, async ({ lab, request, labMode }) => {
      knownVulnerability(labMode, 'A03 NoSQL operator injection');
      const r = await request.post('/api/v1/customers/search', { headers: await lab.as(USERS.alice), data: payload });
      expect(r.status()).toBe(400);
      expect(await r.json()).toEqual({ error: 'bad_request', message: 'email must be a string' });
    });
  }

  test('legitimate export works', async ({ lab, request }) => {
    const r = await request.post('/api/v1/exports', { headers: await lab.as(USERS.alice), data: { format: 'csv', filename: 'raport_noiembrie' } });
    expect(r.status()).toBe(200);
    expect((await r.json()).status).toBe('ok');
  });

  for (const filename of ['report; id #', 'report && whoami #', 'report$(id)', 'report`uname -a`', 'report | cat /etc/passwd #']) {
    test(`command injection in filename "${filename}" → 400`, async ({ lab, request, labMode }) => {
      knownVulnerability(labMode, 'A03 OS command injection (simulated shell)');
      const r = await request.post('/api/v1/exports', { headers: await lab.as(USERS.alice), data: { format: 'csv', filename } });
      expect(r.status()).toBe(400);
      expect(await r.json()).toEqual({ error: 'bad_request', message: 'Invalid filename' });
    });
  }

  test('export response never exposes the command line', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A03 command echoed to the client');
    const r = await request.post('/api/v1/exports', { headers: await lab.as(USERS.alice), data: { format: 'csv', filename: 'report' } });
    const body = await r.json();
    expect(body.command).toBeUndefined();
    expect(body.output).toBeUndefined();
  });
});
