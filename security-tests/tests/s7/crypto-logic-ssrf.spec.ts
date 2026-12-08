import { test, expect, knownVulnerability, USERS } from '../../lib/fixtures';

// S7 – A02 crypto & PII, A04 business logic & race conditions, A10 SSRF
test.describe('S7 · PII & crypto', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('GET /users/:id returns only public fields', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API3 excessive data exposure (passwordHash, CNP, apiKey)');
    const r = await request.get('/api/v1/users/1001', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(200);
    expect(Object.keys(await r.json()).sort()).toEqual(['displayName', 'id', 'role']);
  });

  test('GET /users/:id of another tenant → 404', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API1 BOLA /users/:id');
    const r = await request.get('/api/v1/users/2001', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(404);
  });

  test('passwords are stored with Argon2id (salted)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A02 unsalted MD5 password storage');
    const r = await request.get('/api/v1/admin/password-audit', { headers: await lab.as(USERS.admin) });
    expect(r.status()).toBe(200);
    for (const row of await r.json()) {
      expect(row).toMatchObject({ algorithm: 'argon2id', salted: true });
    }
  });

  test('API key in the query string is refused', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A02/A09 secret in URL');
    const r = await request.get('/api/v1/reports?api_key=fpk_alpha_1001_5c2e9a71d4');
    expect(r.status()).toBe(400);
    expect(await r.json()).toEqual({ error: 'bad_request', message: 'API keys must be sent in the X-API-Key header' });
  });

  test('API key in the X-API-Key header works', async ({ request }) => {
    const r = await request.get('/api/v1/reports', { headers: { 'X-API-Key': 'fpk_alpha_1001_5c2e9a71d4' } });
    expect(r.status()).toBe(200);
  });

  test('secrets are masked in the access log', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A09 secrets written to logs');
    await request.get('/api/v1/reports?api_key=fpk_alpha_1001_5c2e9a71d4');
    await new Promise((r) => setTimeout(r, 300));
    const log = await (await request.get('/__lab/logs/access')).text();
    expect(log).toContain('api_key=***');
    expect(log).not.toContain('fpk_alpha_1001_5c2e9a71d4');
  });
});

test.describe('S7 · business logic & race conditions', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('happy path: draft → submitted → approved → paid', async ({ lab, request }) => {
    const alice = await lab.as(USERS.alice);
    const admin = await lab.as(USERS.admin);
    const order = await (await request.post('/api/v1/orders', { headers: alice, data: { items: [{ sku: 'FP-PLAN-PRO', quantity: 2 }] } })).json();
    expect(order).toMatchObject({ status: 'draft', total: 398 });
    expect((await request.post(`/api/v1/orders/${order.id}/submit`, { headers: alice })).status()).toBe(200);
    expect((await request.post(`/api/v1/orders/${order.id}/approve`, { headers: admin })).status()).toBe(200);
    const paid = await request.post(`/api/v1/orders/${order.id}/pay`, { headers: alice });
    expect(paid.status()).toBe(200);
    expect((await paid.json()).status).toBe('paid');
  });

  test('client-supplied unitPrice / total are ignored', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A04 client-controlled price');
    const r = await request.post('/api/v1/orders', {
      headers: await lab.as(USERS.alice),
      data: { items: [{ sku: 'FP-PLAN-PRO', quantity: 1, unitPrice: 0.01 }], total: 0.01 },
    });
    expect(r.status()).toBe(201);
    expect((await r.json()).total).toBe(199);
  });

  for (const quantity of [0, -3, 1.5]) {
    test(`quantity ${quantity} is rejected`, async ({ lab, request, labMode }) => {
      knownVulnerability(labMode, 'A04 quantity not validated');
      const r = await request.post('/api/v1/orders', { headers: await lab.as(USERS.alice), data: { items: [{ sku: 'FP-PLAN-BASIC', quantity }] } });
      expect(r.status()).toBe(400);
    });
  }

  test('state machine: paying a draft order → 409', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A04 workflow step skipping');
    const alice = await lab.as(USERS.alice);
    const order = await (await request.post('/api/v1/orders', { headers: alice, data: { items: [{ sku: 'FP-PLAN-BASIC', quantity: 1 }] } })).json();
    await request.post(`/api/v1/orders/${order.id}/submit`, { headers: alice });
    const r = await request.post(`/api/v1/orders/${order.id}/pay`, { headers: alice });
    expect(r.status()).toBe(409);
    expect(await r.json()).toEqual({ error: 'invalid_state', message: 'Cannot pay an order in state submitted' });
  });

  test('race: 5 parallel withdrawals of 80 from 100 → exactly one succeeds', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A04 TOCTOU double spend');
    const h = await lab.as(USERS.alice);
    const results = await Promise.all(Array.from({ length: 5 }, () => request.post('/api/v1/wallet/withdraw', { headers: h, data: { amount: 80 } })));
    const statuses = results.map((r) => r.status()).sort();
    expect(statuses).toEqual([200, 409, 409, 409, 409]);
    expect(await (await request.get('/api/v1/wallet', { headers: h })).json()).toEqual({ balance: 20, currency: 'EUR' });
  });

  test('race: coupon WELCOME50 redeemed in parallel only once', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A04 coupon race');
    const h = await lab.as(USERS.alice);
    const results = await Promise.all(Array.from({ length: 5 }, () => request.post('/api/v1/coupons/redeem', { headers: h, data: { code: 'WELCOME50' } })));
    expect(results.filter((r) => r.status() === 200)).toHaveLength(1);
    expect((await (await request.get('/api/v1/wallet', { headers: h })).json()).balance).toBe(150);
  });

  test('expired coupon is refused', async ({ lab, request }) => {
    const r = await request.post('/api/v1/coupons/redeem', { headers: await lab.as(USERS.alice), data: { code: 'BLACKFRIDAY25' } });
    expect(r.status()).toBe(400);
    expect((await r.json()).message).toBe('Coupon expired');
  });

  test('negative withdrawal amount is refused', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A04 negative amount = deposit');
    const r = await request.post('/api/v1/wallet/withdraw', { headers: await lab.as(USERS.alice), data: { amount: -500 } });
    expect(r.status()).toBe(400);
  });

  test('Idempotency-Key: a retried withdrawal is executed once', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A04 no idempotency');
    const h = { ...(await lab.as(USERS.alice)), 'Idempotency-Key': 'retry-test-0001' };
    const a = await request.post('/api/v1/wallet/withdraw', { headers: h, data: { amount: 30 } });
    const b = await request.post('/api/v1/wallet/withdraw', { headers: h, data: { amount: 30 } });
    expect(a.status()).toBe(200);
    expect(b.status()).toBe(200);
    expect(await b.json()).toEqual(await a.json());
    expect((await (await request.get('/api/v1/wallet', { headers: h })).json()).balance).toBe(70);
  });
});

test.describe('S7 · SSRF', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('link preview of a public site works (canned external page)', async ({ lab, request }) => {
    const r = await request.get(`/api/v1/link-preview?url=${encodeURIComponent('https://example.com/')}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(200);
    expect((await r.json()).title).toContain('example.com');
  });

  const blocked = [
    'http://169.254.169.254/latest/meta-data/iam/security-credentials/finpulse-ec2-role',
    'http://127.0.0.1:3000/__lab/info',
    'http://localhost/__lab/info',
    'http://2130706433/__lab/info',
    'http://[::ffff:127.0.0.1]/__lab/info',
    'http://localtest.me/__lab/info',
    'http://169.254.169.254.nip.io/latest/meta-data/',
    'http://10.0.0.5/',
    'file:///etc/passwd',
  ];
  for (const url of blocked) {
    test(`link preview blocks ${url}`, async ({ lab, request, labMode }) => {
      knownVulnerability(labMode, 'A10 SSRF');
      const r = await request.get(`/api/v1/link-preview?url=${encodeURIComponent(url)}`, { headers: await lab.as(USERS.alice) });
      expect(r.status()).toBe(400);
      expect(await r.json()).toEqual({ error: 'ssrf_blocked', message: 'Destination not allowed' });
    });
  }

  test('webhook test cannot reach the metadata service', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A10 SSRF via webhooks → cloud credentials');
    const r = await request.post('/api/v1/webhooks/test', {
      headers: await lab.as(USERS.admin),
      data: { url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/finpulse-ec2-role' },
    });
    expect(r.status()).toBe(400);
    expect(await r.text()).not.toContain('ASIAFAKEFINPULSE0001');
  });

  test('redirects are not followed to internal targets', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A10 SSRF via open redirect');
    const url = `https://redirect.example/redirect?to=${encodeURIComponent('http://169.254.169.254/latest/meta-data/')}`;
    const r = await request.get(`/api/v1/link-preview?url=${encodeURIComponent(url)}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(200);
    const body = await r.json();
    expect(body.status).toBe(302);
    expect(body.bodySnippet).not.toContain('iam/');
  });
});
