import { test, expect, knownVulnerability, USERS, IDS } from '../../lib/fixtures';

// S4 – reference solution of the practical mission "Tenant hardening" (handout chapter 9 + appendix).
// Each test describes the SECURE behaviour. knownVulnerability() = expected failure in the vulnerable project only;
// test.fail(true, …) = an OPEN finding that also exists in secure mode (remove the line when the fix ships).
test.describe('S4 · mission – tenant hardening beyond the obvious routes', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('comments inherit the report access rules (read + write, other tenant → 404)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-401 BOLA on /reports/:id/comments');
    const h = await lab.as(USERS.alice);
    expect((await request.get(`/api/v1/reports/${IDS.reportBeta}/comments`, { headers: h })).status()).toBe(404);
    const w = await request.post(`/api/v1/reports/${IDS.reportBeta}/comments`, { headers: h, data: { body: 'QA probe' } });
    expect(w.status()).toBe(404);
  });

  test('mass assignment is also blocked for form-encoded bodies', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-403 mass assignment via application/x-www-form-urlencoded');
    const h = await lab.as(USERS.alice);
    const r = await request.patch('/api/v1/profile', { headers: h, form: { role: 'admin' } });
    expect(r.status()).toBe(400);
    expect((await (await request.get('/api/v1/profile', { headers: h })).json()).role).toBe('analyst');
  });

  test('unknown fields are rejected, not silently stored (isAdmin)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-403 unknown fields merged into the user record');
    const r = await request.patch('/api/v1/profile', { headers: await lab.as(USERS.alice), data: { isAdmin: true } });
    expect(r.status()).toBe(400);
    expect(await r.json()).toEqual({ error: 'bad_request', message: 'Field not allowed: isAdmin' });
  });

  test('upper-case UUID of another tenant is still 404', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-404 BOLA /invoices/:uuid (case variant)');
    const r = await request.get(`/api/v1/invoices/${IDS.invoiceBeta.toUpperCase()}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(404);
  });

  test('malformed report ids get a clean 400 (no stack trace)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A05 stack trace on malformed id (S2) – seen from S4');
    const r = await request.get(`/api/v1/reports/${IDS.reportBeta}abc`, { headers: await lab.as(USERS.bob) });
    expect(r.status()).toBe(400);
    expect(await r.text()).not.toContain('stack');
  });

  test('a viewer does not see confidential reports in the LIST either (list = detail policy)', async ({ lab, request, labMode }) => {
    // FP-SEC-408 – found in S4, fixed in secure mode (lab v3), retest = this test; still present in vulnerable mode.
    knownVulnerability(labMode, 'FP-SEC-408 GET /reports lists confidential titles/amounts to a viewer');
    const r = await request.get('/api/v1/reports', { headers: await lab.as(USERS.vera) });
    expect(r.status()).toBe(200);
    const { items, total } = await r.json();
    expect(items.map((x: { classification: string }) => x.classification)).not.toContain('confidential');
    expect(items.map((x: { id: number }) => x.id)).not.toContain(IDS.reportAlphaConfidential);
    expect(total).toBe(items.length);
  });

  test('FP-SEC-408 retest: the fix does not over-filter (analyst/admin still list the confidential report)', async ({ lab, request }) => {
    for (const user of [USERS.alice, USERS.admin]) {
      const r = await request.get('/api/v1/reports', { headers: await lab.as(user) });
      expect(r.status()).toBe(200);
      const { items } = await r.json();
      expect(items.map((x: { id: number }) => x.id), user.email).toContain(IDS.reportAlphaConfidential);
    }
  });
});
