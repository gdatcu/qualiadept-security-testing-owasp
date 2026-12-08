import { test, expect, knownVulnerability, USERS, bearer, IDS, type LabMode } from '../../lib/fixtures';

// S4 – the authorization matrix from the handout (chapter 7): 10 operations × 5 identities = 50 generated tests.
// The expected values are the SECURE policy: 401 no token · 403 same tenant, insufficient role · 404 other tenant · 400 field not allowed.
// In the vulnerable project every cell where FinPulse deviates is marked as a known vulnerability (test.fail) → the run stays green
// while the report lists each finding. A01:2021 · API1/API3/API5:2023 · WSTG-ATHZ-02, WSTG-ATHZ-04.
type Actor = 'anon' | 'vera' | 'alice' | 'admin' | 'bob';
type Row = {
  id: string; method: 'GET' | 'POST' | 'PATCH' | 'DELETE'; path: string; data?: Record<string, unknown>;
  secure: Record<Actor, number>; vulnerable: Record<Actor, number>; finding: string;
};
const ACTORS: Actor[] = ['anon', 'vera', 'alice', 'admin', 'bob'];
const row = (s: number[], v: number[]) => ({
  secure: Object.fromEntries(ACTORS.map((a, i) => [a, s[i]])) as Record<Actor, number>,
  vulnerable: Object.fromEntries(ACTORS.map((a, i) => [a, v[i]])) as Record<Actor, number>,
});
const MATRIX: Row[] = [
  { id: 'AZ-01', method: 'GET', path: `/api/v1/reports/${IDS.reportAlpha}`, finding: 'FP-SEC-401 BOLA', ...row([401, 200, 200, 200, 404], [401, 200, 200, 200, 200]) },
  { id: 'AZ-02', method: 'GET', path: `/api/v1/reports/${IDS.reportAlphaConfidential}`, finding: 'FP-SEC-406 classification', ...row([401, 403, 200, 200, 404], [401, 200, 200, 200, 200]) },
  { id: 'AZ-03', method: 'GET', path: `/api/v1/reports/${IDS.reportBeta}`, finding: 'FP-SEC-401 BOLA', ...row([401, 404, 404, 404, 200], [401, 200, 200, 200, 200]) },
  { id: 'AZ-04', method: 'GET', path: `/api/v1/invoices/${IDS.invoiceBeta}`, finding: 'FP-SEC-404 BOLA UUID', ...row([401, 404, 404, 404, 200], [401, 200, 200, 200, 200]) },
  { id: 'AZ-05', method: 'GET', path: `/api/v1/orders/${IDS.orderAlpha}`, finding: 'FP-SEC-405 BOLA orders', ...row([401, 403, 200, 200, 404], [401, 200, 200, 200, 200]) },
  { id: 'AZ-06', method: 'GET', path: '/api/v1/admin/users', finding: 'FP-SEC-402 BFLA', ...row([401, 403, 403, 200, 403], [401, 200, 200, 200, 200]) },
  { id: 'AZ-07', method: 'POST', path: '/api/v1/admin/export', finding: 'FP-SEC-402 BFLA', ...row([401, 403, 403, 200, 403], [401, 200, 200, 200, 200]) },
  { id: 'AZ-08', method: 'DELETE', path: '/api/v1/admin/users/1003', finding: 'FP-SEC-402 BFLA', ...row([401, 403, 403, 200, 403], [401, 200, 200, 200, 200]) },
  { id: 'AZ-09', method: 'DELETE', path: '/api/v1/admin/users/2001', finding: 'FP-SEC-402/407 BFLA + cross-tenant admin', ...row([401, 403, 403, 404, 403], [401, 200, 200, 200, 200]) },
  { id: 'AZ-10', method: 'PATCH', path: '/api/v1/profile', data: { role: 'admin' }, finding: 'FP-SEC-403 mass assignment', ...row([401, 400, 400, 400, 400], [401, 200, 200, 200, 200]) },
];

const ACCOUNT = { vera: USERS.vera, alice: USERS.alice, admin: USERS.admin, bob: USERS.bob } as const;

test.describe('S4 · authorization matrix (10 operations × 5 identities)', () => {
  test.beforeEach(async ({ lab }) => lab.reset()); // every cell starts from the seed (DELETE / PATCH cells are destructive)

  for (const r of MATRIX) {
    for (const actor of ACTORS) {
      const want = r.secure[actor];
      test(`${r.id} ${r.method} ${r.path} as ${actor} → ${want}`, async ({ lab, request, labMode }) => {
        if (r.vulnerable[actor] !== want) knownVulnerability(labMode as LabMode, `${r.finding} (${r.id}, ${actor})`);
        const headers = actor === 'anon' ? {} : bearer(await lab.login(ACCOUNT[actor]));
        const res = await request.fetch(r.path, { method: r.method, headers, data: r.data });
        expect(res.status(), `${r.method} ${r.path} as ${actor}`).toBe(want);
        if (want === 404) expect(await res.json()).toEqual({ error: 'not_found', message: 'Resource not found' });
        if (want === 403) expect(await res.json()).toEqual({ error: 'forbidden', message: 'Insufficient permissions' });
      });
    }
  }
});
