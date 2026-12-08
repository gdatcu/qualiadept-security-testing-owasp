import { test, expect, knownVulnerability, USERS, IDS } from '../../lib/fixtures';

// S8 – final mission (reference solution): a "release gate" that samples one critical control per session
// and the operational surface. Every assertion describes the SECURE behaviour.
// ⚖️ Only against the local FinPulse lab (projects "secure" :3001 / "vulnerable" :3000).
test.describe('S8 mission · release gate across sessions', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('S2 · API responses do not fingerprint the stack', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A05 X-Powered-By / Server version');
    const r = await request.get('/api/v1/reports', { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(200);
    expect(r.headers()['x-powered-by']).toBeUndefined();
    expect(r.headers()['server'] ?? '').not.toMatch(/\d+\.\d+/);
  });

  for (const path of ['/.env', '/metrics', '/actuator/env']) {
    test(`S2 · operational route ${path} is not exposed (404)`, async ({ request, labMode }) => {
      knownVulnerability(labMode, `A05 exposed ${path}`);
      expect((await request.get(path)).status()).toBe(404);
    });
  }

  test('S4 · a report of another tenant is not readable (404)', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API1 BOLA /reports/:id');
    const r = await request.get(`/api/v1/reports/${IDS.reportBeta}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(404);
  });

  test('S7 · the profile DTO has exactly three fields', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'API3 excessive data exposure');
    const r = await request.get('/api/v1/users/1001', { headers: await lab.as(USERS.alice) });
    expect(Object.keys(await r.json()).sort()).toEqual(['displayName', 'id', 'role']);
  });

  test('S7 · link preview cannot reach the cloud metadata service', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A10 SSRF to metadata');
    const url = 'http://169.254.169.254/latest/meta-data/iam/security-credentials/finpulse-ec2-role';
    const r = await request.get(`/api/v1/link-preview?url=${encodeURIComponent(url)}`, { headers: await lab.as(USERS.alice) });
    expect(r.status()).toBe(400);
    expect(await r.text()).not.toContain('ASIAFAKEFINPULSE0001');
  });

  test('positive control · the lab info route answers in both modes', async ({ request, labMode }) => {
    const r = await request.get('/__lab/info');
    expect(r.status()).toBe(200);
    expect((await r.json()).mode).toBe(labMode);
  });
});
