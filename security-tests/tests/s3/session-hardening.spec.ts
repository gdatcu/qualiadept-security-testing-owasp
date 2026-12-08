import type { APIRequestContext } from '@playwright/test';
import { test, expect, knownVulnerability, USERS, bearer, forgeJwt, setCookies } from '../../lib/fixtures';

// S3 – extra checks from the handout (Session 3, chapters 2, 4, 5, 6 and the mission)
// WSTG-SESS-03 (fixation / rotation), WSTG-SESS-07 (timeout), WSTG-ATHN-03 (lockout), WSTG-ATHN-09 (reset), WSTG-SESS-10 (JWT)
const claims = (jwt: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));

test.describe('S3 · session hardening (handout extras)', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('every login issues a new token id (jti) – no session fixation', async ({ lab }) => {
    const a = claims(await lab.login(USERS.alice));
    const b = claims(await lab.login(USERS.alice));
    expect(a.jti).toBeTruthy();
    expect(a.jti).not.toEqual(b.jti);
  });

  test('access token lifetime is 15 minutes (exp ≈ now + 900 s)', async ({ lab }) => {
    // the secure build signs with jsonwebtoken { noTimestamp: true } → no "iat" claim, so we compare exp with the clock
    const c = claims(await lab.login(USERS.alice));
    const left = Number(c.exp) - Math.floor(Date.now() / 1000);
    expect(left).toBeGreaterThan(870);
    expect(left).toBeLessThanOrEqual(900);
    expect(c).toMatchObject({ iss: 'finpulse', aud: 'finpulse-api', sub: '1001' });
  });

  test('a tampered payload with the original signature is rejected', async ({ lab, request }) => {
    // passes in BOTH modes: the vulnerable build checks HS256 signatures – the bugs are alg "none" and the weak secret
    const token = await lab.login(USERS.vera);
    const [h, , s] = token.split('.');
    const forged = { ...claims(token), role: 'admin' };
    const tampered = `${h}.${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${s}`;
    const r = await request.get('/api/v1/admin/users', { headers: bearer(tampered) });
    expect(r.status()).toBe(401);
  });

  test('a token for a user that does not exist is rejected', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A07 claims trusted without a DB user ("ghost" admin)');
    const ghost = forgeJwt({ sub: '9999', tid: 't-beta', role: 'admin' }, 'none');
    const r = await request.get('/api/v1/admin/users', { headers: bearer(ghost) });
    expect(r.status()).toBe(401);
  });

  test('rate limit cannot be bypassed by changing the e-mail letter case', async ({ lab, labMode }) => {
    knownVulnerability(labMode, 'A07 no rate limiting');
    for (let i = 1; i <= 5; i += 1) {
      expect((await lab.loginResponse(USERS.vera.email, `wrong-${i}`)).status()).toBe(401);
    }
    const r = await lab.loginResponse(USERS.vera.email.toUpperCase(), USERS.vera.password);
    expect(r.status()).toBe(429);
  });

  test('logout clears the session cookie', async ({ lab, request }) => {
    const token = await lab.login(USERS.alice);
    const r = await request.post('/api/v1/auth/logout', { headers: bearer(token) });
    expect(r.status()).toBe(200);
    const cleared = setCookies(r).find((c) => c.startsWith('fp_session=')) ?? '';
    expect(cleared).toMatch(/^fp_session=;/);
    expect(cleared).toContain('Expires=Thu, 01 Jan 1970');
  });

  // FP-SEC-306 (found in S3, FIXED in lab v4): a user has at most one valid reset link. Tokens are taken from the lab
  // mailbox (secure) or from the debugToken of the response (vulnerable: base64(email:minute) – reusable, never expires),
  // so the vulnerable project fails on the real finding, not on a missing mailbox.
  const resetTokens = async (request: APIRequestContext, count: number): Promise<string[]> => {
    const debug: string[] = [];
    for (let i = 0; i < count; i += 1) {
      const r = await request.post('/api/v1/auth/forgot', { data: { email: USERS.alice.email } });
      const b = await r.json();
      if (b.debugToken) debug.push(b.debugToken);
    }
    if (debug.length) return debug;
    const mail = await (await request.get(`/__lab/mailbox?to=${encodeURIComponent(USERS.alice.email)}`)).json();
    return mail.messages.map((m: { token: string }) => m.token);
  };

  test('mission: an older reset link stops working once the password was reset', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-306 outstanding reset tokens stay valid after a successful reset');
    const [older, newer] = await resetTokens(request, 2);
    expect((await request.post('/api/v1/auth/reset', { data: { token: newer, newPassword: 'Alpha#2026-Reset-01' } })).status()).toBe(200);
    const again = await request.post('/api/v1/auth/reset', { data: { token: older, newPassword: 'Alpha#2026-Reset-02' } });
    expect(again.status()).toBe(400);
    expect(await again.json()).toEqual({ error: 'invalid_token', message: 'Reset token is invalid or expired' });
  });

  test('FP-SEC-306 retest: issuing a new reset link invalidates the older one (no reset needed)', async ({ request, lab, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-306 older reset tokens stay valid after a newer one is issued');
    const [older, newer] = await resetTokens(request, 2);
    const viaOlder = await request.post('/api/v1/auth/reset', { data: { token: older, newPassword: 'Alpha#2026-Reset-01' } });
    expect(viaOlder.status()).toBe(400);
    // the newest link still works – and the old password is gone
    expect((await request.post('/api/v1/auth/reset', { data: { token: newer, newPassword: 'Alpha#2026-Reset-02' } })).status()).toBe(200);
    expect((await lab.loginResponse(USERS.alice.email, USERS.alice.password)).status()).toBe(401);
    expect((await lab.loginResponse(USERS.alice.email, 'Alpha#2026-Reset-02')).status()).toBe(200);
  });

  test('FP-SEC-306 retest: a password change invalidates every outstanding reset link', async ({ request, lab, labMode }) => {
    knownVulnerability(labMode, 'FP-SEC-306 reset tokens survive a password change');
    const [pending] = await resetTokens(request, 1);
    const h = await lab.as(USERS.alice);
    const changed = await request.post('/api/v1/auth/change-password', {
      headers: h, data: { currentPassword: USERS.alice.password, newPassword: 'Alpha#2026-Changed-01' },
    });
    expect(changed.status()).toBe(200);
    const r = await request.post('/api/v1/auth/reset', { data: { token: pending, newPassword: 'Alpha#2026-Reset-09' } });
    expect(r.status()).toBe(400);
    expect((await lab.loginResponse(USERS.alice.email, 'Alpha#2026-Changed-01')).status()).toBe(200);
  });
});
