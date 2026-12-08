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

  test('mission: an older reset link stops working once the password was reset', async ({ request, labMode }) => {
    // FAILS in BOTH modes today (finding FP-SEC-306 from the handout) → documented as an expected failure everywhere
    test.fail(true, 'FP-SEC-306: outstanding reset tokens are not invalidated after a successful reset');
    test.skip(labMode === 'vulnerable', 'the vulnerable build has no mailbox tokens at all (see FP-SEC-302)');
    for (let i = 0; i < 2; i += 1) await request.post('/api/v1/auth/forgot', { data: { email: USERS.alice.email } });
    const mail = await (await request.get(`/__lab/mailbox?to=${encodeURIComponent(USERS.alice.email)}`)).json();
    const [older, newer] = mail.messages.map((m: { token: string }) => m.token);
    expect((await request.post('/api/v1/auth/reset', { data: { token: newer, newPassword: 'Alpha#2026-Reset-01' } })).status()).toBe(200);
    const again = await request.post('/api/v1/auth/reset', { data: { token: older, newPassword: 'Alpha#2026-Reset-02' } });
    expect(again.status()).toBe(400);
  });
});
