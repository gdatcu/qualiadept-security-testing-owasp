import { test, expect, knownVulnerability, USERS, bearer, forgeJwt, nowSeconds, setCookies } from '../../lib/fixtures';

// S3 – A07 Identification & Authentication Failures (WSTG-ATHN-*, WSTG-SESS-*, ASVS V6/V7/V9)
test.describe('S3 · login, sessions, reset, JWT', () => {
  test.beforeEach(async ({ lab }) => lab.reset());

  test('login does not enumerate users (same 401 message)', async ({ lab, labMode }) => {
    knownVulnerability(labMode, 'A07 user enumeration');
    const unknown = await lab.loginResponse('nobody@alpha.finpulse.test', 'whatever-123');
    const wrongPw = await lab.loginResponse(USERS.alice.email, 'wrong-password');
    expect(unknown.status()).toBe(401);
    expect(wrongPw.status()).toBe(401);
    const a = await unknown.json();
    const b = await wrongPw.json();
    expect(a).toEqual(b);
    expect(a).toEqual({ error: 'invalid_credentials', message: 'Invalid email or password' });
  });

  test('brute force: 6th failed attempt → 429 + Retry-After', async ({ lab, labMode }) => {
    knownVulnerability(labMode, 'A07 no rate limiting');
    for (let i = 1; i <= 5; i += 1) {
      const r = await lab.loginResponse(USERS.vera.email, `wrong-${i}`);
      expect(r.status(), `attempt ${i}`).toBe(401);
    }
    const blocked = await lab.loginResponse(USERS.vera.email, USERS.vera.password);
    expect(blocked.status()).toBe(429);
    expect(blocked.headers()['retry-after']).toBe('60');
    expect(await blocked.json()).toEqual({ error: 'too_many_requests', message: 'Too many login attempts. Try again later.' });
  });

  test('session cookie has HttpOnly, Secure, SameSite=Lax', async ({ lab, labMode }) => {
    knownVulnerability(labMode, 'A07 session cookie without flags');
    const r = await lab.loginResponse(USERS.alice.email, USERS.alice.password);
    const cookie = setCookies(r).find((c) => c.startsWith('fp_session=')) ?? '';
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('Secure');
    expect(cookie).toContain('SameSite=Lax');
    expect(cookie).toMatch(/Max-Age=900/);
  });

  test('logout revokes the token server-side', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A07 no server-side logout');
    const token = await lab.login(USERS.alice);
    expect((await request.post('/api/v1/auth/logout', { headers: bearer(token) })).status()).toBe(200);
    const after = await request.get('/api/v1/profile', { headers: bearer(token) });
    expect(after.status()).toBe(401);
    expect(await after.json()).toEqual({ error: 'unauthorized', message: 'Token revoked' });
  });

  test('password change requires the current password', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A07 change-password without re-authentication');
    const h = await lab.as(USERS.alice);
    const r = await request.post('/api/v1/auth/change-password', { headers: h, data: { newPassword: 'Alpha#2026-Rotated!' } });
    expect(r.status()).toBe(400);
  });

  test('password change signs out every other session', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A07 sessions survive password change');
    const t1 = await lab.login(USERS.alice);
    const t2 = await lab.login(USERS.alice);
    const r = await request.post('/api/v1/auth/change-password', {
      headers: bearer(t1), data: { currentPassword: USERS.alice.password, newPassword: 'Alpha#2026-Rotated!' },
    });
    expect(r.status()).toBe(200);
    expect((await request.get('/api/v1/profile', { headers: bearer(t2) })).status()).toBe(401);
  });

  test('weak new password is rejected', async ({ lab, request, labMode }) => {
    knownVulnerability(labMode, 'A07 no password policy');
    const h = await lab.as(USERS.alice);
    const r = await request.post('/api/v1/auth/change-password', {
      headers: h, data: { currentPassword: USERS.alice.password, newPassword: 'Password123!' },
    });
    expect(r.status()).toBe(400);
    expect((await r.json()).error).toBe('weak_password');
  });

  test('forgot-password: same answer for unknown e-mail, no token in the response', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A07 reset token leaked / enumeration');
    for (const email of [USERS.alice.email, 'nobody@alpha.finpulse.test']) {
      const r = await request.post('/api/v1/auth/forgot', { data: { email } });
      expect(r.status()).toBe(200);
      const body = await r.json();
      expect(body).toEqual({ message: 'If the account exists, a reset link was sent' });
    }
  });

  test('reset token is random, single-use', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A07 predictable / reusable reset token');
    await request.post('/api/v1/auth/forgot', { data: { email: USERS.alice.email } });
    const mail = await (await request.get(`/__lab/mailbox?to=${encodeURIComponent(USERS.alice.email)}`)).json();
    expect(mail.count).toBe(1);
    const token: string = mail.messages[0].token;
    expect(token).toMatch(/^[0-9a-f]{64}$/);
    const first = await request.post('/api/v1/auth/reset', { data: { token, newPassword: 'Alpha#2026-Reset-01' } });
    expect(first.status()).toBe(200);
    const reuse = await request.post('/api/v1/auth/reset', { data: { token, newPassword: 'Alpha#2026-Reset-02' } });
    expect(reuse.status()).toBe(400);
    expect(await reuse.json()).toEqual({ error: 'invalid_token', message: 'Reset token is invalid or expired' });
  });

  test('JWT with alg "none" is rejected', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A07 JWT alg=none accepted');
    const t = forgeJwt({ sub: '1003', tid: 't-alpha', role: 'admin', iss: 'finpulse', aud: 'finpulse-api', exp: nowSeconds() + 600 }, 'none');
    const r = await request.get('/api/v1/admin/users', { headers: bearer(t) });
    expect(r.status()).toBe(401);
  });

  test('JWT signed with the guessable secret "secret" is rejected', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A07 weak JWT secret + role claim trusted');
    const t = forgeJwt({ sub: '1003', tid: 't-alpha', role: 'admin', iss: 'finpulse', aud: 'finpulse-api', exp: nowSeconds() + 600 }, 'HS256', 'secret');
    const r = await request.get('/api/v1/admin/users', { headers: bearer(t) });
    expect(r.status()).toBe(401);
  });

  test('expired JWT is rejected (exp validated)', async ({ request, labMode }) => {
    knownVulnerability(labMode, 'A07 exp not validated');
    const t = forgeJwt({ sub: '1001', tid: 't-alpha', role: 'analyst', iss: 'finpulse', aud: 'finpulse-api', exp: nowSeconds() - 3600 }, 'HS256', 'secret');
    const r = await request.get('/api/v1/profile', { headers: bearer(t) });
    expect(r.status()).toBe(401);
  });
});
