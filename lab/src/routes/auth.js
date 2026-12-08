'use strict';
// S3 – Authentication, sessions, JWT (A07)
const crypto = require('crypto');
const express = require('express');
const { SECURE } = require('../config');
const store = require('../store');
const passwords = require('../passwords');
const auth = require('../auth');
const { sendError, badRequest, body } = require('../util');

const router = express.Router();
const { state } = store;

const RATE_WINDOW_MS = 60 * 1000;
const RATE_MAX_FAILURES = 5;
const RESET_TTL_MS = 15 * 60 * 1000;

const publicUser = (u) => ({ id: u.id, email: u.email, role: u.role, tenantId: u.tenantId, displayName: u.displayName });
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

// FP-SEC-306 (fixed in lab v4, secure mode): a user has at most ONE valid reset token. Issuing a new one, a successful
// reset and a password change delete every outstanding token of that user (the e-mails stay in the mailbox, the links die).
function invalidateResetTokens(userId) {
  let n = 0;
  for (const [hash, entry] of state.resetTokens) {
    if (entry.userId === userId) { state.resetTokens.delete(hash); n += 1; }
  }
  return n;
}

function setSessionCookie(res, token) {
  if (SECURE) {
    res.cookie('fp_session', token, { path: '/', httpOnly: true, secure: true, sameSite: 'lax', maxAge: auth.TTL_SECONDS * 1000 });
  } else {
    res.cookie('fp_session', token, { path: '/' }); // VULNERABLE: no HttpOnly / Secure / SameSite
  }
}

function failureKey(email, req) {
  return `${String(email).toLowerCase()}|${req.ip || req.socket.remoteAddress}`;
}
function recentFailures(key) {
  const now = Date.now();
  const list = (state.loginFailures.get(key) || []).filter((t) => now - t < RATE_WINDOW_MS);
  state.loginFailures.set(key, list);
  return list;
}

router.post('/login', (req, res) => {
  const { email, password } = body(req);
  if (typeof email !== 'string' || typeof password !== 'string') {
    return badRequest(res, 'email and password are required');
  }
  if (!SECURE) {
    const user = store.findUserByEmail(email);
    if (!user) return sendError(res, 401, 'invalid_credentials', 'User not found');
    if (!passwords.verify(password, user.passwordHash)) return sendError(res, 401, 'invalid_credentials', 'Wrong password');
    const token = auth.issueToken(user);
    setSessionCookie(res, token);
    return res.json({ token, user: publicUser(user) });
  }
  const key = failureKey(email, req);
  if (recentFailures(key).length >= RATE_MAX_FAILURES) {
    res.set('Retry-After', String(RATE_WINDOW_MS / 1000));
    return sendError(res, 429, 'too_many_requests', 'Too many login attempts. Try again later.');
  }
  const user = store.findUserByEmail(email);
  // constant-time-ish path: always one password hash verification, generic message
  const ok = passwords.verify(password, user ? user.passwordHash : passwords.DUMMY_HASH) && Boolean(user);
  if (!ok) {
    state.loginFailures.get(key).push(Date.now());
    return sendError(res, 401, 'invalid_credentials', 'Invalid email or password');
  }
  state.loginFailures.delete(key);
  const token = auth.issueToken(user);
  setSessionCookie(res, token);
  return res.json({ token, user: publicUser(user) });
});

router.post('/logout', auth.requireAuth, (req, res) => {
  if (SECURE) {
    auth.revoke(req.user.tokenClaims);
    res.clearCookie('fp_session', { path: '/', httpOnly: true, secure: true, sameSite: 'lax' });
  } else {
    res.clearCookie('fp_session', { path: '/' }); // VULNERABLE: token itself stays valid until... forever (exp not checked)
  }
  return res.json({ message: 'Logged out' });
});

router.post('/change-password', auth.requireAuth, (req, res) => {
  const { currentPassword, newPassword } = body(req);
  const user = store.findUser(req.user.id);
  if (!user) return sendError(res, 404, 'not_found', 'Resource not found');
  if (!SECURE) {
    if (typeof newPassword !== 'string' || !newPassword) return badRequest(res, 'newPassword is required');
    user.passwordHash = passwords.hash(newPassword); // VULNERABLE: no current password check, no policy, sessions stay alive
    return res.json({ message: 'Password changed' });
  }
  if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
    return badRequest(res, 'currentPassword and newPassword are required');
  }
  if (!passwords.verify(currentPassword, user.passwordHash)) {
    return sendError(res, 400, 'invalid_credentials', 'Current password is incorrect');
  }
  if (!passwords.checkPolicy(newPassword)) {
    return sendError(res, 400, 'weak_password', 'Password must be at least 12 characters and not a commonly used password');
  }
  user.passwordHash = passwords.hash(newPassword);
  user.tokenVersion = (user.tokenVersion || 0) + 1; // every existing token of this user becomes invalid
  invalidateResetTokens(user.id); // FP-SEC-306: reset links e-mailed before the change stop working
  res.clearCookie('fp_session', { path: '/', httpOnly: true, secure: true, sameSite: 'lax' });
  return res.json({ message: 'Password changed. All sessions were signed out.' });
});

router.post('/forgot', (req, res) => {
  const { email } = body(req);
  if (typeof email !== 'string') return badRequest(res, 'email is required');
  const user = store.findUserByEmail(email);
  if (!SECURE) {
    if (!user) return sendError(res, 404, 'not_found', 'User not found');
    const minute = Math.floor(Date.now() / 60000);
    const debugToken = Buffer.from(`${user.email}:${minute}`).toString('base64'); // predictable!
    return res.json({ message: 'Reset link sent', debugToken });
  }
  if (user) {
    invalidateResetTokens(user.id); // FP-SEC-306: only the newest link is valid
    const token = crypto.randomBytes(32).toString('hex');
    state.resetTokens.set(sha256(token), { userId: user.id, expiresAt: Date.now() + RESET_TTL_MS, used: false });
    state.mailbox.push({
      to: user.email.toLowerCase(),
      subject: 'FinPulse – resetare parolă / password reset',
      token,
      link: `/reset-password?token=${token}`,
      sentAt: new Date().toISOString(),
    });
  }
  return res.json({ message: 'If the account exists, a reset link was sent' });
});

router.post('/reset', (req, res) => {
  const { token, newPassword } = body(req);
  if (typeof token !== 'string' || typeof newPassword !== 'string') return badRequest(res, 'token and newPassword are required');
  if (!SECURE) {
    // VULNERABLE: token = base64(email:minute) – never expires, reusable, no policy
    let email = '';
    try { email = Buffer.from(token, 'base64').toString('utf8').split(':')[0]; } catch (e) { email = ''; }
    const user = store.findUserByEmail(email);
    if (!user) return sendError(res, 400, 'invalid_token', 'Reset token is invalid');
    user.passwordHash = passwords.hash(newPassword);
    return res.json({ message: 'Password updated' });
  }
  const entry = state.resetTokens.get(sha256(token));
  if (!entry || entry.used || entry.expiresAt < Date.now()) {
    return sendError(res, 400, 'invalid_token', 'Reset token is invalid or expired');
  }
  if (!passwords.checkPolicy(newPassword)) {
    return sendError(res, 400, 'weak_password', 'Password must be at least 12 characters and not a commonly used password');
  }
  const user = store.findUser(entry.userId);
  entry.used = true;
  invalidateResetTokens(entry.userId); // FP-SEC-306: this token and any other outstanding one die together
  user.passwordHash = passwords.hash(newPassword);
  user.tokenVersion = (user.tokenVersion || 0) + 1;
  return res.json({ message: 'Password updated' });
});

module.exports = router;
