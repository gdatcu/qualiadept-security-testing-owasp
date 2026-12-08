'use strict';
// Tokens, authentication middleware and role checks.
//  vulnerable: hand-rolled JWT check – HS256 secret "secret", alg "none" accepted, exp not checked,
//              role + tenant taken from the token claims.
//  secure:     jsonwebtoken.verify with pinned algorithm HS256, 64-byte random secret, iss/aud/exp validated,
//              jti deny-list (logout) + tokenVersion (password change), role & tenant loaded from the DB.
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { SECURE } = require('./config');
const { state, findUser } = require('./store');
const { unauthorized, forbidden, badRequest, hasRole } = require('./util');

const WEAK_SECRET = 'secret';
const STRONG_SECRET = crypto.randomBytes(64);
const ISSUER = 'finpulse';
const AUDIENCE = 'finpulse-api';
const TTL_SECONDS = 15 * 60;

const b64url = (input) => Buffer.from(input).toString('base64url');
const fromB64url = (s) => Buffer.from(String(s), 'base64url').toString('utf8');

function issueToken(user) {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    sub: String(user.id), tid: user.tenantId, role: user.role, ver: user.tokenVersion || 0,
    jti: crypto.randomUUID(), iat: now, exp: now + TTL_SECONDS, iss: ISSUER, aud: AUDIENCE,
  };
  if (SECURE) return jwt.sign(payload, STRONG_SECRET, { algorithm: 'HS256', noTimestamp: true });
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', WEAK_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

class AuthError extends Error {}

// VULNERABLE verification (deliberately wrong – S3).
function verifyVulnerable(token) {
  const parts = String(token).split('.');
  if (parts.length < 2) throw new AuthError('Invalid token');
  let header;
  let payload;
  try {
    header = JSON.parse(fromB64url(parts[0]));
    payload = JSON.parse(fromB64url(parts[1]));
  } catch (e) {
    throw new AuthError('Invalid token');
  }
  const alg = String(header.alg || '').toLowerCase();
  if (alg !== 'none') {
    const expected = crypto.createHmac('sha256', WEAK_SECRET).update(`${parts[0]}.${parts[1]}`).digest('base64url');
    if (expected !== parts[2]) throw new AuthError('Invalid token signature');
  }
  // exp is NOT checked, jti is NOT checked, role/tid are trusted.
  const dbUser = findUser(payload.sub);
  if (!dbUser && !payload.role) throw new AuthError('Invalid token');
  const base = dbUser ? { ...dbUser } : { id: Number(payload.sub), email: payload.email || null, displayName: 'unknown' };
  return {
    ...base,
    role: payload.role || base.role,
    tenantId: payload.tid || base.tenantId,
    tokenClaims: payload,
  };
}

function verifySecure(token) {
  let payload;
  try {
    payload = jwt.verify(token, STRONG_SECRET, { algorithms: ['HS256'], issuer: ISSUER, audience: AUDIENCE });
  } catch (e) {
    if (e && e.name === 'TokenExpiredError') throw new AuthError('Token expired');
    throw new AuthError('Invalid token');
  }
  if (state.revokedJti.has(payload.jti)) throw new AuthError('Token revoked');
  const dbUser = findUser(payload.sub);
  if (!dbUser) throw new AuthError('Invalid token');
  if ((payload.ver || 0) !== (dbUser.tokenVersion || 0)) throw new AuthError('Token revoked');
  return { ...dbUser, tokenClaims: payload };
}

function extractToken(req) {
  const h = req.headers.authorization || '';
  const m = /^Bearer\s+(.+)$/i.exec(h);
  if (m) return m[1].trim();
  if (req.cookies && req.cookies.fp_session) return req.cookies.fp_session;
  return null;
}

// Returns { user } or { error, status }.
function authenticate(req) {
  const queryKey = req.query ? req.query.api_key : undefined;
  if (queryKey !== undefined && SECURE) {
    return { status: 400, error: { error: 'bad_request', message: 'API keys must be sent in the X-API-Key header' } };
  }
  const apiKey = req.headers['x-api-key'] || (SECURE ? undefined : queryKey);
  if (apiKey) {
    const user = state.users.find((u) => u.apiKey === String(apiKey));
    if (!user) return { status: 401, error: { error: 'unauthorized', message: 'Invalid API key' } };
    return { user: { ...user } };
  }
  const token = extractToken(req);
  if (!token) return { status: 401, error: { error: 'unauthorized', message: 'Authentication required' } };
  try {
    return { user: SECURE ? verifySecure(token) : verifyVulnerable(token) };
  } catch (e) {
    if (e instanceof AuthError) return { status: 401, error: { error: 'unauthorized', message: e.message } };
    throw e;
  }
}

function requireAuth(req, res, next) {
  const r = authenticate(req);
  if (r.user) {
    req.user = r.user;
    return next();
  }
  return res.status(r.status).json(r.error);
}

// Optional auth for HTML pages: sets req.user when possible, never fails.
function optionalAuth(req, res, next) {
  try {
    const r = authenticate(req);
    if (r.user) req.user = r.user;
  } catch (e) { /* ignore */ }
  next();
}

// Role check that is enforced ONLY in secure mode (vulnerable = BFLA: "hidden in the UI" only).
function requireRoleSecure(minRole) {
  return (req, res, next) => {
    if (!SECURE || hasRole(req.user, minRole)) return next();
    return forbidden(res);
  };
}
// Role check enforced in both modes.
function requireRole(minRole) {
  return (req, res, next) => (hasRole(req.user, minRole) ? next() : forbidden(res));
}

function revoke(claims) {
  if (claims && claims.jti) state.revokedJti.add(claims.jti);
}

module.exports = {
  issueToken, authenticate, requireAuth, optionalAuth, requireRole, requireRoleSecure, revoke,
  TTL_SECONDS, WEAK_SECRET, unauthorized, badRequest,
};
