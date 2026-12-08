'use strict';
// Anti-CSRF tokens – SECURE mode only (lab v4). Vulnerable mode: every function below is a no-op / returns "valid".
//
// Scheme = double-submit cookie, the same one POST /transfers used since lab v1:
//   1. GET of an HTML page that contains a POST form → cookie fp_csrf=<48 hex> (HttpOnly, Secure, SameSite=Strict)
//      + <input type="hidden" name="csrf_token" value="<same 48 hex>"> inside the form.
//      An existing, well-formed fp_csrf cookie is re-used, so several open tabs keep working.
//   2. The page script sends the value back in the X-CSRF-Token header (fetch); a classic form post sends the
//      csrf_token field. The server compares header/field with the cookie (constant time).
//      A cross-site attacker can neither read the hidden field (Same-Origin Policy) nor set the cookie.
//
// Where it is enforced (protectApi, mounted on /api/v1 – plus POST /transfers in routes/pages.js):
//   - POST / PUT / PATCH / DELETE authenticated with the fp_session COOKIE → token required, else 403 {error:"csrf"}.
//   - Requests that carry "Authorization: Bearer …" or "X-API-Key" are EXEMPT: the browser never attaches these
//     automatically, a cross-origin page can only add them after a CORS preflight (blocked by the allowlist) and an
//     attacker would first need the secret itself – CSRF exploits ambient credentials (cookies) only.
//   - Pre-authentication endpoints (/auth/login, /auth/forgot, /auth/reset): the token is checked when one is sent
//     (the login form always sends it) and REQUIRED for form-like bodies (urlencoded / multipart / text/plain = what a
//     cross-site <form> can send without a preflight → login-CSRF). JSON API clients without a token stay allowed:
//     application/json cross-origin needs a CORS preflight, which the allowlist blocks.
//   - multipart/form-data without the header (no-JS fallback of the avatar form): checked after multer has parsed
//     the body (req.csrfPending → routes/api.js).
const crypto = require('crypto');
const { SECURE } = require('./config');
const { sendError } = require('./util');

const COOKIE = 'fp_csrf';
const FIELD = 'csrf_token';
const HEADER = 'x-csrf-token';
const TOKEN_RE = /^[0-9a-f]{48}$/;
const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const PRE_AUTH = new Set(['/auth/login', '/auth/forgot', '/auth/reset']);

function cookieOptions() {
  return { path: '/', httpOnly: true, secure: true, sameSite: 'strict' };
}

// Returns the token for the page (and (re)sets the cookie). Vulnerable mode: null (no token, page unchanged).
function issue(req, res) {
  if (!SECURE) return null;
  const existing = req.cookies && req.cookies[COOKIE];
  const token = typeof existing === 'string' && TOKEN_RE.test(existing) ? existing : crypto.randomBytes(24).toString('hex');
  res.cookie(COOKIE, token, cookieOptions());
  return token;
}

// <input type="hidden" …> for the form ('' in vulnerable mode → HTML identical to lab v3).
function hiddenField(token) {
  return token ? `<input type="hidden" name="${FIELD}" value="${token}">` : '';
}

function sentToken(req) {
  const h = req.get(HEADER);
  if (typeof h === 'string' && h !== '') return h;
  const b = req.body && typeof req.body === 'object' ? req.body[FIELD] : undefined;
  return typeof b === 'string' ? b : undefined;
}

function valid(req) {
  if (!SECURE) return true;
  const sent = sentToken(req);
  const cookie = req.cookies && req.cookies[COOKIE];
  return typeof sent === 'string' && typeof cookie === 'string' && sent.length === cookie.length
    && crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(cookie));
}

// the csrf_token form field is not part of any API DTO (secure DTOs reject unknown fields)
function strip(req) {
  if (req.body && typeof req.body === 'object' && Object.prototype.hasOwnProperty.call(req.body, FIELD)) delete req.body[FIELD];
}

const reject = (res) => sendError(res, 403, 'csrf', 'Invalid CSRF token');
const formLike = (req) => Boolean(req.is(['application/x-www-form-urlencoded', 'multipart/form-data', 'text/plain']));

function protectApi(req, res, next) {
  if (!SECURE || !UNSAFE.has(req.method)) return next();
  if (PRE_AUTH.has(req.path)) {
    if (sentToken(req) === undefined && !formLike(req)) return next();
    if (!valid(req)) return reject(res);
    strip(req);
    return next();
  }
  const bearer = /^Bearer\s+\S/i.test(req.headers.authorization || '');
  if (bearer || req.headers['x-api-key']) return next(); // not an ambient credential → exempt (see above)
  if (!(req.cookies && req.cookies.fp_session)) return next(); // no credentials at all → the route answers 401
  if (req.is('multipart/form-data') && !req.get(HEADER)) {
    req.csrfPending = true; // body not parsed yet – routes/api.js checks after multer
    return next();
  }
  if (!valid(req)) return reject(res);
  strip(req);
  return next();
}

module.exports = { issue, hiddenField, valid, strip, reject, protectApi, cookieOptions, COOKIE, FIELD, HEADER };
