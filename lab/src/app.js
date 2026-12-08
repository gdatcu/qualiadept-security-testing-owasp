'use strict';
const crypto = require('crypto');
const fs = require('fs');
const express = require('express');
const cookieParser = require('cookie-parser');
const config = require('./config');
const { state } = require('./store');

const { SECURE, MODE } = config;

function securityHeaders(req, res, next) {
  res.set('X-FinPulse-Mode', MODE);
  res.locals.nonce = crypto.randomBytes(16).toString('base64');
  // the "attacker" pages under /__lab/evil/ simulate ANOTHER site → they never get FinPulse's headers
  if (req.path.startsWith('/__lab/evil/')) return next();
  if (!SECURE) {
    res.set('Server', `FinPulse/${config.VERSION} (Node.js v${process.versions.node.split('.')[0]})`);
    return next();
  }
  res.set({
    'Content-Security-Policy': `default-src 'self'; script-src 'self' 'nonce-${res.locals.nonce}'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`,
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cache-Control': 'no-store',
  });
  return next();
}

function cors(req, res, next) {
  const origin = req.headers.origin;
  if (!origin) return next();
  const preflight = req.method === 'OPTIONS' && req.headers['access-control-request-method'];
  if (!SECURE) {
    // VULNERABLE: reflects ANY origin and allows credentials; preflight allows any method/header
    res.set('Access-Control-Allow-Origin', origin);
    res.set('Access-Control-Allow-Credentials', 'true');
    res.append('Vary', 'Origin');
    if (preflight) {
      res.set('Access-Control-Allow-Methods', req.headers['access-control-request-method']);
      if (req.headers['access-control-request-headers']) res.set('Access-Control-Allow-Headers', req.headers['access-control-request-headers']);
      res.set('Access-Control-Max-Age', '86400');
      return res.status(204).end();
    }
    return next();
  }
  res.append('Vary', 'Origin');
  if (config.CORS_ALLOWLIST.includes(origin)) {
    res.set('Access-Control-Allow-Origin', origin);
    res.set('Access-Control-Allow-Credentials', 'true');
    if (preflight) {
      res.set('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE');
      res.set('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, Idempotency-Key, X-CSRF-Token');
      res.set('Access-Control-Max-Age', '600');
      return res.status(204).end();
    }
  } else if (preflight) {
    return res.status(204).end(); // no ACAO → the browser blocks the request
  }
  return next();
}

function traceHandler(req, res, next) {
  if (req.method !== 'TRACE') return next();
  if (SECURE) {
    res.set('Allow', 'GET, HEAD, POST, PATCH, DELETE, OPTIONS');
    return res.status(405).json({ error: 'method_not_allowed', message: 'Method not allowed' });
  }
  const lines = [`TRACE ${req.originalUrl} HTTP/${req.httpVersion}`];
  for (let i = 0; i < req.rawHeaders.length; i += 2) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
  res.status(200).type('message/http').send(`${lines.join('\r\n')}\r\n`);
  return undefined;
}

function routeLabel(req) {
  return (req.baseUrl || '') + (req.route && typeof req.route.path === 'string' ? req.route.path : req.path.replace(/\/\d+(?=\/|$)/g, '/:id'));
}

function maskSecrets(url) {
  return url.replace(/([?&](?:api_key|apikey|token|access_token|password|secret)=)[^&#]*/gi, '$1***');
}

function accessLog(req, res, next) {
  const started = Date.now();
  res.on('finish', () => {
    const label = routeLabel(req);
    const key = `${label}|${res.statusCode}`;
    state.metrics.set(key, (state.metrics.get(key) || 0) + 1);
    if (req.path.startsWith('/__lab/logs')) return;
    const url = SECURE ? maskSecrets(req.originalUrl) : req.originalUrl;
    const line = `${new Date().toISOString()} ${req.socket.remoteAddress} "${req.method} ${url}" ${res.statusCode} ${Date.now() - started}ms\n`;
    fs.appendFile(config.ACCESS_LOG, line, () => {});
  });
  next();
}

function createApp() {
  const app = express();
  if (SECURE) app.disable('x-powered-by');
  app.set('etag', false);
  app.use(traceHandler);
  app.use(securityHeaders);
  app.use(accessLog);
  app.use(cors);
  app.use(cookieParser());
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false, limit: '100kb' }));

  app.use(require('./routes/ops'));
  app.use('/api/v1', require('./csrf').protectApi); // anti-CSRF for cookie-authenticated API calls (secure mode, lab v4)
  app.use('/api/v1/auth', require('./routes/auth'));
  app.use('/api/v1/reports', require('./routes/reports'));
  app.use('/api/v1', require('./routes/api'));
  app.use('/api/v1', require('./routes/s7'));
  app.use(require('./routes/pages'));

  app.use((req, res) => res.status(404).json({ error: 'not_found', message: 'Resource not found' }));

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (!SECURE) {
      // VULNERABLE: leaks the raw error message and the stack trace (file paths, line numbers)
      const status = err.status && err.status >= 400 && err.status < 600 ? err.status : 500;
      return res.status(status).json({ error: status === 500 ? 'internal_error' : 'bad_request', message: err.message, stack: err.stack });
    }
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'bad_request', message: 'Malformed JSON body' });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'payload_too_large', message: 'Request body too large' });
    const correlationId = crypto.randomUUID();
    console.error(`[${correlationId}]`, err);
    return res.status(500).json({ error: 'internal_error', message: 'Something went wrong', correlationId });
  });
  return app;
}

module.exports = { createApp, maskSecrets };
