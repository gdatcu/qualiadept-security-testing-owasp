'use strict';
// S2 (A05 Security Misconfiguration) operational endpoints + lab helper endpoints (/__lab/*).
const fs = require('fs');
const path = require('path');
const express = require('express');
const config = require('../config');
const store = require('../store');
const { escapeHtml, labHelperAllowed, notFound, sendError } = require('../util');
const { requireAuth, requireRole } = require('../auth');

const { SECURE, MODE } = config;
const router = express.Router();
const { state } = store;

const FAKE_DOTENV = [
  '# FinPulse – FAKE secrets for the lab (never real)',
  'NODE_ENV=production',
  'DB_HOST=db.internal.finpulse.test',
  'DB_USER=finpulse_app',
  'DB_PASSWORD=fp_dev_P@ss_2026',
  'JWT_SECRET=secret',
  'STRIPE_KEY=sk_test_FAKE_51FinPulseLabOnly000000000000',
  'AWS_ACCESS_KEY_ID=AKIAFAKEFINPULSE0000',
  'SMTP_PASSWORD=fake-smtp-pass-2026',
  '',
].join('\n');

const INTROSPECTION = {
  data: {
    __schema: {
      queryType: { name: 'Query' },
      mutationType: { name: 'Mutation' },
      types: ['Query', 'Mutation', 'User', 'Report', 'Invoice', 'Order', 'Wallet', 'Transaction', 'Customer', 'AdminExport', 'String', 'Int', 'Float', 'Boolean', 'ID']
        .map((name) => ({ name })),
    },
  },
};

router.get('/__lab/info', (req, res) => res.json({ app: config.APP, version: config.VERSION, mode: MODE }));

router.post('/__lab/reset', (req, res) => {
  if (!labHelperAllowed(req)) return sendError(res, 403, 'forbidden', 'Lab reset is only allowed from localhost');
  store.reset();
  return res.json({ status: 'reset', mode: MODE });
});

router.get('/__lab/mailbox', (req, res) => {
  if (!labHelperAllowed(req)) return sendError(res, 403, 'forbidden', 'Lab mailbox is only available from localhost');
  const to = String(req.query.to || '').toLowerCase();
  const messages = state.mailbox.filter((m) => !to || m.to === to);
  return res.json({ to: to || null, count: messages.length, messages });
});

router.get('/__lab/logs/access', (req, res) => {
  if (!labHelperAllowed(req)) return sendError(res, 403, 'forbidden', 'Lab logs are only available from localhost');
  let text = '';
  try { text = fs.readFileSync(config.ACCESS_LOG, 'utf8'); } catch (e) { text = ''; }
  const lines = text.split('\n').filter(Boolean).slice(-50);
  return res.type('text/plain').send(`${lines.join('\n')}\n`);
});

router.get('/__lab/redirect', (req, res) => res.redirect(302, String(req.query.to || '/')));

// FAKE cloud instance metadata service (target of the SSRF demos, reachable via 169.254.169.254 mapping)
router.use('/__lab/metadata', (req, res) => {
  const p = req.path.replace(/\/+$/, '');
  const routes = {
    '': 'latest',
    '/latest': 'meta-data',
    '/latest/meta-data': 'ami-id\nhostname\ninstance-id\niam/',
    '/latest/meta-data/ami-id': 'ami-0fake0finpulse0lab',
    '/latest/meta-data/hostname': 'ip-10-0-1-23.eu-west-1.compute.internal',
    '/latest/meta-data/instance-id': 'i-0fakefinpulse0001',
    '/latest/meta-data/iam': 'security-credentials/',
    '/latest/meta-data/iam/security-credentials': 'finpulse-ec2-role',
  };
  if (p === '/latest/meta-data/iam/security-credentials/finpulse-ec2-role') {
    return res.json({
      Code: 'Success',
      LastUpdated: '2026-12-08T08:00:00Z',
      Type: 'AWS-HMAC',
      AccessKeyId: 'ASIAFAKEFINPULSE0001',
      SecretAccessKey: 'FAKE/finpulse/lab/only/0000000000000000000',
      Token: 'FAKE-SESSION-TOKEN-FINPULSE-LAB',
      Expiration: '2026-12-31T23:59:59Z',
    });
  }
  if (Object.prototype.hasOwnProperty.call(routes, p)) return res.type('text/plain').send(routes[p]);
  return res.status(404).type('text/plain').send('Not Found');
});

// "Attacker" pages – served by the lab, but meant to be opened as http://127.0.0.1:<port>/... (a different site than localhost)
function evilTarget(req) {
  const t = String(req.query.target || '');
  if (/^https?:\/\/(localhost|127\.0\.0\.1):\d{2,5}$/.test(t)) return t;
  const host = String(req.headers.host || `localhost:${config.PORT}`);
  const port = host.includes(':') ? host.split(':').pop() : String(config.PORT);
  return `http://localhost:${port}`;
}
router.get('/__lab/evil/csrf.html', (req, res) => {
  const target = escapeHtml(evilTarget(req));
  res.type('html').send(`<!doctype html><html><head><meta charset="utf-8"><title>Câștigă un iPhone!</title></head>
<body style="font-family:sans-serif"><h1>🎁 Felicitări! Ai câștigat un premiu</h1><p>Se încarcă premiul…</p>
<form id="f" action="${target}/transfers" method="POST">
<input type="hidden" name="amount" value="999"><input type="hidden" name="toIban" value="RO66EVIL0000000000000666">
</form><script>document.getElementById('f').submit();</script></body></html>`);
});
router.get('/__lab/evil/clickjack.html', (req, res) => {
  const target = escapeHtml(evilTarget(req));
  res.type('html').send(`<!doctype html><html><head><meta charset="utf-8"><title>Joc gratuit</title>
<style>body{font-family:sans-serif} iframe{position:absolute;top:60px;left:0;width:800px;height:500px;opacity:0.3;border:0;z-index:2}
#decoy{position:absolute;top:240px;left:60px;z-index:1;padding:20px 40px;font-size:22px;background:#2ea868;color:#fff}</style></head>
<body><h1>Apasă butonul verde pentru a câștiga!</h1><div id="decoy">CÂȘTIGĂ</div>
<iframe id="victim" src="${target}/settings/delete-account"></iframe></body></html>`);
});

// --- A05 misconfiguration endpoints -------------------------------------------------------
router.get('/.env', (req, res) => (SECURE ? notFound(res) : res.type('text/plain').send(FAKE_DOTENV)));

router.get('/metrics', (req, res) => {
  if (SECURE) return notFound(res);
  const lines = ['# HELP finpulse_http_requests_total Total HTTP requests', '# TYPE finpulse_http_requests_total counter'];
  for (const [key, count] of state.metrics.entries()) {
    const [route, status] = key.split('|');
    lines.push(`finpulse_http_requests_total{route="${route}",status="${status}"} ${count}`);
  }
  lines.push('# HELP finpulse_wallet_balance_eur Wallet balance per user', '# TYPE finpulse_wallet_balance_eur gauge');
  for (const [userId, w] of state.wallets.entries()) lines.push(`finpulse_wallet_balance_eur{user="${userId}"} ${w.balance}`);
  lines.push(`process_uptime_seconds ${Math.round(process.uptime())}`, `nodejs_version_info{version="${process.version}"} 1`);
  return res.type('text/plain; version=0.0.4').send(`${lines.join('\n')}\n`);
});

router.get('/actuator/health', (req, res) => res.json({ status: 'UP' }));
router.get('/actuator/env', (req, res) => {
  if (SECURE) return notFound(res);
  return res.json({
    activeProfiles: ['production'],
    propertySources: [{
      name: 'systemEnvironment',
      properties: {
        NODE_ENV: { value: 'production' },
        DB_PASSWORD: { value: 'fp_dev_P@ss_2026' },
        JWT_SECRET: { value: 'secret' },
        STRIPE_KEY: { value: 'sk_test_FAKE_51FinPulseLabOnly000000000000' },
        FINPULSE_MODE: { value: MODE },
        NODE_VERSION: { value: process.version },
      },
    }],
  });
});

router.post('/graphql', (req, res) => {
  const query = String((req.body && req.body.query) || '');
  if (/__schema|__type\b/.test(query)) {
    if (SECURE) return res.status(400).json({ errors: [{ message: 'GraphQL introspection is disabled' }] });
    return res.json(INTROSPECTION);
  }
  return res.status(400).json({ errors: [{ message: 'The FinPulse lab GraphQL endpoint only implements introspection (S2 demo)' }] });
});

// directory listing + file serving for uploads
router.get('/uploads', (req, res) => {
  if (SECURE) return notFound(res);
  const files = fs.existsSync(config.UPLOAD_DIR) ? fs.readdirSync(config.UPLOAD_DIR).filter((f) => f !== '.gitkeep') : [];
  const items = files.map((f) => `<li><a href="/uploads/${encodeURIComponent(f)}">${escapeHtml(f)}</a></li>`).join('');
  return res.type('html').send(`<!doctype html><html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1><ul>${items}</ul></body></html>`);
});
router.get('/uploads/:name', (req, res) => {
  const name = path.basename(String(req.params.name));
  const file = path.join(config.UPLOAD_DIR, name);
  if (!fs.existsSync(file) || name === '.gitkeep') return notFound(res);
  const meta = state.uploads.find((u) => u.storedName === name);
  if (!SECURE) {
    // VULNERABLE: content type from the extension, served inline (SVG with <script> runs in our origin)
    return res.sendFile(file);
  }
  res.set('Content-Disposition', `attachment; filename="${name}"`);
  res.set('X-Content-Type-Options', 'nosniff');
  res.type((meta && meta.mime) || 'application/octet-stream');
  return res.send(fs.readFileSync(file));
});

// Admin-only lab helper used in S7 (password storage audit)
router.get('/api/v1/admin/password-audit', requireAuth, requireRole('admin'), (req, res) => {
  const passwords = require('../passwords');
  res.json(state.users.map((u) => ({ userId: u.id, email: u.email, ...passwords.describe(u.passwordHash) })));
});

module.exports = router;
