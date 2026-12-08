'use strict';
// Tiny web UI (server-rendered HTML + small inline scripts with CSP nonces).
const express = require('express');
const config = require('../config');
const store = require('../store');
const { optionalAuth } = require('../auth');
const csrf = require('../csrf');
const { escapeHtml, sendError } = require('../util');

const { SECURE, MODE } = config;
const router = express.Router();
const { state } = store;

// Anti-CSRF (lab v4, secure mode): every POST form carries <input type="hidden" name="csrf_token"> (double-submit
// cookie fp_csrf, see src/csrf.js) and the page script echoes it in the X-CSRF-Token header. Vulnerable mode: no token,
// HTML byte-identical to lab v3 (CSRF_HDR = '').
const CSRF_HDR = SECURE ? ", 'X-CSRF-Token': document.querySelector('input[name=csrf_token]').value" : '';

const HELP_ARTICLES = [
  'Cum export rapoartele cash-flow', 'Cum invit un coleg în organizație', 'Cum configurez SSO',
  'Cum resetez parola', 'Cum adaug o factură', 'Cum funcționează portofelul FinPulse',
];

function layout(res, req, title, content, script) {
  const banner = SECURE
    ? '<div class="banner secure">SECURE – FinPulse lab (mod securizat)</div>'
    : '<div class="banner vuln">VULNERABLE – FinPulse lab (mod vulnerabil, doar local!)</div>';
  const who = req.user ? `${escapeHtml(req.user.displayName || req.user.email)} (${escapeHtml(req.user.role)})` : 'neautentificat';
  const nonce = res.locals.nonce;
  return `<!doctype html>
<html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} – FinPulse</title>
<link rel="stylesheet" href="/static/app.css">
</head><body data-mode="${MODE}">
${banner}
<nav><a href="/">FinPulse</a> <a href="/dashboard">Dashboard</a> <a href="/reports/1043401">Raport</a> <a href="/search?q=export">Căutare</a>
<a href="/profile">Profil</a> <a href="/upload">Avatar</a> <a href="/transfers">Transferuri</a> <a href="/settings/delete-account">Setări</a>
<a href="/login">Login</a> <span class="who">${who}</span></nav>
<main>
${content}
</main>
<footer>FinPulse ${config.VERSION} · mode: ${MODE} · QualiAdept Security Testing lab</footer>
${script ? `<script nonce="${nonce}">${script}</script>` : ''}
</body></html>`;
}

router.get('/static/app.css', (req, res) => {
  res.type('text/css').send(`body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;color:#1d2733}
.banner{padding:8px 16px;font-weight:700;color:#fff}.banner.vuln{background:#c62828}.banner.secure{background:#2ea868}
nav{padding:10px 16px;background:#e3f0fa;border-bottom:2px solid #1a73ba}nav a{margin-right:12px;color:#1a73ba}
nav .who{float:right;color:#555}main{padding:16px 24px;max-width:960px}footer{padding:16px 24px;color:#777;font-size:12px}
.card{border:1px solid #d0d7de;border-radius:8px;padding:12px 16px;margin:10px 0}.comment{border-left:4px solid #1a73ba;padding:6px 12px;margin:8px 0;background:#f7fafc}
label{display:block;margin-top:8px}input,textarea,select{padding:6px;min-width:280px}button{margin-top:10px;padding:8px 16px;background:#1a73ba;color:#fff;border:0;border-radius:4px}
.danger{background:#c62828}`);
});

router.get('/', optionalAuth, (req, res) => {
  res.type('html').send(layout(res, req, 'Acasă', `<h1>FinPulse – laborator de Security Testing</h1>
<p>Aplicație SaaS multi-tenant intenționat vulnerabilă (mod <b>${MODE}</b>). Rulează DOAR local.</p>
<ul><li><a href="/login">Autentificare</a></li><li><a href="/dashboard">Dashboard</a></li><li><a href="/reports/1043401">Raport 1043401 + comentarii</a></li>
<li><a href="/search?q=parola">Căutare în help</a></li><li><a href="/profile">Profil</a></li><li><a href="/upload">Încarcă avatar</a></li>
<li><a href="/transfers">Transferuri</a></li><li><a href="/settings/delete-account">Ștergere cont</a></li></ul>`));
});

// All JS-driven forms declare method="post": without JavaScript (crawler, old browser) a form would default to GET
// and put the credentials into the URL (found by the ZAP baseline, rule 10024 – fixed in lab v3, both modes).
router.get('/login', optionalAuth, (req, res) => {
  const hidden = csrf.hiddenField(csrf.issue(req, res));
  res.type('html').send(layout(res, req, 'Login', `<h1>Autentificare</h1>
<form id="login-form" method="post" action="/api/v1/auth/login">${hidden}<label>E-mail <input id="email" name="email" type="email" autocomplete="username" value="alice@alpha.finpulse.test"></label>
<label>Parolă <input id="password" name="password" type="password" autocomplete="current-password"></label>
<button id="login-btn" type="submit">Intră în cont</button></form><p id="login-msg" role="status"></p>`,
  `document.getElementById('login-form').addEventListener('submit', async function (e) {
  e.preventDefault();
  const r = await fetch('/api/v1/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json'${CSRF_HDR} }, credentials: 'same-origin',
    body: JSON.stringify({ email: document.getElementById('email').value, password: document.getElementById('password').value }) });
  const data = await r.json();
  if (r.ok) { location.href = '/dashboard'; } else { document.getElementById('login-msg').textContent = data.message; }
});`));
});

router.get('/dashboard', optionalAuth, (req, res) => {
  const sink = SECURE
    ? "document.getElementById('welcome').textContent = decodeURIComponent(location.hash.split('=')[1] || '');"
    : "document.getElementById('welcome').innerHTML = decodeURIComponent(location.hash.split('=')[1]);";
  res.type('html').send(layout(res, req, 'Dashboard', `<h1>Dashboard</h1>
<p>Bun venit, <span id="welcome"></span>!</p>
<div class="card"><h2>Rapoartele organizației</h2><ul id="reports"><li>Se încarcă…</li></ul></div>`,
  `if (location.hash.indexOf('welcome=') !== -1) { ${sink} }
fetch('/api/v1/reports', { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (d) {
  var ul = document.getElementById('reports'); ul.textContent = '';
  (d.items || []).forEach(function (rep) { var li = document.createElement('li'); var a = document.createElement('a');
    a.href = '/reports/' + rep.id; a.textContent = rep.id + ' – ' + rep.title; li.appendChild(a); ul.appendChild(li); });
  if (!d.items) { ul.textContent = d.message || 'Autentifică-te.'; }
});`));
});

router.get('/reports/:id', optionalAuth, (req, res) => {
  const id = String(req.params.id).replace(/[^0-9]/g, '');
  const render = SECURE
    ? 'div.innerHTML = c.body; /* body already sanitised server-side (allowlist) + CSP with nonce */'
    : 'div.innerHTML = c.body; /* VULNERABLE: raw HTML from the database */';
  const hidden = csrf.hiddenField(csrf.issue(req, res));
  res.type('html').send(layout(res, req, `Raport ${id}`, `<h1>Raport <span id="rid">${id}</span></h1>
<div class="card" id="report">Se încarcă…</div>
<h2>Comentarii</h2><div id="comments"></div>
<form id="comment-form" method="post" action="/api/v1/reports/${id}/comments">${hidden}<label>Comentariu <textarea id="comment-body" name="body" rows="3"></textarea></label><button type="submit">Adaugă</button></form>`,
  `var rid = document.getElementById('rid').textContent;
fetch('/api/v1/reports/' + rid, { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (rep) {
  document.getElementById('report').textContent = rep.title ? (rep.title + ' · ' + rep.tenantName + ' · ' + rep.classification) : (rep.message || 'Eroare');
});
function load() {
  fetch('/api/v1/reports/' + rid + '/comments', { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (d) {
    var box = document.getElementById('comments'); box.textContent = '';
    (d.items || []).forEach(function (c) { var div = document.createElement('div'); div.className = 'comment';
      ${render}
      var by = document.createElement('small'); by.textContent = ' — ' + c.authorName; div.appendChild(by); box.appendChild(div); });
  });
}
load();
document.getElementById('comment-form').addEventListener('submit', function (e) {
  e.preventDefault();
  fetch('/api/v1/reports/' + rid + '/comments', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json'${CSRF_HDR} },
    body: JSON.stringify({ body: document.getElementById('comment-body').value }) }).then(load);
});`));
});

router.get('/search', optionalAuth, (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  const shown = SECURE ? escapeHtml(q) : q; // VULNERABLE: reflected without encoding
  const results = HELP_ARTICLES.filter((a) => a.toLowerCase().includes(q.toLowerCase()));
  res.type('html').send(layout(res, req, 'Căutare', `<h1>Căutare în centrul de ajutor</h1>
<form method="GET" action="/search"><input name="q" value="${escapeHtml(q)}"><button type="submit">Caută</button></form>
<h2>Rezultate pentru: ${shown}</h2>
<ul>${results.map((r) => `<li>${escapeHtml(r)}</li>`).join('') || '<li>Niciun rezultat</li>'}</ul>`));
});

function requirePageAuth(req, res) {
  if (req.user) return true;
  res.redirect(302, '/login');
  return false;
}

router.get('/profile', optionalAuth, (req, res) => {
  if (!requirePageAuth(req, res)) return;
  const u = store.findUser(req.user.id) || req.user;
  const value = SECURE ? escapeHtml(u.displayName) : u.displayName; // VULNERABLE: attribute context, unescaped
  const hidden = csrf.hiddenField(csrf.issue(req, res));
  res.type('html').send(layout(res, req, 'Profil', `<h1>Profilul meu</h1>
<form id="profile-form" method="post">${hidden}<label>Nume afișat <input id="displayName" name="displayName" value="${value}"></label>
<label>Telefon <input id="phone" name="phone" value="${escapeHtml(u.phone || '')}"></label>
<button type="submit">Salvează</button></form><p id="profile-msg" role="status"></p>`,
  `document.getElementById('profile-form').addEventListener('submit', function (e) {
  e.preventDefault();
  fetch('/api/v1/profile', { method: 'PATCH', credentials: 'same-origin', headers: { 'Content-Type': 'application/json'${CSRF_HDR} },
    body: JSON.stringify({ displayName: document.getElementById('displayName').value, phone: document.getElementById('phone').value }) })
  .then(function (r) { return r.json(); }).then(function (d) { document.getElementById('profile-msg').textContent = d.message || 'Salvat'; });
});`));
});

router.get('/upload', optionalAuth, (req, res) => {
  const hidden = csrf.hiddenField(csrf.issue(req, res));
  const uploadHeaders = SECURE ? `, headers: { ${CSRF_HDR.slice(2)} }` : '';
  res.type('html').send(layout(res, req, 'Avatar', `<h1>Încarcă avatar</h1>
<form id="upload-form" method="post" enctype="multipart/form-data" action="/api/v1/upload/avatar">${hidden}<input id="file" type="file" name="file"><button type="submit">Încarcă</button></form><pre id="upload-result"></pre>`,
  `document.getElementById('upload-form').addEventListener('submit', function (e) {
  e.preventDefault(); var fd = new FormData(); fd.append('file', document.getElementById('file').files[0]);
  fetch('/api/v1/upload/avatar', { method: 'POST', body: fd, credentials: 'same-origin'${uploadHeaders} }).then(function (r) { return r.text(); })
  .then(function (t) { document.getElementById('upload-result').textContent = t; });
});`));
});

router.get('/transfers', optionalAuth, (req, res) => {
  if (!requirePageAuth(req, res)) return;
  const hidden = csrf.hiddenField(csrf.issue(req, res)); // same double-submit scheme as since lab v1 (now shared: src/csrf.js)
  const mine = state.transfers.filter((t) => t.userId === req.user.id);
  res.type('html').send(layout(res, req, 'Transferuri', `<h1>Transfer bancar</h1>
<form method="POST" action="/transfers">${hidden}
<label>Sumă (EUR) <input name="amount" value="10"></label><label>IBAN destinatar <input name="toIban" value="RO49AAAA1B31007593840000"></label>
<button type="submit">Trimite</button></form>
<h2>Istoric</h2><ul>${mine.map((t) => `<li>${t.id}: ${escapeHtml(t.amount)} EUR → ${escapeHtml(t.toIban)}</li>`).join('') || '<li>—</li>'}</ul>`));
});

router.post('/transfers', optionalAuth, (req, res) => {
  if (SECURE && !csrf.valid(req)) return sendError(res, 403, 'csrf', 'Invalid CSRF token');
  if (!req.user) return sendError(res, 401, 'unauthorized', 'Authentication required');
  const amount = Number(req.body && req.body.amount);
  const toIban = String((req.body && req.body.toIban) || '');
  if (!Number.isFinite(amount) || amount <= 0 || !/^[A-Z]{2}[0-9A-Z]{10,32}$/.test(toIban)) {
    return sendError(res, 400, 'bad_request', 'Invalid amount or IBAN');
  }
  const transfer = { id: state.nextIds.transfer++, userId: req.user.id, amount, toIban, createdAt: new Date().toISOString(), origin: req.get('origin') || null };
  state.transfers.push(transfer);
  return res.status(200).type('html').send(layout(res, req, 'Transfer', `<h1>Transfer executat</h1><p id="transfer-ok">Transferul ${transfer.id}: ${escapeHtml(amount)} EUR către ${escapeHtml(toIban)} a fost trimis.</p><p><a href="/transfers">Înapoi</a></p>`));
});

router.get('/settings/delete-account', optionalAuth, (req, res) => {
  res.type('html').send(layout(res, req, 'Ștergere cont', `<h1>Ștergere cont</h1><p>Acțiune ireversibilă (în laborator nu șterge nimic).</p>
<button id="delete-btn" class="danger" type="button">Șterge contul definitiv</button><p id="delete-msg"></p>`,
  `document.getElementById('delete-btn').addEventListener('click', function () { document.getElementById('delete-msg').textContent = 'Cont „șters” (simulat).'; });`));
});

module.exports = router;
