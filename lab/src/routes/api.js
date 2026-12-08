'use strict';
// S4 access control, S5 injection, S6 upload/transfers API
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const multer = require('multer');
const { z } = require('zod');
const _ = require('lodash');
const config = require('../config');
const store = require('../store');
const db = require('../db');
const shell = require('../shell');
const minimongo = require('../minimongo');
const { requireAuth, requireRoleSecure } = require('../auth');
const csrf = require('../csrf');
const { badRequest, notFound, forbidden, sendError, hasRole, body } = require('../util');

const { SECURE } = config;
const router = express.Router();
const { state } = store;

const userSummary = (u) => ({ id: u.id, email: u.email, role: u.role, tenantId: u.tenantId, displayName: u.displayName });
const profileView = (u) => ({
  id: u.id, email: u.email, displayName: u.displayName, phone: u.phone, role: u.role,
  tenantId: u.tenantId, isVerified: u.isVerified, creditLimit: u.creditLimit,
});

// ---------------- S4: invoices / orders (read) ----------------
router.get('/invoices/:id', requireAuth, (req, res) => {
  const inv = state.invoices.find((i) => i.id === String(req.params.id).toLowerCase());
  if (!inv) return notFound(res);
  if (SECURE && inv.tenantId !== req.user.tenantId) return notFound(res);
  return res.json(inv);
});

router.get('/orders/:id', requireAuth, (req, res) => {
  if (SECURE && !/^\d{1,10}$/.test(req.params.id)) return badRequest(res, 'Invalid order id');
  const order = state.orders.find((o) => o.id === Number(req.params.id));
  if (!order) return notFound(res);
  if (SECURE) {
    if (order.tenantId !== req.user.tenantId) return notFound(res);
    if (order.userId !== req.user.id && !hasRole(req.user, 'admin')) return forbidden(res);
  }
  return res.json(order);
});

// ---------------- S4: profile (mass assignment) ----------------
router.get('/profile', requireAuth, (req, res) => {
  const u = store.findUser(req.user.id);
  if (!u) return notFound(res);
  return res.json(profileView(u));
});

router.patch('/profile', requireAuth, (req, res) => {
  const u = store.findUser(req.user.id);
  if (!u) return notFound(res);
  const patch = body(req);
  if (!SECURE) {
    Object.assign(u, patch); // VULNERABLE: mass assignment – role, tenantId, isVerified, creditLimit… all accepted
    return res.json(profileView(u));
  }
  const ALLOWED = ['displayName', 'phone'];
  for (const key of Object.keys(patch)) {
    if (!ALLOWED.includes(key)) return badRequest(res, `Field not allowed: ${key}`);
  }
  if (patch.displayName !== undefined && (typeof patch.displayName !== 'string' || patch.displayName.length < 1 || patch.displayName.length > 80)) {
    return badRequest(res, 'displayName must be a string of 1-80 characters');
  }
  if (patch.phone !== undefined && (typeof patch.phone !== 'string' || !/^[0-9 +()-]{3,30}$/.test(patch.phone))) {
    return badRequest(res, 'phone must contain only digits, spaces and + ( ) -');
  }
  Object.assign(u, _.pick(patch, ALLOWED));
  return res.json(profileView(u));
});

// ---------------- S4: admin (BFLA) ----------------
router.get('/admin/users', requireAuth, requireRoleSecure('admin'), (req, res) => {
  const users = SECURE ? state.users.filter((u) => u.tenantId === req.user.tenantId) : state.users;
  res.json({ items: users.map(userSummary), total: users.length });
});

router.delete('/admin/users/:id', requireAuth, requireRoleSecure('admin'), (req, res) => {
  const idx = state.users.findIndex((u) => u.id === Number(req.params.id));
  if (idx < 0) return notFound(res);
  const target = state.users[idx];
  if (SECURE) {
    if (target.tenantId !== req.user.tenantId) return notFound(res);
    if (target.id === req.user.id) return badRequest(res, 'Admins cannot delete their own account');
  }
  state.users.splice(idx, 1);
  return res.json({ deleted: target.id });
});

router.post('/admin/export', requireAuth, requireRoleSecure('admin'), (req, res) => {
  const users = SECURE ? state.users.filter((u) => u.tenantId === req.user.tenantId) : state.users;
  const csv = ['id,email,role,tenantId,displayName']
    .concat(users.map((u) => [u.id, u.email, u.role, u.tenantId, `"${String(u.displayName).replace(/"/g, '""')}"`].join(',')))
    .join('\n');
  res.set('Content-Disposition', 'attachment; filename="users-export.csv"');
  res.type('text/csv').send(`${csv}\n`);
});

// ---------------- S7: user details (over-fetching) ----------------
router.get('/users/:id', requireAuth, (req, res) => {
  const u = store.findUser(req.params.id);
  if (!u) return notFound(res);
  if (!SECURE) return res.json(u); // VULNERABLE: full record incl. passwordHash, cnp, apiKey – any tenant
  if (u.tenantId !== req.user.tenantId) return notFound(res);
  return res.json({ id: u.id, displayName: u.displayName, role: u.role });
});

// ---------------- S5: SQL injection (transactions) ----------------
const TX_COLUMNS = 'id, tenantId, createdAt, description, counterparty, amount, currency, status';
const SORT_ALLOWLIST = ['id', 'createdAt', 'amount', 'status', 'counterparty'];
const STATUS_ENUM = ['completed', 'pending', 'failed'];

router.get('/transactions', requireAuth, (req, res) => {
  const q = req.query;
  const search = q.search === undefined ? '' : q.search;
  const status = q.status === undefined ? '' : q.status;
  const sort = q.sort === undefined ? 'createdAt' : q.sort;
  const order = q.order === undefined ? 'desc' : q.order;
  const page = q.page === undefined ? '1' : q.page;
  const limit = q.limit === undefined ? '10' : q.limit;
  const tenant = req.user.tenantId;

  if (!SECURE) {
    // VULNERABLE: every parameter is concatenated into the SQL text
    let where = `WHERE tenantId='${tenant}' AND description LIKE '%${search}%'`;
    if (status !== '') where += ` AND status='${status}'`;
    const offset = (Number(page) - 1) * Number(limit);
    const sql = `SELECT ${TX_COLUMNS} FROM transactions ${where} ORDER BY ${sort} ${order} LIMIT ${limit} OFFSET ${Number.isNaN(offset) ? page : offset}`;
    try {
      const total = db.all(`SELECT COUNT(*) AS n FROM transactions ${where}`)[0].n;
      const items = db.all(sql);
      return res.json({ items, page: Number(page), limit: Number(limit), total });
    } catch (e) {
      return res.status(500).json({ error: 'internal_error', message: `SQLITE_ERROR: ${e.message}`, sql, stack: e.stack });
    }
  }

  // SECURE: type validation, allowlists, bound parameters
  if ([search, status, sort, order, page, limit].some((v) => typeof v !== 'string')) return badRequest(res, 'Query parameters must not be repeated');
  if (search.length > 100) return badRequest(res, 'search must be at most 100 characters');
  if (status !== '' && !STATUS_ENUM.includes(status)) return badRequest(res, 'Invalid status');
  if (!SORT_ALLOWLIST.includes(sort)) return badRequest(res, 'Invalid sort column');
  if (!['asc', 'desc'].includes(String(order).toLowerCase())) return badRequest(res, 'Invalid sort order');
  if (!/^\d{1,3}$/.test(limit) || Number(limit) < 1 || Number(limit) > 100) return badRequest(res, 'limit must be an integer 1-100');
  if (!/^\d{1,6}$/.test(page) || Number(page) < 1) return badRequest(res, 'page must be a positive integer');
  const params = [tenant, `%${search}%`];
  let where = 'WHERE tenantId = ? AND description LIKE ?';
  if (status !== '') { where += ' AND status = ?'; params.push(status); }
  const total = db.all(`SELECT COUNT(*) AS n FROM transactions ${where}`, params)[0].n;
  const items = db.all(
    `SELECT ${TX_COLUMNS} FROM transactions ${where} ORDER BY ${sort} ${order.toLowerCase() === 'asc' ? 'ASC' : 'DESC'} LIMIT ? OFFSET ?`,
    params.concat([Number(limit), (Number(page) - 1) * Number(limit)]),
  );
  return res.json({ items, page: Number(page), limit: Number(limit), total });
});

// ---------------- S5: NoSQL operator injection (customers) ----------------
const CustomerSearch = z.object({ email: z.string().min(1).max(254) });

router.post('/customers/search', requireAuth, (req, res) => {
  const b = body(req);
  if (!SECURE) {
    try {
      const items = minimongo.find(state.customers, b); // VULNERABLE: client object used as the query (and no tenant filter)
      return res.json({ items, total: items.length });
    } catch (e) {
      return res.status(500).json({ error: 'internal_error', message: e.message, stack: e.stack });
    }
  }
  const parsed = CustomerSearch.safeParse(b);
  if (!parsed.success) return badRequest(res, 'email must be a string');
  const email = parsed.data.email.toLowerCase();
  const items = state.customers.filter((c) => c.tenantId === req.user.tenantId && c.email.toLowerCase() === email);
  return res.json({ items, total: items.length });
});

// ---------------- S5: OS command injection (exports, SIMULATED shell) ----------------
router.post('/exports', requireAuth, async (req, res) => {
  const b = body(req);
  const format = b.format === undefined ? 'csv' : b.format;
  const filename = b.filename === undefined ? 'report' : b.filename;
  const rows = state.transactions.filter((t) => t.tenantId === req.user.tenantId).length;
  if (!SECURE) {
    const command = `convert --format ${format} --out /exports/${filename}.${format}`;
    const r = await shell.run(command, { rows });
    return res.json({ status: 'ok', command, output: r.output, exitCode: r.exitCode });
  }
  if (typeof format !== 'string' || !['csv', 'xlsx', 'pdf'].includes(format)) return badRequest(res, 'Invalid format');
  if (typeof filename !== 'string' || !/^[A-Za-z0-9_-]{1,40}$/.test(filename)) return badRequest(res, 'Invalid filename');
  return res.json({ status: 'ok', file: `/exports/${filename}.${format}`, rows, generatedAt: new Date().toISOString() });
});

// ---------------- S6: avatar upload ----------------
const uploadVuln = multer({ storage: multer.memoryStorage(), preservePath: true }); // no size limit, keeps client path
const uploadSecure = multer({ storage: multer.memoryStorage(), limits: { fileSize: 1024 * 1024, files: 1 } });
const MAGIC = [
  { mime: 'image/png', ext: 'png', bytes: [0x89, 0x50, 0x4e, 0x47] },
  { mime: 'image/jpeg', ext: 'jpg', bytes: [0xff, 0xd8, 0xff] },
  { mime: 'image/gif', ext: 'gif', bytes: [0x47, 0x49, 0x46, 0x38] },
];
const sniff = (buf) => MAGIC.find((m) => m.bytes.every((b, i) => buf[i] === b));

function insideDataDir(p) {
  const rel = path.relative(config.DATA_DIR, p);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

router.post('/upload/avatar', requireAuth, (req, res, next) => {
  const mw = (SECURE ? uploadSecure : uploadVuln).single('file');
  mw(req, res, (err) => {
    try {
      // no-JS fallback of the avatar form (multipart without X-CSRF-Token): the csrf_token field is only known now
      if (!err && req.csrfPending && !csrf.valid(req)) return csrf.reject(res);
      return handleUpload(err, req, res, next);
    } catch (e) {
      next(e);
    }
  });
});

function handleUpload(err, req, res, next) {
  {
    if (err) {
      if (err.code === 'LIMIT_FILE_SIZE') return sendError(res, 413, 'payload_too_large', 'File exceeds 1 MB');
      if (err instanceof multer.MulterError) return badRequest(res, `Upload error: ${err.code}`);
      return next(err);
    }
    const f = req.file;
    if (!f) return badRequest(res, 'multipart field "file" is required');
    fs.mkdirSync(config.UPLOAD_DIR, { recursive: true });
    if (!SECURE) {
      // VULNERABLE: trusts the client filename, extension and Content-Type
      const target = path.resolve(config.UPLOAD_DIR, f.originalname);
      if (!insideDataDir(target)) {
        return res.status(400).json({
          error: 'bad_request',
          message: 'Upload rejected',
          resolvedPath: target,
          labGuard: 'blocked path outside lab/data',
        });
      }
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, f.buffer);
      const storedAs = path.relative(config.LAB_DIR, target).split(path.sep).join('/');
      state.uploads.push({ userId: req.user.id, storedName: path.basename(target), mime: f.mimetype, size: f.size });
      return res.status(201).json({
        storedAs,
        resolvedPath: target,
        url: storedAs.startsWith('data/uploads/') ? `/uploads/${encodeURIComponent(path.basename(target))}` : null,
        contentType: f.mimetype,
        size: f.size,
      });
    }
    const kind = sniff(f.buffer);
    if (!kind) return sendError(res, 415, 'unsupported_media_type', 'Only PNG, JPEG or GIF images are allowed');
    const storedName = `${crypto.randomUUID()}.${kind.ext}`;
    const target = path.join(config.UPLOAD_DIR, storedName);
    fs.writeFileSync(target, f.buffer);
    state.uploads.push({ userId: req.user.id, storedName, mime: kind.mime, size: f.size });
    return res.status(201).json({
      storedAs: `data/uploads/${storedName}`,
      url: `/uploads/${storedName}`,
      contentType: kind.mime,
      size: f.size,
    });
  }
}

// ---------------- S6: transfers (read side of the CSRF demo) ----------------
router.get('/transfers', requireAuth, (req, res) => {
  const items = state.transfers.filter((t) => t.userId === req.user.id);
  res.json({ items, total: items.length });
});

module.exports = router;
