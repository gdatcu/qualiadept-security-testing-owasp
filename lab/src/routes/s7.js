'use strict';
// S7 – business logic (orders state machine), race conditions (wallet / coupons), SSRF (webhooks / link preview)
const express = require('express');
const { SECURE } = require('../config');
const store = require('../store');
const ssrf = require('../ssrf');
const { requireAuth, requireRole } = require('../auth');
const { badRequest, notFound, forbidden, sendError, sleep, body } = require('../util');

const router = express.Router();
const { state } = store;
const BANK_DELAY_MS = 150; // simulated call to the payment provider between "check" and "act"

const round2 = (n) => Math.round(n * 100) / 100;

// ---------------- orders ----------------
router.post('/orders', requireAuth, (req, res) => {
  const b = body(req);
  if (!Array.isArray(b.items) || b.items.length === 0) return badRequest(res, 'items must be a non-empty array');
  const items = [];
  for (const it of b.items) {
    const product = state.catalog.find((p) => p.sku === (it && it.sku));
    if (!product) return badRequest(res, `Unknown sku: ${it && it.sku}`);
    if (!SECURE) {
      // VULNERABLE: client-supplied price and quantity are trusted (0, negative, fractional…)
      const quantity = Number(it.quantity === undefined ? 1 : it.quantity);
      const unitPrice = it.unitPrice === undefined ? product.unitPrice : Number(it.unitPrice);
      items.push({ sku: product.sku, quantity, unitPrice });
    } else {
      if (!Number.isInteger(it.quantity) || it.quantity < 1 || it.quantity > 100) {
        return badRequest(res, 'quantity must be an integer between 1 and 100');
      }
      items.push({ sku: product.sku, quantity: it.quantity, unitPrice: product.unitPrice }); // price from the catalog
    }
  }
  const computed = round2(items.reduce((s, it) => s + it.quantity * it.unitPrice, 0));
  const total = !SECURE && b.total !== undefined ? Number(b.total) : computed;
  const order = {
    id: state.nextIds.order++,
    tenantId: req.user.tenantId,
    userId: req.user.id,
    status: 'draft',
    items,
    total,
    currency: 'EUR',
    createdAt: new Date().toISOString(),
  };
  state.orders.push(order);
  return res.status(201).json(order);
});

function loadOwnOrder(req, res) {
  if (!/^\d{1,10}$/.test(req.params.id)) { badRequest(res, 'Invalid order id'); return null; }
  const order = state.orders.find((o) => o.id === Number(req.params.id));
  if (!order || (SECURE && order.tenantId !== req.user.tenantId)) { notFound(res); return null; }
  return order;
}

const invalidState = (res, action, order) => sendError(res, 409, 'invalid_state', `Cannot ${action} an order in state ${order.status}`);

router.post('/orders/:id/submit', requireAuth, (req, res) => {
  const order = loadOwnOrder(req, res);
  if (!order) return undefined;
  if (SECURE && order.userId !== req.user.id) return forbidden(res);
  if (order.status !== 'draft') return invalidState(res, 'submit', order);
  order.status = 'submitted';
  return res.json(order);
});

router.post('/orders/:id/approve', requireAuth, requireRole('admin'), (req, res) => {
  const order = loadOwnOrder(req, res);
  if (!order) return undefined;
  if (order.status !== 'submitted') return invalidState(res, 'approve', order);
  order.status = 'approved';
  order.approvedBy = req.user.id;
  return res.json(order);
});

router.post('/orders/:id/pay', requireAuth, (req, res) => {
  const order = loadOwnOrder(req, res);
  if (!order) return undefined;
  if (SECURE) {
    if (order.userId !== req.user.id) return forbidden(res);
    if (order.status !== 'approved') return invalidState(res, 'pay', order);
  } else if (order.status === 'paid') {
    return invalidState(res, 'pay', order); // VULNERABLE: draft / submitted can be paid (approval skipped)
  }
  order.status = 'paid';
  order.paidAt = new Date().toISOString();
  return res.json({ ...order, charged: order.total });
});

// ---------------- wallet & coupons (TOCTOU) ----------------
function wallet(userId) {
  if (!state.wallets.has(userId)) state.wallets.set(userId, { balance: 0, currency: 'EUR' });
  return state.wallets.get(userId);
}

router.get('/wallet', requireAuth, (req, res) => {
  const w = wallet(req.user.id);
  res.json({ balance: w.balance, currency: w.currency });
});

router.post('/wallet/withdraw', requireAuth, async (req, res) => {
  const amount = body(req).amount;
  const w = wallet(req.user.id);
  if (!SECURE) {
    const value = Number(amount);
    if (Number.isNaN(value)) return badRequest(res, 'amount must be a number');
    const balance = w.balance; // 1. check …
    if (value > balance) return sendError(res, 409, 'insufficient_funds', 'Insufficient funds');
    await sleep(BANK_DELAY_MS); // … simulated bank call – other requests run here …
    w.balance = round2(w.balance - value); // 2. … then act (the check is stale)
    return res.json({ status: 'ok', withdrawn: value, balance: w.balance });
  }
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0 || amount > 10000 || round2(amount) !== amount) {
    return badRequest(res, 'amount must be a positive number with at most 2 decimals (max 10000)');
  }
  const idemKey = req.get('Idempotency-Key');
  const cacheKey = idemKey ? `${req.user.id}:${idemKey}` : null;
  if (cacheKey && state.idempotency.has(cacheKey)) {
    const cached = state.idempotency.get(cacheKey);
    res.set('Idempotent-Replayed', 'true');
    return res.status(cached.status).json(cached.body);
  }
  // atomic check-and-decrement: no await between the check and the write
  let status;
  let payload;
  if (amount > w.balance) {
    status = 409;
    payload = { error: 'insufficient_funds', message: 'Insufficient funds' };
  } else {
    w.balance = round2(w.balance - amount);
    status = 200;
    payload = { status: 'ok', withdrawn: amount, balance: w.balance };
  }
  if (cacheKey) state.idempotency.set(cacheKey, { status, body: payload });
  await sleep(BANK_DELAY_MS); // the bank call happens AFTER the balance was reserved
  return res.status(status).json(payload);
});

router.post('/coupons/redeem', requireAuth, async (req, res) => {
  const code = String(body(req).code || '').toUpperCase();
  const coupon = state.coupons.find((c) => c.code === code);
  if (!coupon) return notFound(res);
  if (new Date(`${coupon.expiresAt}T23:59:59Z`) < new Date()) return badRequest(res, 'Coupon expired');
  const key = `${req.user.id}:${coupon.code}`;
  const w = wallet(req.user.id);
  if (!SECURE) {
    if (state.redemptions.has(key)) return sendError(res, 409, 'already_redeemed', 'Coupon already redeemed'); // check …
    await sleep(BANK_DELAY_MS);
    state.redemptions.add(key); // … act
    w.balance = round2(w.balance + coupon.credit);
    return res.json({ message: 'Coupon applied', credit: coupon.credit, balance: w.balance });
  }
  if (state.redemptions.has(key)) return sendError(res, 409, 'already_redeemed', 'Coupon already redeemed');
  state.redemptions.add(key); // reserve first (atomic in a single-threaded event loop)
  w.balance = round2(w.balance + coupon.credit);
  const balance = w.balance;
  await sleep(BANK_DELAY_MS);
  return res.json({ message: 'Coupon applied', credit: coupon.credit, balance });
});

// ---------------- SSRF ----------------
async function previewHandler(rawUrl, res) {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > 2048) return badRequest(res, 'url is required');
  try {
    if (!SECURE) {
      let r;
      try {
        r = await ssrf.fetchVulnerable(rawUrl);
      } catch (e) {
        if (e instanceof TypeError && /Invalid URL/i.test(String(e.message))) return badRequest(res, 'Invalid URL');
        return sendError(res, 502, 'upstream_error', e.message);
      }
      return res.json(ssrf.summarize(rawUrl, r));
    }
    const r = await ssrf.fetchSecure(rawUrl);
    if (!r) return sendError(res, 400, 'ssrf_blocked', 'Destination not allowed');
    return res.json(ssrf.summarize(rawUrl, r));
  } catch (e) {
    return sendError(res, 502, 'upstream_error', SECURE ? 'Upstream request failed' : e.message);
  }
}

router.get('/link-preview', requireAuth, (req, res) => previewHandler(req.query.url, res));
router.post('/webhooks/test', requireAuth, requireRole('admin'), (req, res) => previewHandler(body(req).url, res));

module.exports = router;
