'use strict';
// In-memory data store, rebuilt from seed/seed.json at start-up and on every reset.
const fs = require('fs');
const path = require('path');
const _ = require('lodash');
const config = require('./config');
const passwords = require('./passwords');
const db = require('./db');

const SEED_PATH = path.join(config.LAB_DIR, 'seed', 'seed.json');
const state = {};
let seedHashCache = null; // password hashes of the seed users, computed once per process (Argon2id is slow on purpose)

function ensureDirs() {
  fs.mkdirSync(config.UPLOAD_DIR, { recursive: true });
  fs.mkdirSync(config.LOG_DIR, { recursive: true });
}

function clearUploads() {
  ensureDirs();
  // remove everything the lab wrote under lab/data (uploads + files "traversed" into lab/data), keep .gitkeep
  for (const dir of [config.UPLOAD_DIR, config.DATA_DIR]) {
    for (const name of fs.readdirSync(dir)) {
      if (name === '.gitkeep' || name === 'uploads') continue;
      const p = path.join(dir, name);
      try {
        fs.rmSync(p, { recursive: true, force: true });
      } catch (e) { /* ignore */ }
    }
  }
}

function reset() {
  ensureDirs();
  const seed = JSON.parse(fs.readFileSync(SEED_PATH, 'utf8'));
  if (!seedHashCache) {
    seedHashCache = {};
    for (const u of seed.users) seedHashCache[u.id] = passwords.hash(u.password);
  }
  state.version = seed.version;
  state.tenants = _.cloneDeep(seed.tenants);
  state.users = seed.users.map((u) => {
    const { password, ...rest } = u;
    return { ...rest, passwordHash: seedHashCache[u.id], tokenVersion: 0 };
  });
  state.reports = _.cloneDeep(seed.reports);
  state.comments = _.cloneDeep(seed.comments);
  state.invoices = _.cloneDeep(seed.invoices);
  state.catalog = _.cloneDeep(seed.catalog);
  state.orders = _.cloneDeep(seed.orders);
  state.transactions = _.cloneDeep(seed.transactions);
  state.customers = _.cloneDeep(seed.customers);
  state.coupons = _.cloneDeep(seed.coupons);
  state.wallets = new Map(seed.wallets.map((w) => [w.userId, { balance: w.balance, currency: w.currency }]));
  state.redemptions = new Set(); // `${userId}:${code}`
  state.transfers = [];
  state.uploads = [];
  state.revokedJti = new Set();
  state.loginFailures = new Map(); // `${email}|${ip}` -> [timestamps]
  state.resetTokens = new Map(); // sha256(token) -> { userId, expiresAt, used }
  state.mailbox = [];
  state.idempotency = new Map(); // `${userId}:${key}` -> { status, body }
  state.metrics = new Map();
  state.nextIds = {
    comment: Math.max(0, ...state.comments.map((c) => c.id)) + 1,
    order: Math.max(0, ...state.orders.map((o) => o.id)) + 1,
    transfer: 7001,
  };
  db.rebuild(state.transactions);
  clearUploads();
  try {
    fs.writeFileSync(config.ACCESS_LOG, '');
  } catch (e) { /* ignore */ }
  return state;
}

const findUser = (id) => state.users.find((u) => u.id === Number(id));
const findUserByEmail = (email) => state.users.find((u) => u.email.toLowerCase() === String(email).toLowerCase());
const tenantName = (tid) => (state.tenants.find((t) => t.id === tid) || {}).name;

module.exports = { state, reset, findUser, findUserByEmail, tenantName, clearUploads };
