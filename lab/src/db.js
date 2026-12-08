'use strict';
// SQL engine for S5 (transactions): sql.js = SQLite compiled to WebAssembly (no native build).
const initSqlJs = require('sql.js');

let SQL = null;
let db = null;

async function init() {
  if (!SQL) SQL = await initSqlJs();
}

function rebuild(transactions) {
  if (!SQL) throw new Error('db.init() must be awaited first');
  if (db) db.close();
  db = new SQL.Database();
  db.run(`CREATE TABLE transactions (
    id INTEGER PRIMARY KEY,
    tenantId TEXT NOT NULL,
    createdAt TEXT NOT NULL,
    description TEXT NOT NULL,
    counterparty TEXT NOT NULL,
    amount REAL NOT NULL,
    currency TEXT NOT NULL,
    status TEXT NOT NULL
  )`);
  const stmt = db.prepare('INSERT INTO transactions (id, tenantId, createdAt, description, counterparty, amount, currency, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
  for (const t of transactions) {
    stmt.run([t.id, t.tenantId, t.createdAt, t.description, t.counterparty, t.amount, t.currency, t.status]);
  }
  stmt.free();
}

// Runs ONE statement and returns rows as objects. params → bound parameters (secure mode).
function all(sql, params) {
  const stmt = db.prepare(sql);
  try {
    if (params && params.length) stmt.bind(params);
    const rows = [];
    while (stmt.step()) rows.push(stmt.getAsObject());
    return rows;
  } finally {
    stmt.free();
  }
}

module.exports = { init, rebuild, all };
