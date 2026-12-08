'use strict';
// FinPulse lab configuration – the ONLY switch between the two behaviours is FINPULSE_MODE.
const path = require('path');
const minimist = require('minimist');

const argv = minimist(process.argv.slice(2), { string: ['mode', 'port', 'host'] });
const rawMode = String(argv.mode || process.env.FINPULSE_MODE || 'vulnerable').toLowerCase();
const MODE = rawMode === 'secure' ? 'secure' : 'vulnerable';
const PORT = Number(argv.port || process.env.PORT || 3000);
// Bind address: loopback only by default (the vulnerable app must never be reachable from the network).
// Override with HOST=0.0.0.0 / --host only inside an isolated container (the Dockerfile does this; compose publishes on 127.0.0.1).
const HOST = String(argv.host || process.env.HOST || '127.0.0.1');

const LAB_DIR = path.resolve(__dirname, '..');
const DATA_DIR = path.join(LAB_DIR, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const LOG_DIR = path.join(LAB_DIR, 'logs');
const ACCESS_LOG = path.join(LOG_DIR, 'access.log');

module.exports = {
  APP: 'FinPulse',
  VERSION: '1.0.0',
  MODE,
  SECURE: MODE === 'secure',
  PORT,
  HOST,
  runtime: { listenPort: PORT },
  LAB_DIR,
  DATA_DIR,
  UPLOAD_DIR,
  LOG_DIR,
  ACCESS_LOG,
  // Lab helpers (/__lab/reset, /__lab/mailbox, /__lab/logs) answer only to localhost unless this is set (docker compose sets it).
  ALLOW_REMOTE_LAB: process.env.FINPULSE_ALLOW_REMOTE_LAB === '1',
  CORS_ALLOWLIST: ['http://localhost:3000', 'http://localhost:3001'],
};
