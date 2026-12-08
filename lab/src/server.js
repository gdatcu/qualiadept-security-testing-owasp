'use strict';
const config = require('./config');
const db = require('./db');
const store = require('./store');

async function main() {
  await db.init();
  store.reset();
  const { createApp } = require('./app');
  const app = createApp();
  const server = app.listen(config.PORT, config.HOST, () => {
    config.runtime.listenPort = server.address().port;
    const shown = config.HOST === '0.0.0.0' || config.HOST === '::' ? 'localhost' : config.HOST;
    console.log(`FinPulse ${config.VERSION} listening on http://${shown}:${config.runtime.listenPort} (bind ${config.HOST}) – mode: ${config.MODE.toUpperCase()}`);
    if (config.MODE === 'vulnerable') console.log('WARNING: deliberately vulnerable – run only on localhost / in an isolated lab.');
  });
  const stop = () => server.close(() => process.exit(0));
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

main().catch((e) => {
  console.error('FinPulse failed to start:', e);
  process.exit(1);
});
