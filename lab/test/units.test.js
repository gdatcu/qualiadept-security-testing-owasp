'use strict';
// Fast unit tests for the pure lab modules (run with: npm run test:unit). No server needed.
const test = require('node:test');
const assert = require('node:assert/strict');
const shell = require('../src/shell');
const { sanitize } = require('../src/sanitize');
const minimongo = require('../src/minimongo');
const ssrf = require('../src/ssrf');

const run = (filename) => shell.run(`convert --format csv --out /exports/${filename}.csv`, { rows: 20 });

test('simulated shell: legitimate export', async () => {
  const r = await run('report');
  assert.equal(r.exitCode, 0);
  assert.match(r.output, /exported 20 transactions to \/exports\/report\.csv/);
});

test('simulated shell: ; id #', async () => {
  const r = await run('report; id #');
  assert.match(r.output, /uid=1000\(finpulse\)/);
});

test('simulated shell: && whoami #, $(id), backticks, pipe', async () => {
  assert.match((await run('report && whoami #')).output, /finpulse$/m);
  assert.match((await run('report$(id)')).output, /reportuid=1000/);
  assert.match((await run('report`uname -a`')).output, /finpulse-lab 6\.8\.0-lab #1 SMP/);
  assert.match((await run('report | cat /etc/passwd #')).output, /root:x:0:0/);
  assert.match((await run('x; cat .env #')).output, /JWT_SECRET=secret/);
  assert.match((await run('x; nope #')).output, /sh: 1: nope: not found/);
  assert.match((await run('x; false || echo fallback #')).output, /fallback/);
});

test('simulated shell: sleep is simulated (≤2 s real)', async () => {
  const t0 = Date.now();
  const r = await run('x; sleep 5 #');
  assert.ok(Date.now() - t0 < 3000);
  assert.equal(r.sleptSeconds, 5);
});

test('sanitizer keeps allowlisted tags and encodes the rest', () => {
  assert.equal(sanitize('pe <b>septembrie</b> – OK.'), 'pe <b>septembrie</b> – OK.');
  const out = sanitize('<img src=x onerror="window.__xss=1"><b>ok</b><a href="javascript:alert(1)">x</a><a href=https://ok.ro>y</a><script>alert(1)</script>');
  assert.ok(!out.includes('<img'));
  assert.ok(!out.includes('<script'));
  assert.ok(!out.includes('javascript:'));
  assert.ok(out.includes('<b>ok</b>'));
  assert.ok(out.includes('<a href="https://ok.ro" rel="noopener noreferrer nofollow">y</a>'));
});

test('minimongo operators', () => {
  const c = [{ email: 'billing@a', t: 1 }, { email: 'ap@b', t: 2 }, { email: 'billing@c', t: 2 }];
  assert.equal(minimongo.find(c, { email: { $ne: null } }).length, 3);
  assert.equal(minimongo.find(c, { email: { $regex: '^b' } }).length, 2);
  assert.equal(minimongo.find(c, { email: 'ap@b' }).length, 1);
  assert.throws(() => minimongo.find(c, { $where: 'sleep(1)' }), /Unsupported operator/);
});

test('fake resolver + classification', () => {
  const cases = {
    'http://169.254.169.254/latest/': 'metadata',
    'http://2130706433/': 'loopback',
    'http://[::ffff:127.0.0.1]/': 'loopback',
    'http://[::1]/': 'loopback',
    'http://localtest.me/': 'loopback',
    'http://169.254.169.254.nip.io/': 'metadata',
    'http://10.0.0.5/': 'private',
    'http://0.0.0.0/': 'unspecified',
    'http://0x7f000001/': 'loopback',
    'https://example.com/': 'public',
  };
  for (const [url, kind] of Object.entries(cases)) {
    const ip = ssrf.resolveHost(new URL(url).hostname);
    assert.equal(ssrf.classify(ip), kind, url);
    assert.equal(ssrf.checkDestination(url).ok, kind === 'public', url);
  }
  assert.equal(ssrf.checkDestination('file:///etc/passwd').ok, false);
});
