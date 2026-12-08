'use strict';
// SIMULATED shell for the S5 OS-command-injection demo.
// SAFETY: this module never spawns processes – it only interprets a tiny, fake command language in memory.
// It understands ; && || | & # and command substitution $( ) / ` ` so injection payloads behave realistically.
const { sleep } = require('./util');

const FAKE_FILES = {
  '/etc/passwd': [
    'root:x:0:0:root:/root:/bin/bash',
    'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
    'finpulse:x:1000:1000:FinPulse Lab:/app:/bin/sh',
  ].join('\n'),
  '.env': 'DB_PASSWORD=fp_dev_P@ss_2026\nJWT_SECRET=secret\nSTRIPE_KEY=sk_test_FAKE_51FinPulseLabOnly',
  'package.json': '{ "name": "finpulse-lab", "version": "1.0.0" }',
  'app.js': '// FinPulse lab – simulated file content',
};
const FAKE_ENV = 'PATH=/usr/local/bin:/usr/bin:/bin\nHOME=/app\nNODE_ENV=production\nJWT_SECRET=secret';

function tokenize(cmd) {
  // split a simple command into argv, honouring single/double quotes
  const argv = [];
  let cur = '';
  let quote = null;
  let has = false;
  for (const ch of cmd) {
    if (quote) {
      if (ch === quote) quote = null; else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch; has = true;
    } else if (/\s/.test(ch)) {
      if (has || cur) { argv.push(cur); cur = ''; has = false; }
    } else {
      cur += ch; has = true;
    }
  }
  if (has || cur) argv.push(cur);
  return argv;
}

// Split a command line into [{ text, op }] where op is the operator FOLLOWING the segment.
// Operators and comments inside $( … ) or ` … ` are left alone (they belong to the substitution).
function splitOperators(line) {
  const parts = [];
  let cur = '';
  let quote = null;
  let depth = 0; // nesting of $( … )
  let backtick = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    const next = line[i + 1];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue; }
    if (ch === '$' && next === '(') { depth += 1; cur += '$('; i += 1; continue; }
    if (ch === ')' && depth > 0) { depth -= 1; cur += ch; continue; }
    if (ch === '`') { backtick = !backtick; cur += ch; continue; }
    if (depth > 0 || backtick) { cur += ch; continue; }
    if (ch === '#' && (cur === '' || /\s$/.test(cur))) break; // comment until end of line
    if (ch === '&' && next === '&') { parts.push({ text: cur, op: '&&' }); cur = ''; i += 1; continue; }
    if (ch === '|' && next === '|') { parts.push({ text: cur, op: '||' }); cur = ''; i += 1; continue; }
    if (ch === '|') { parts.push({ text: cur, op: '|' }); cur = ''; continue; }
    if (ch === ';' || ch === '\n' || ch === '&') { parts.push({ text: cur, op: ';' }); cur = ''; continue; }
    cur += ch;
  }
  parts.push({ text: cur, op: null });
  return parts.filter((p, idx) => p.text.trim() !== '' || idx === 0);
}

async function runSimple(argv, stdin, ctx) {
  const [name, ...args] = argv;
  const ok = (out) => ({ out, code: 0 });
  switch (name) {
    case undefined: return ok('');
    case 'convert': {
      let fmt = 'csv';
      let out = '/exports/out';
      const extra = [];
      for (let k = 0; k < args.length; k += 1) {
        if (args[k] === '--format') { fmt = args[k + 1]; k += 1; } else if (args[k] === '--out') { out = args[k + 1]; k += 1; } else extra.push(args[k]);
      }
      const lines = [`convert: exported ${ctx.rows} transactions to ${out} (format=${fmt})`];
      if (extra.length) lines.push(`convert: warning: ignoring unexpected argument(s): ${extra.join(' ')}`);
      return ok(lines.join('\n'));
    }
    case 'id': return ok('uid=1000(finpulse) gid=1000(finpulse) groups=1000(finpulse)');
    case 'whoami': return ok('finpulse');
    case 'hostname': return ok('finpulse-lab');
    case 'pwd': return ok('/app/lab');
    case 'uname': return ok(args.includes('-a') ? 'Linux finpulse-lab 6.8.0-lab #1 SMP x86_64 GNU/Linux' : 'Linux');
    case 'ls': return ok(args.some((a) => a.startsWith('-l'))
      ? '-rw-r--r-- 1 finpulse finpulse  2048 Dec  8 09:00 app.js\n-rw-r--r-- 1 finpulse finpulse   812 Dec  8 09:00 package.json\ndrwxr-xr-x 2 finpulse finpulse  4096 Dec  8 09:00 data\n-rw------- 1 finpulse finpulse   120 Dec  8 09:00 .env'
      : 'app.js  package.json  data  .env');
    case 'cat': {
      if (!args.length) return ok(stdin);
      const outs = [];
      for (const f of args) {
        const key = Object.prototype.hasOwnProperty.call(FAKE_FILES, f) ? f : f.replace(/^\.\//, '');
        if (Object.prototype.hasOwnProperty.call(FAKE_FILES, key)) outs.push(FAKE_FILES[key]);
        else return { out: outs.concat(`cat: ${f}: No such file or directory`).join('\n'), code: 1 };
      }
      return ok(outs.join('\n'));
    }
    case 'echo': return ok(args.join(' '));
    case 'env': case 'printenv': return ok(FAKE_ENV);
    case 'sleep': {
      const n = Math.max(0, Number(args[0]) || 0);
      ctx.sleptSeconds += n;
      await sleep(Math.min(n, 2) * 1000); // simulated – never more than 2 s of real delay
      return ok('');
    }
    case 'head': {
      let n = 10;
      const i = args.indexOf('-n');
      if (i >= 0) n = Number(args[i + 1]) || 10;
      else if (args[0] && /^-\d+$/.test(args[0])) n = Number(args[0].slice(1));
      return ok(String(stdin).split('\n').slice(0, n).join('\n'));
    }
    case 'grep': {
      const pattern = args.filter((a) => !a.startsWith('-'))[0] || '';
      return ok(String(stdin).split('\n').filter((l) => l.includes(pattern)).join('\n'));
    }
    case 'wc': return ok(String(stdin === '' ? 0 : String(stdin).split('\n').length));
    case 'true': return ok('');
    case 'false': return { out: '', code: 1 };
    case 'curl': case 'wget': return { out: `${name}: (6) Could not resolve host – outbound network is disabled in the FinPulse lab`, code: 6 };
    case 'nc': case 'ncat': case 'bash': case 'sh': case 'python': case 'python3': case 'node': case 'perl':
      return { out: `${name}: blocked in the FinPulse simulated shell (lab safety)`, code: 126 };
    case 'rm': case 'mv': case 'chmod': case 'dd': case 'mkfs':
      return { out: `${name}: Read-only file system (FinPulse lab – simulated)`, code: 1 };
    default:
      return { out: `sh: 1: ${name}: not found`, code: 127 };
  }
}

async function expandSubstitutions(line, ctx, depth) {
  let result = line;
  for (let guard = 0; guard < 10; guard += 1) {
    const m = /\$\(([^()]*)\)/.exec(result) || /`([^`]*)`/.exec(result);
    if (!m) break;
    const inner = await run(m[1], ctx, depth + 1);
    result = result.slice(0, m.index) + inner.output.replace(/\n+$/, '').replace(/\n/g, ' ') + result.slice(m.index + m[0].length);
  }
  return result;
}

async function run(commandLine, ctx = { rows: 0, sleptSeconds: 0 }, depth = 0) {
  if (depth > 3) return { output: '', exitCode: 1 };
  if (ctx.sleptSeconds === undefined) ctx.sleptSeconds = 0;
  const parts = splitOperators(String(commandLine)); // 1. parse operators/comments on the ORIGINAL text
  const outputs = [];
  let lastCode = 0;
  let prevOp = null;
  let i = 0;
  while (i < parts.length) {
    // collect one pipeline
    const pipeline = [parts[i]];
    while (pipeline[pipeline.length - 1].op === '|' && i + 1 < parts.length) {
      i += 1;
      pipeline.push(parts[i]);
    }
    const skip = (prevOp === '&&' && lastCode !== 0) || (prevOp === '||' && lastCode === 0);
    if (!skip) {
      let stdin = '';
      let code = 0;
      for (const seg of pipeline) {
        const expanded = await expandSubstitutions(seg.text, ctx, depth); // 2. then expand $( ) / ` `
        const r = await runSimple(tokenize(expanded), stdin, ctx); // 3. then split into words
        stdin = r.out;
        code = r.code;
      }
      if (stdin !== '') outputs.push(stdin);
      lastCode = code;
    }
    prevOp = pipeline[pipeline.length - 1].op;
    i += 1;
  }
  return { output: outputs.join('\n'), exitCode: lastCode, sleptSeconds: ctx.sleptSeconds };
}

module.exports = { run, tokenize, splitOperators };
