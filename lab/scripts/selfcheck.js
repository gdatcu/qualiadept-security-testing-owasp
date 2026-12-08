'use strict';
// Static self-check used in CI: every module loads and the lab never uses child_process.
const fs = require('fs');
const path = require('path');

const SRC = path.join(__dirname, '..', 'src');
let bad = 0;
function walk(dir) {
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    if (fs.statSync(p).isDirectory()) walk(p);
    else if (name.endsWith('.js')) {
      const text = fs.readFileSync(p, 'utf8');
      if (/require\(\s*['"](node:)?child_process['"]\s*\)|from\s+['"](node:)?child_process['"]/.test(text)) {
        console.error(`FORBIDDEN child_process in ${p}`);
        bad += 1;
      }
    }
  }
}
walk(SRC);
for (const m of ['config', 'util', 'csrf', 'shell', 'sanitize', 'minimongo', 'ssrf']) require(path.join(SRC, m));
console.log(bad ? 'selfcheck FAILED' : 'selfcheck OK – no child_process, modules load');
process.exit(bad ? 1 : 0);
