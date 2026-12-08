'use strict';
// Minimal allowlist HTML sanitiser (DOMPurify-equivalent for the lab's rich-text comments, secure mode).
// Allowed: b i em strong p br ul ol li, a[href] with http/https only. Everything else is HTML-encoded.
const { escapeHtml } = require('./util');

const ALLOWED = new Set(['b', 'i', 'em', 'strong', 'p', 'br', 'ul', 'ol', 'li', 'a']);
const TAG_RE = /<(\/?)([a-zA-Z][a-zA-Z0-9]*)((?:[^<>"']|"[^"]*"|'[^']*')*)>/g;

function sanitize(input) {
  const html = String(input == null ? '' : input);
  let out = '';
  let last = 0;
  let m;
  TAG_RE.lastIndex = 0;
  while ((m = TAG_RE.exec(html)) !== null) {
    out += escapeHtml(html.slice(last, m.index));
    last = m.index + m[0].length;
    const closing = m[1] === '/';
    const tag = m[2].toLowerCase();
    if (!ALLOWED.has(tag)) {
      out += escapeHtml(m[0]);
      continue;
    }
    if (closing) { out += `</${tag}>`; continue; }
    if (tag === 'a') {
      const hm = /\shref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i.exec(m[3]);
      const href = hm ? (hm[1] ?? hm[2] ?? hm[3] ?? '') : '';
      out += /^https?:\/\//i.test(href.trim())
        ? `<a href="${escapeHtml(href.trim())}" rel="noopener noreferrer nofollow">`
        : '<a rel="noopener noreferrer nofollow">';
      continue;
    }
    out += `<${tag}>`;
  }
  out += escapeHtml(html.slice(last));
  return out;
}

module.exports = { sanitize };
