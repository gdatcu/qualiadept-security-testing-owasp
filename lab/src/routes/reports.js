'use strict';
// Reports (S4 BOLA, S2 stack traces) + comments (S6 stored XSS)
const express = require('express');
const { SECURE } = require('../config');
const store = require('../store');
const { requireAuth } = require('../auth');
const { sanitize } = require('../sanitize');
const { badRequest, notFound, forbidden, sendError, hasRole, body } = require('../util');

const router = express.Router();
const { state } = store;

router.use(requireAuth);

const reportView = (r) => ({ ...r, tenantName: store.tenantName(r.tenantId) });

// Same classification rule for the LIST and the DETAIL view (FP-SEC-408).
const canSeeClassification = (user, r) => r.classification !== 'confidential' || hasRole(user, 'analyst');

router.get('/', (req, res) => {
  // both modes: the list is scoped to the caller's tenant
  let items = state.reports.filter((r) => r.tenantId === req.user.tenantId);
  // SECURE: a viewer must not see confidential reports in the list either (title/period/amount leaked = FP-SEC-408).
  // VULNERABLE: the list ignores the classification (detail says 403, list shows the data).
  if (SECURE) items = items.filter((r) => canSeeClassification(req.user, r));
  items = items.map(reportView);
  res.json({ items, total: items.length });
});

// Returns { report } or { status } – the access-control decision lives here.
function getReport(rawId, user) {
  if (!SECURE) {
    if (!/^\d+$/.test(String(rawId))) {
      // VULNERABLE: the raw database-style error bubbles up to the client with its stack trace
      throw new Error(`invalid input syntax for type integer: "${rawId}"`);
    }
    const report = state.reports.find((r) => r.id === Number(rawId)); // no tenant check → BOLA
    return report ? { report } : { status: 404 };
  }
  if (!/^\d{1,10}$/.test(String(rawId))) return { status: 400 };
  const report = state.reports.find((r) => r.id === Number(rawId));
  if (!report || report.tenantId !== user.tenantId) return { status: 404 }; // do not confirm existence
  if (!canSeeClassification(user, report)) return { status: 403 };
  return { report };
}

function respondAccess(res, result) {
  if (result.status === 400) return badRequest(res, 'Invalid report id');
  if (result.status === 403) return forbidden(res);
  return notFound(res);
}

router.get('/:id', (req, res) => {
  const result = getReport(req.params.id, req.user);
  if (!result.report) return respondAccess(res, result);
  return res.json(reportView(result.report));
});

const commentView = (c) => {
  const author = store.findUser(c.authorId);
  return { ...c, authorName: author ? author.displayName : 'unknown', body: SECURE ? sanitize(c.body) : c.body };
};

router.get('/:id/comments', (req, res) => {
  const result = getReport(req.params.id, req.user);
  if (!result.report) return respondAccess(res, result);
  const items = state.comments.filter((c) => c.reportId === result.report.id).map(commentView);
  return res.json({ items, total: items.length });
});

router.post('/:id/comments', (req, res) => {
  const result = getReport(req.params.id, req.user);
  if (!result.report) return respondAccess(res, result);
  const text = body(req).body;
  if (typeof text !== 'string' || text.length < 1 || text.length > 2000) {
    return sendError(res, 400, 'bad_request', 'body must be a string of 1-2000 characters');
  }
  if (SECURE && req.user.role === 'viewer') return forbidden(res);
  const comment = {
    id: state.nextIds.comment++,
    reportId: result.report.id,
    authorId: req.user.id,
    body: text, // stored as typed; secure mode sanitises on OUTPUT (commentView), vulnerable mode returns it raw
    createdAt: new Date().toISOString(),
  };
  state.comments.push(comment);
  return res.status(201).json(commentView(comment));
});

module.exports = router;
module.exports.getReport = getReport;
