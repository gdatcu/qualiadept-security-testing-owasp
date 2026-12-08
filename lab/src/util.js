'use strict';
const config = require('./config');

function sendError(res, status, code, message, extra) {
  return res.status(status).json(Object.assign({ error: code, message }, extra || {}));
}
const unauthorized = (res, message) => sendError(res, 401, 'unauthorized', message || 'Authentication required');
const forbidden = (res) => sendError(res, 403, 'forbidden', 'Insufficient permissions');
const notFound = (res) => sendError(res, 404, 'not_found', 'Resource not found');
const badRequest = (res, message, extra) => sendError(res, 400, 'bad_request', message, extra);

function isLocalRequest(req) {
  const ip = (req.socket && req.socket.remoteAddress) || '';
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}
function labHelperAllowed(req) {
  return config.ALLOW_REMOTE_LAB || isLocalRequest(req);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const ROLE_RANK = { viewer: 1, analyst: 2, admin: 3 };
function hasRole(user, minRole) {
  return Boolean(user) && (ROLE_RANK[user.role] || 0) >= ROLE_RANK[minRole];
}

function body(req) {
  return req.body && typeof req.body === 'object' ? req.body : {};
}

module.exports = {
  sendError, unauthorized, forbidden, notFound, badRequest,
  isLocalRequest, labHelperAllowed, sleep, escapeHtml, hasRole, body, ROLE_RANK,
};
