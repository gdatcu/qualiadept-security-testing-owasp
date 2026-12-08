'use strict';
// Tiny Mongo-style matcher (subset of MongoDB query operators) used by POST /api/v1/customers/search.
// Supported: implicit equality, $eq $ne $gt $gte $lt $lte $in $nin $regex(+$options) $exists $or $and $nor $not.
// $where / $function / $expr are refused (no code evaluation in the lab).
class QueryError extends Error {}

function cmp(a, b) {
  if (a === b) return 0;
  return a > b ? 1 : -1;
}

function matchOperator(value, op, arg, ops) {
  switch (op) {
    case '$eq': return value === arg;
    case '$ne': return value !== arg && !(value === undefined && arg === null);
    case '$gt': return value != null && cmp(value, arg) > 0;
    case '$gte': return value != null && cmp(value, arg) >= 0;
    case '$lt': return value != null && cmp(value, arg) < 0;
    case '$lte': return value != null && cmp(value, arg) <= 0;
    case '$in': return Array.isArray(arg) && arg.includes(value);
    case '$nin': return Array.isArray(arg) && !arg.includes(value);
    case '$exists': return arg ? value !== undefined : value === undefined;
    case '$regex': {
      const flags = typeof ops.$options === 'string' ? ops.$options.replace(/[^imsu]/g, '') : '';
      let re;
      try { re = new RegExp(String(arg), flags); } catch (e) { throw new QueryError(`Invalid $regex: ${e.message}`); }
      return typeof value === 'string' && re.test(value);
    }
    case '$options': return true;
    case '$not': return !matchValue(value, arg);
    default: throw new QueryError(`Unsupported operator ${op}`);
  }
}

function matchValue(value, cond) {
  if (cond !== null && typeof cond === 'object' && !Array.isArray(cond) && Object.keys(cond).some((k) => k.startsWith('$'))) {
    return Object.keys(cond).every((op) => matchOperator(value, op, cond[op], cond));
  }
  if (cond instanceof RegExp) return typeof value === 'string' && cond.test(value);
  return value === cond || (cond === null && value === undefined);
}

function matches(doc, query) {
  if (query === null || typeof query !== 'object' || Array.isArray(query)) throw new QueryError('Query must be an object');
  return Object.keys(query).every((key) => {
    const cond = query[key];
    if (key === '$or') return Array.isArray(cond) && cond.some((q) => matches(doc, q));
    if (key === '$and') return Array.isArray(cond) && cond.every((q) => matches(doc, q));
    if (key === '$nor') return Array.isArray(cond) && !cond.some((q) => matches(doc, q));
    if (key === '$where' || key === '$function' || key === '$expr') throw new QueryError(`Unsupported operator ${key}`);
    if (key.startsWith('$')) throw new QueryError(`Unsupported operator ${key}`);
    return matchValue(doc[key], cond);
  });
}

function find(collection, query) {
  return collection.filter((doc) => matches(doc, query));
}

module.exports = { find, matches, QueryError };
