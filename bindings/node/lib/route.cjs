/// <reference lib="es2024.string" />
// @ts-check
'use strict';

const { PhantomError } = require('./errors.cjs');
const { policyFields } = require('./validation.cjs');

/** @typedef {import('../index.js').Route} Route */

const maximumOverrideBytes = 64 * 1024;
const routeFields = ['route', 'proxy', 'proxyUsername', 'proxyPassword', 'proxyUserId'];

/** @param {unknown} value @returns {Route | undefined} */
function routeOverride(value) {
  if (value === undefined) return undefined;

  const limitError = () => new PhantomError('InputLimit', 'route input exceeds its limit');
  return parseRoute(value, maximumOverrideBytes, limitError).route;
}

/** @param {unknown} value @param {number} remainingBytes @param {() => PhantomError} limitError
 * @returns {{ route: Route, remainingBytes: number }} */
function parseRoute(value, remainingBytes, limitError) {
  const route = policyFields(value, routeFields);
  const { proxy, proxyUsername, proxyPassword, proxyUserId } = route;
  const hasUsername = proxyUsername !== undefined;
  const hasPassword = proxyPassword !== undefined;

  // Reject non-string IDs before route validation. String IDs count toward the byte limit before SOCKS4 validation.
  if (proxyUserId !== undefined && typeof proxyUserId !== 'string') socks4UserId(proxyUserId);
  if (route.route === 'direct') {
    if (proxy !== undefined || hasUsername || hasPassword || proxyUserId !== undefined) {
      throw new PhantomError('InvalidArgument', 'a direct receiving route cannot include a proxy');
    }
  } else if (route.route !== 'proxy' || typeof proxy !== 'string'
    || (hasUsername && typeof proxyUsername !== 'string')
    || (hasPassword && typeof proxyPassword !== 'string') || hasUsername !== hasPassword) {
    throw new PhantomError('InvalidArgument', 'receiving proxy routes require a URI and paired string credentials');
  }

  for (const text of [proxy, proxyUsername, proxyPassword, proxyUserId]) {
    if (text === undefined) continue;
    if (typeof text !== 'string' || !text.isWellFormed()) {
      throw new PhantomError('InvalidArgument', 'receiving route fields must be UTF-8 strings');
    }
    if (text.length > remainingBytes) throw limitError();
    remainingBytes -= Buffer.byteLength(text);
    if (remainingBytes < 0) throw limitError();
  }
  if (proxyUserId !== undefined) socks4UserId(proxyUserId);

  return { route, remainingBytes };
}

/** @param {unknown} value */
function socks4UserId(value) {
  if (typeof value !== 'string' || value.length > 255 || !value.isWellFormed()
    || value.includes('\0') || Buffer.byteLength(value) > 255) {
    throw new PhantomError('InvalidProxy', 'proxyUserId must be at most 255 UTF-8 bytes without NUL');
  }
  return value;
}

module.exports = { routeOverride, parseRoute, socks4UserId };
