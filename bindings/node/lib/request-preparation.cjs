// @ts-check
'use strict';

const { types } = require('node:util');

const { PhantomError, caused } = require('./errors.cjs');
const { encodedBody } = require('./prepared-body.cjs');
const { headerHooks } = require('./callback-pump.cjs');
const { requestHooks } = require('./request-hooks.cjs');
const { requestFields, redirectPolicy } = require('./request-options.cjs');
const { routeOverride } = require('./route.cjs');

/** @typedef {import('../index.js').Header} Header */
/** @typedef {import('./client-native.cjs').NativeHeader} NativeHeader */
/** @typedef {import('../index.js').RequestOptions} RequestOptions */
/** @typedef {import('../index.js').RequestContext} RequestContext */
/** @typedef {import('../index.js').RequestProtocol} RequestProtocol */
/** @typedef {Readonly<{protocol: RequestProtocol, context?: RequestContext, headers: readonly NativeHeader[], headerHooks: readonly import('../index.js').HeaderHook[], requestHooks?: Readonly<import('../index.js').RequestHooks>, redirectPolicy?: ReturnType<typeof redirectPolicy>}>} RequestDefaults */
/** @typedef {Omit<RequestOptions, 'body' | 'method' | 'protocol' | 'context' | 'headers' | 'trailers'> & {
 * body?: Exclude<RequestOptions['body'], string>, method: string,
 * protocol: RequestProtocol, context: RequestContext,
 * headers?: NativeHeader[], trailers?: NativeHeader[]
 * }} PreparedRequestOptions */

const maximumBodyBytes = 16 * 1024 * 1024;
const maximumUrlBytes = 65536;

/** @satisfies {readonly (keyof RequestOptions)[]} */
const requestOptionNames = /** @type {const} */ ([
  'method', 'protocol', 'context', 'query', 'headers', 'trailers',
  'body', 'bodyLength', 'file', 'form', 'json', 'multipart', 'expectContinueMs',
  'timeoutMs', 'timeouts', 'signal', 'attemptBudget', 'transferControl',
  'contentDecoding', 'redirectPolicy', 'redirectHistoryLimit', 'retryPolicy',
  'requestHooks', 'headerHooks', 'skipClientHeaderHooks', 'diagnostics',
]);

/** @template {never} T @typedef {T} AssertNever */
/** @typedef {AssertNever<Exclude<keyof RequestOptions, typeof requestOptionNames[number] | 'route'>>} UnhandledRequestOptions */

/** @param {object} options */
function rejectFetchRedirect(options) {
  if ('redirect' in options) {
    throw new PhantomError('InvalidArgument', 'use redirectPolicy instead of Fetch redirect');
  }
}

/** @param {import('../index.js').ClientOptions} options
 * @param {RequestContext | undefined} attachedContext
 * @returns {RequestDefaults} */
function requestDefaults(options, attachedContext) {
  if (options === null || typeof options !== 'object') {
    throw new PhantomError('InvalidArgument', 'client options are required');
  }
  rejectFetchRedirect(options);
  for (const name of ['protocol', 'context', 'headers', 'headerHooks', 'requestHooks', 'redirectPolicy']) {
    const field = Object.getOwnPropertyDescriptor(options, name);
    if (field !== undefined && !Object.hasOwn(field, 'value')) {
      throw new PhantomError('InvalidArgument', `${name} must be a data field`);
    }
  }
  const protocol = options.protocol === undefined ? 'negotiated' : options.protocol;
  const context = options.context === undefined ? attachedContext : options.context;
  validateSelections(protocol, context);

  /** @type {NativeHeader[]} */
  const headers = requestFields(options.headers, undefined).headers ?? [];
  return Object.freeze({
    protocol, context, headerHooks: headerHooks(options.headerHooks), requestHooks: requestHooks(options.requestHooks), redirectPolicy: redirectPolicy(options.redirectPolicy),
    headers: Object.freeze(headers.map((header) => Object.freeze({
      ...header, value: Buffer.from(header.value),
    }))),
  });
}

/** @param {unknown} protocol @param {unknown} context */
function validateSelections(protocol, context) {
  if (typeof protocol !== 'string' || !['http1', 'http2', 'http3', 'negotiated'].includes(protocol)) {
    throw new PhantomError('InvalidProtocol', 'protocol must be http1, http2, http3 or negotiated');
  }
  if (context !== undefined && (typeof context !== 'string' || !['raw', 'profile', 'navigation', 'fetch', 'fetchNoStore', 'fetchUpload', 'script', 'stylesheet', 'image', 'font'].includes(context))) {
    throw new PhantomError('InvalidContext', 'context must be raw, profile or a catalog request context');
  }
}

/** @param {unknown} input @param {string} name @param {number} maximum */
function encodedFields(input, name, maximum) {
  if (!(input instanceof URLSearchParams) && (!Array.isArray(input) || types.isProxy(input))) {
    throw new PhantomError('InvalidArgument', `${name} must be URLSearchParams or ordered string pairs`);
  }
  const pieces = [];
  let length = 0;
  for (const pair of input) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'string' || typeof pair[1] !== 'string') {
      throw new PhantomError('InvalidArgument', `${name} entries must be string pairs`);
    }
    const separator = pieces.length === 0 ? 0 : 1;
    if (pair[0].length + pair[1].length + 1 + separator > maximum - length) {
      throw new PhantomError('InputLimit', `${name} exceeds its encoded byte limit`);
    }
    const encoded = new URLSearchParams([[pair[0], pair[1]]]).toString();
    length += encoded.length + separator;
    if (length > maximum) throw new PhantomError('InputLimit', `${name} exceeds its encoded byte limit`);
    pieces.push(encoded);
  }
  return pieces.join('&');
}

/** @param {string | URL} input @param {RequestOptions['query']} query */
function requestUrl(input, query) {
  if (typeof input !== 'string' && !(input instanceof URL)) {
    throw new PhantomError('InvalidArgument', 'url must be a string or URL');
  }
  const url = typeof input === 'string' ? input : input.href;
  if (Buffer.byteLength(url) > maximumUrlBytes) throw new PhantomError('InputLimit', 'url exceeds 65536 bytes');
  if (query === undefined) return url;
  const encoded = encodedFields(query, 'query', maximumUrlBytes);
  if (encoded === '') return url;

  const fragment = url.indexOf('#');
  const head = fragment < 0 ? url : url.slice(0, fragment);
  const tail = fragment < 0 ? '' : url.slice(fragment);
  const separator = head.includes('?') ? (head.endsWith('?') || head.endsWith('&') ? '' : '&') : '?';
  const joined = head + separator + encoded + tail;
  if (Buffer.byteLength(joined) > maximumUrlBytes) throw new PhantomError('InputLimit', 'url exceeds 65536 bytes');
  return joined;
}

/** @param {RequestOptions} options @returns {RequestOptions['route']} */
function requestRouteValue(options) {
  const descriptor = Object.getOwnPropertyDescriptor(options, 'route');
  if (descriptor === undefined && !('route' in options)) return undefined;
  if (descriptor === undefined || !Object.hasOwn(descriptor, 'value')) {
    throw new PhantomError('InvalidArgument', 'request route must be an own data field');
  }
  return descriptor.value;
}

/** @param {RequestOptions} input @returns {RequestOptions} */
function requestOptions(input) {
  if (input === null || typeof input !== 'object') {
    throw new PhantomError('InvalidArgument', 'request options must be an object');
  }
  rejectFetchRedirect(input);
  const route = requestRouteValue(input);
  // A spread drops non-enumerable controls such as signal and attemptBudget.
  const options = Object.create(null);
  for (const key of requestOptionNames) {
    if (Object.hasOwn(input, key)) options[key] = input[key];
  }
  options.route = route;
  return options;
}

/** @param {RequestDefaults} defaults @param {string | URL} url
 * @param {RequestOptions} [input] @param {string} [method]
 * @returns {{url: string, options: PreparedRequestOptions}} */
function prepareRequest(defaults, url, input, method) {
  if (input === undefined && defaults.context !== undefined && defaults.headers.length === 0) {
    return {url: requestUrl(url, undefined), options: {
      method: method ?? 'GET', protocol: defaults.protocol, context: defaults.context,
      body: undefined, route: undefined, headers: undefined, trailers: undefined,
    }};
  }
  const options = requestOptions(input === undefined ? {} : input);
  const protocol = options.protocol === undefined ? defaults.protocol : options.protocol;
  const context = options.context === undefined ? defaults.context : options.context;
  validateSelections(protocol, context);
  if (context === undefined) {
    throw new PhantomError('InvalidArgument', 'set a request context on the client or request');
  }
  const resolvedUrl = requestUrl(url, options.query);
  const route = routeOverride(options.route);

  const payloads = [options.body, options.json, options.form, options.file, options.multipart].filter((value) => value !== undefined);
  if (payloads.length > 1) throw new PhantomError('InvalidArgument', 'choose one of body, json, form, file or multipart');
  if ((options.json !== undefined || options.form !== undefined) && options.bodyLength !== undefined) {
    throw new PhantomError('InvalidArgument', 'bodyLength cannot be combined with json or form');
  }

  let body = options.body;
  let contentType;
  if (options.json !== undefined) {
    let encoded;
    try { encoded = JSON.stringify(options.json); }
    catch (cause) {
      throw caused(new PhantomError('JsonEncode', 'request JSON serialization failed'), cause);
    }
    if (encoded === undefined) throw new PhantomError('JsonEncode', 'request JSON must serialize to a value');
    if (Buffer.byteLength(encoded) > maximumBodyBytes) throw new PhantomError('InputLimit', 'request body exceeds 16777216 bytes');
    body = Buffer.from(encoded);
    contentType = 'application/json';
  } else if (options.form !== undefined) {
    body = Buffer.from(encodedFields(options.form, 'form', maximumBodyBytes));
    contentType = 'application/x-www-form-urlencoded;charset=UTF-8';
  } else if (typeof body === 'string') {
    if (Buffer.byteLength(body) > maximumBodyBytes) throw new PhantomError('InputLimit', 'request body exceeds 16777216 bytes');
    body = Buffer.from(body);
    contentType = 'text/plain;charset=UTF-8';
  }
  // Validate caller fields before using their names to replace default fields.
  /** @type {{headers: NativeHeader[] | undefined, trailers: NativeHeader[] | undefined}} */
  const fields = requestFields(options.headers, options.trailers);
  let headers = mergeHeaders(defaults.headers, fields.headers);
  const addedContentType = contentType !== undefined && !headers?.some((header) => header.name.toLowerCase() === 'content-type');
  if (addedContentType && contentType !== undefined) {
    headers ??= [];
    headers.push({name: 'content-type', value: Buffer.from(contentType)});
  }
  const combined = defaults.headers.length > 0 || addedContentType ? requestFields(headers, fields.trailers) : fields;
  if (contentType !== undefined && types.isUint8Array(body)) {
    body = encodedBody(body, contentType, maximumBodyBytes);
  }
  const { method: requestedMethod = 'GET' } = options;
  return {url: resolvedUrl, options: {
    ...options, method: method ?? requestedMethod, protocol, context,
    ...combined, body, route,
  }};
}

/** @template {Header} Field @param {readonly Field[]} defaults @param {Field[] | undefined} headers */
function mergeHeaders(defaults, headers) {
  if (defaults.length === 0) return headers;
  const replaced = new Set(headers?.map((header) => header.name.toLowerCase()));
  return [...defaults.filter((header) => !replaced.has(header.name.toLowerCase())), ...(headers ?? [])];
}

module.exports = { requestDefaults, prepareRequest, mergeHeaders, requestUrl };
