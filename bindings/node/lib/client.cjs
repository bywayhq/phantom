// @ts-check
'use strict';

const { addAbortListener } = require('node:events');
const { types } = require('node:util');

const { bytes, apply, lengthOf } = require('./bytes.cjs');
const { headerHooks, isCallbackContext, pumpCallbacks } = require('./callback-pump.cjs');
const { prepareClientOptions } = require('./client-options.cjs');
const { attemptBudgetHandle, transferControlHandle, requestDiagnosticsHandle } = require('./controls.cjs');
const environment = require('./environment.cjs');
const { PhantomError, translated } = require('./errors.cjs');
const { openEventSource } = require('./event-source.cjs');
const native = require('./native.cjs');
const { Profile } = require('./profile.cjs');
const {
  requestHookBundles, logicalMask, requestFailure, pendingCallbackFailure, consumeCallbackFailure,
} = require('./request-hooks.cjs');
const {
  phaseTimeouts, redirectPolicy, nativeRedirectPolicy, retryPolicy, expectContinue, contentDecoding,
} = require('./request-options.cjs');
const { prepareRequest } = require('./request-preparation.cjs');
const { Response } = require('./response.cjs');
const {
  sessionSharing, checkpointKey, receivingRoutes, cookieEntries, altSvcEntries,
  ticketKey, ticketBytes, ticketRoutes,
} = require('./session.cjs');
const { saveSession, loadSession } = require('./session-storage.cjs');
const { prepareRequestBody, uploadError, isUploadContext } = require('./upload.cjs');
const { integer, positiveCount } = require('./validation.cjs');
const { openWebSocket } = require('./websocket.cjs');

/** @typedef {import('../index.js').ClientOptions} ClientOptions */
/** @typedef {import('../index.js').RequestOptions} RequestOptions */
/** @typedef {import('../index.js').MethodOptions} MethodOptions */
/** @typedef {import('./client-native.cjs').NativeClient} NativeClient */
/** @typedef {import('./request-preparation.cjs').RequestDefaults} RequestDefaults */
/** @typedef {import('./upload.cjs').UploadOutcome} UploadOutcome */
/** @typedef {import('./upload.cjs').UploadFailure} UploadFailure */

const clientToken = {};

/** @template T @param {() => T} operation @returns {T} */
function callNativeSync(operation) {
  try {
    return operation();
  } catch (error) {
    throw translated(error);
  }
}

class Client {
  /** @param {string | Profile} selector @param {import('../index.js').BrowserClientOptions} [options] */
  static browser(selector, options = {}) {
    if (options === null || typeof options !== 'object' || types.isProxy(options)
      || ![Object.prototype, null].includes(Object.getPrototypeOf(options))) {
      throw new PhantomError('InvalidArgument', 'browser options must be a plain object');
    }
    if ('profile' in options) {
      throw new PhantomError('InvalidArgument', 'pass browser options without a second profile');
    }
    const profile = typeof selector === 'string' ? Profile.browser(selector) : selector;
    const config = Object.create(null);
    for (const [name, field] of Object.entries(Object.getOwnPropertyDescriptors(options))) {
      if (!Object.hasOwn(field, 'value')) throw new PhantomError('InvalidArgument', 'browser options must be data fields');
      config[name] = field.value;
    }
    return new Client({...config, profile, route: config.route === undefined ? 'direct' : config.route});
  }

  /** @type {import('../index.js').DnsResolver | undefined} */
  #resolver;
  /** @type {NativeClient} */
  #native;
  /** @type {RequestDefaults} */
  #defaults;
  /** @type {Set<Promise<void>>} */
  #uploads = new Set();
  /** @type {Promise<void> | undefined} */
  #closing;
  /** @type {UploadFailure | undefined} */
  #uploadCleanupError;
  /** @type {Set<Promise<void>>} */
  #headerPumps = new Set();
  /** @type {import('./callback-pump.cjs').HookOutcome | undefined} */
  #headerCleanupError;

  /** @param {UploadOutcome} outcome */
  #trackUpload(outcome) {
    const pumping = outcome.finished;
    this.#uploads.add(pumping);

    const settled = () => {
      this.#uploads.delete(pumping);
      outcome.context = undefined;
      this.#uploadCleanupError ??= outcome.cleanupError;
    };
    pumping.then(settled, settled);
  }

  /** @param {Promise<void>} pumping @param {import('./callback-pump.cjs').HookOutcome} outcome */
  #trackHeaderPump(pumping, outcome) {
    this.#headerPumps.add(pumping);
    const finished = () => {
      this.#headerPumps.delete(pumping);
      if (!pendingCallbackFailure(this.#headerCleanupError)) this.#headerCleanupError = undefined;
      if (pendingCallbackFailure(outcome)) this.#headerCleanupError ??= outcome;
    };
    pumping.then(finished, (error) => { outcome.bridgeFailure ??= {error}; finished(); });
  }

  /** @overload @param {ClientOptions} options */
  /** @overload @param {NativeClient} options @param {object} token
   * @param {RequestDefaults} defaults @param {import('../index.js').DnsResolver | undefined} resolver */
  /** @param {ClientOptions | NativeClient} options @param {object} [token]
   * @param {RequestDefaults} [defaults] @param {import('../index.js').DnsResolver} [resolver] */
  constructor(options, token, defaults, resolver) {
    if (token === clientToken) {
      // Only fork and restore pass this token with their registered native owner.
      this.#native = /** @type {NativeClient} */ (options);
      this.#defaults = /** @type {RequestDefaults} */ (defaults);
      this.#resolver = resolver;
      return;
    }

    try {
      const prepared = prepareClientOptions(options);
      this.#defaults = prepared.defaults;
      this.#resolver = prepared.resolver;
      this.#native = environment.client(prepared.nativeOptions, prepared.profile, prepared.callerResolver);
    } catch (error) {
      throw translated(error);
    }
  }

  /** @param {import('../index.js').SessionSharing} [sharing] */
  fork(sharing = {}) {
    try {
      return new Client(environment.fork(this.#native, sessionSharing(sharing)), clientToken, this.#defaults, this.#resolver);
    } catch (error) {
      throw translated(error);
    }
  }

  /** @param {Uint8Array} key */
  async exportSession(key) {
    try {
      return await this.#native.exportSession(checkpointKey(key));
    } catch (error) {
      throw translated(error);
    }
  }

  /** @returns {readonly import('../index.js').CookieSnapshotEntry[] | null} */
  exportCookies() {
    return callNativeSync(() => {
      const entries = this.#native.exportCookies();
      if (entries == null) return null;

      return Object.freeze(entries.map((entry) => Object.freeze({
        ...entry,
        sameSite: entry.sameSite ?? null,
        partitionKey: entry.partitionKey ?? null,
        expiresAtNanoseconds: entry.expiresAtNanoseconds ?? null,
      })));
    });
  }

  /** @param {readonly import('../index.js').CookieSnapshotEntry[]} entries */
  importCookies(entries) {
    callNativeSync(() => this.#native.importCookies(cookieEntries(entries)));
  }

  /** @returns {readonly import('../index.js').AltSvcSnapshotEntry[] | null} */
  exportAltSvc() {
    return callNativeSync(() => {
      const entries = this.#native.exportAltSvc();
      return entries == null ? null : Object.freeze(entries.map((entry) => Object.freeze(entry)));
    });
  }

  /** @param {readonly import('../index.js').AltSvcSnapshotEntry[]} entries */
  importAltSvc(entries) {
    callNativeSync(() => this.#native.importAltSvc(altSvcEntries(entries)));
  }

  /** @param {Uint8Array} key */
  async exportSessionTickets(key) {
    try { return await this.#native.exportSessionTickets(ticketKey(key)); }
    catch (error) { throw translated(error); }
  }

  /** @param {Uint8Array} snapshot @param {Uint8Array} key
   * @param {import('../index.js').RestoreSessionOptions} [options] */
  async importSessionTickets(snapshot, key, options = {}) {
    try { await this.#native.importSessionTickets(ticketBytes(snapshot), ticketKey(key), ticketRoutes(options)); }
    catch (error) { throw translated(error); }
  }

  /** @param {Uint8Array} snapshot @param {Uint8Array} key
   * @param {import('../index.js').RestoreSessionOptions} [options] */
  async restoreSession(snapshot, key, options = {}) {
    try {
      const input = bytes(snapshot);
      if (apply(lengthOf, input, []) > 32 * 1024 * 1024) throw new PhantomError('SessionSnapshot', 'session checkpoint failed', undefined, undefined, 'too_large');

      const restored = await environment.restoreSession(this.#native, input, checkpointKey(key), receivingRoutes(options));
      return new Client(restored, clientToken, this.#defaults, this.#resolver);
    } catch (error) {
      throw translated(error);
    }
  }

  /** @param {import('../index.js').SessionStore} store @param {string} name @param {Uint8Array} key
   * @param {import('../index.js').SessionStorageOptions} options */
  async saveSession(store, name, key, options) {
    await saveSession(this, store, name, key, options);
  }

  /** @param {import('../index.js').SessionStore} store @param {string} name @param {Uint8Array} key
   * @param {import('../index.js').LoadSessionOptions} options */
  async loadSession(store, name, key, options) {
    return await loadSession(this, store, name, key, options);
  }

  /** @param {string | URL} url @param {RequestOptions} [inputOptions] */
  request(url, inputOptions) {
    return this.#send(url, inputOptions);
  }

  /** @param {string | URL} url @param {RequestOptions} [inputOptions] @param {string} [method] */
  async #send(url, inputOptions, method) {
    const defaults = this.#defaults;
    if (inputOptions === undefined && defaults.headers.length === 0 &&
        !defaults.headerHooks.length && !defaults.requestHooks && !defaults.redirectPolicy?.callback &&
        typeof this.#native.requestDefault === 'function') {
      let response;
      try {
        const prepared = prepareRequest(defaults, url, undefined, method);
        const { method: verb, protocol, context } = prepared.options;
        response = await this.#native.requestDefault(prepared.url, verb, protocol, context);
        return new Response(response, undefined, this);
      } catch (error) {
        response?.close();
        throw translated(error);
      }
    }

    /** @type {import('./client-native.cjs').NativeCancellation} */
    const cancellation = new native.NativeCancellation();
    let signal;
    /** @type {Disposable | undefined} */
    let abortListener;
    /** @type {ReturnType<typeof prepareRequestBody>['streamUpload']} */
    let upload;
    /** @type {import('./client-native.cjs').NativeHeaderHooks | undefined} */
    let hookOwner;
    /** @type {import('./callback-pump.cjs').HookOutcome | undefined} */
    let hookOutcome;
    /** @type {Promise<void> | undefined} */
    let hookPump;
    const abort = () => cancellation.cancel();
    const cleanup = () => {
      upload?.stop();
      abortListener?.[Symbol.dispose]();
      abortListener = undefined;
    };

    try {
      const { url: preparedUrl, options } = prepareRequest(this.#defaults, url, inputOptions, method);
      const { route } = options;
      if (route !== undefined && this.#native.supportsRequestRoute !== true) {
        throw new PhantomError('NativeRouteUnavailable', 'install the matching native payload for request routes');
      }

      if (options.skipClientHeaderHooks !== undefined && typeof options.skipClientHeaderHooks !== 'boolean') throw new PhantomError('InvalidArgument', 'skipClientHeaderHooks must be boolean');
      let hooks = options.skipClientHeaderHooks ? headerHooks(undefined) : this.#defaults.headerHooks;
      const suppliedHooks = headerHooks(options.headerHooks);
      if (suppliedHooks.length) hooks = hooks.length ? [...hooks, ...suppliedHooks] : suppliedHooks;
      if (hooks.length > 256) throw new PhantomError('InputLimit', 'headerHooks exceed 256 callbacks');
      const redirects = options.redirectPolicy === undefined ? this.#defaults.redirectPolicy : redirectPolicy(options.redirectPolicy);
      const logicalBundles = requestHookBundles(this.#defaults.requestHooks, options.requestHooks);
      const phases = logicalMask(logicalBundles);
      if (options.signal !== undefined && !(options.signal instanceof AbortSignal)) throw new PhantomError('InvalidArgument', 'signal must be an AbortSignal');
      signal = options.signal;
      if (options.timeoutMs !== undefined) integer(options.timeoutMs, 'timeoutMs');
      if (options.file) integer(options.file.maximumBytes, 'maximumBytes');

      const fields = { headers: options.headers, trailers: options.trailers };
      const continueWait = expectContinue(options.expectContinueMs);
      const body = prepareRequestBody(options, native.NativeUpload);
      upload = body.streamUpload;

      if (signal) abortListener = addAbortListener(signal, abort);
      if (signal?.aborted) abort();

      const budget = options.attemptBudget === undefined ? undefined : attemptBudgetHandle(options.attemptBudget);
      if (options.attemptBudget !== undefined && budget === undefined) throw new PhantomError('InvalidArgument', 'attemptBudget must be an AttemptBudget');

      const transfer = options.transferControl === undefined ? undefined : transferControlHandle(options.transferControl);
      if (options.transferControl !== undefined && transfer === undefined) throw new PhantomError('InvalidArgument', 'transferControl must be a TransferControl');

      const diagnostics = options.diagnostics === undefined ? undefined : requestDiagnosticsHandle(options.diagnostics);
      if (options.diagnostics !== undefined && diagnostics === undefined) throw new PhantomError('InvalidArgument', 'diagnostics must be RequestDiagnostics');

      const policies = {
        timeouts: phaseTimeouts(options.timeouts), contentDecoding: contentDecoding(options.contentDecoding),
        redirectPolicy: options.redirectPolicy === undefined && !redirects?.callback ? undefined : nativeRedirectPolicy(redirects),
        retryPolicy: retryPolicy(options.retryPolicy),
        redirectHistoryLimit: options.redirectHistoryLimit === undefined ? undefined : positiveCount(options.redirectHistoryLimit),
      };

      if (body.configureMultipart) upload = body.configureMultipart();

      if (hooks.length || redirects?.callback || phases) {
        if (typeof native.NativeHeaderHooks !== 'function') throw new PhantomError('NativeHeaderHooksUnavailable', 'install the matching native payload for header hooks');
        hookOwner = phases ? new native.NativeHeaderHooks(hooks.length, false, phases) : new native.NativeHeaderHooks(hooks.length);
        if (phases && (!hookOwner || typeof hookOwner.completeLogical !== 'function' || typeof hookOwner.nextCancelled !== 'function' || typeof hookOwner.isActive !== 'function')) throw new PhantomError('NativeHeaderHooksUnavailable', 'install the matching native payload for logical hooks');
        hookOutcome = phases ? {failed: false, logical: {}} : {failed: false};
      }
      const request = {
        url: preparedUrl, method: options.method, protocol: options.protocol, context: options.context,
        ...(route === undefined ? {} : { route }),
        ...fields, expectContinueMs: continueWait, ...body.fields,
        timeoutMs: options.timeoutMs, ...policies,
      };
      const handle = upload?.handle;
      const pending = hookOwner
        ? this.#native.request(request, cancellation, budget, handle, transfer, diagnostics, hookOwner)
        : diagnostics ? this.#native.request(request, cancellation, budget, handle, transfer, diagnostics)
        : this.#native.request(request, cancellation, budget, handle, transfer);

      if (hookOwner && hookOutcome) {
        const outcome = hookOutcome;
        const pumping = pumpCallbacks(this, hookOwner, hooks, outcome, redirects?.callback, false, logicalBundles);
        hookPump = pumping;
        this.#trackHeaderPump(pumping, outcome);
      }

      const producer = upload?.start(this, (outcome) => this.#trackUpload(outcome));

      const response = await pending;
      if (signal?.aborted) {
        response.close();
        throw new PhantomError('Cancelled', 'request was cancelled');
      }

      return new Response(response, upload || abortListener ? cleanup : undefined, this, producer);
    } catch (error) {
      cancellation.cancel();
      cleanup();

      const producer = upload?.start(this, (outcome) => this.#trackUpload(outcome));
      const failure = uploadError(error, producer, true);
      if (hookOutcome?.logical) throw requestFailure(failure, hookOutcome);
      if (failure.code === 'HeaderHook' || failure.code === 'Redirect') {
        if (hookOutcome?.failed) throw hookOutcome.error;
        if (hookOutcome?.bridgeFailure !== undefined) throw hookOutcome.bridgeFailure.error;
      }
      throw failure;
    } finally {
      hookOwner?.stop();
      if (!hookPump) hookOwner?.settled();
    }
  }

  /** @param {string | URL} url @param {import('../index.js').WebSocketOptions} [options] */
  websocket(url, options) { return openWebSocket(this.#native, this, url, options, this.#defaults.headers); }

  /** @param {string | URL} url @param {import('../index.js').EventSourceOptions} options */
  eventSource(url, options) {
    return openEventSource(
      this.#native, this, url, options, this.#defaults,
      (pumping, outcome) => this.#trackHeaderPump(pumping, outcome),
    );
  }
  /** @param {string | URL} url @param {MethodOptions} [options] */
  get(url, options) { return this.#send(url, options, 'GET'); }
  /** @param {string | URL} url @param {MethodOptions} [options] */
  head(url, options) { return this.#send(url, options, 'HEAD'); }
  /** @param {string | URL} url @param {MethodOptions} [options] */
  post(url, options) { return this.#send(url, options, 'POST'); }
  /** @param {string | URL} url @param {MethodOptions} [options] */
  put(url, options) { return this.#send(url, options, 'PUT'); }
  /** @param {string | URL} url @param {MethodOptions} [options] */
  patch(url, options) { return this.#send(url, options, 'PATCH'); }
  /** @param {string | URL} url @param {MethodOptions} [options] */
  delete(url, options) { return this.#send(url, options, 'DELETE'); }
  /** @param {string | URL} url @param {MethodOptions} [options] */
  options(url, options) { return this.#send(url, options, 'OPTIONS'); }

  /** @param {string} url @param {string} cookie */
  setCookie(url, cookie) {
    callNativeSync(() => this.#native.setCookie(url, cookie));
  }

  /** @param {string} url */
  cookieValue(url) {
    return callNativeSync(() => this.#native.cookieValue(url));
  }

  clearCookies() {
    callNativeSync(() => this.#native.clearCookies());
  }

  clearDnsCache() {
    callNativeSync(() => this.#native.clearDnsCache());
  }

  clearAltSvc() {
    callNativeSync(() => this.#native.clearAltSvc());
  }

  clearAltSvcRacingHistory() {
    callNativeSync(() => this.#native.clearAltSvcRacingHistory());
  }

  clearClientHints() {
    callNativeSync(() => this.#native.clearClientHints());
  }

  clearSessionTickets() {
    return callNativeSync(() => this.#native.clearSessionTickets());
  }

  async closeIdleConnections() {
    try {
      await this.#native.closeIdleConnections();
    } catch (error) {
      throw translated(error);
    }
  }

  async refreshConnections() {
    try {
      await this.#native.refreshConnections();
    } catch (error) {
      throw translated(error);
    }
  }

  /** @param {{timeoutMs?: number}} [options] */
  async close({ timeoutMs = 5000 } = {}) {
    this.#checkShutdown(timeoutMs);
    if (this.#closing) return this.#closing;

    const pending = this.#finishClose(timeoutMs);
    this.#closing = pending;

    try {
      await pending;
    } finally {
      if (this.#closing === pending) this.#closing = undefined;
    }
  }

  /** @param {{timeoutMs?: number}} [options] */
  async destroy({ timeoutMs = 5000 } = {}) {
    this.#checkShutdown(timeoutMs);
    callNativeSync(() => this.#native.destroy());
    await this.close({ timeoutMs });
  }

  /** @param {number} timeoutMs */
  #checkShutdown(timeoutMs) {
    integer(timeoutMs, 'timeoutMs');
    if (isUploadContext(this)) throw new PhantomError('InvalidOperation', 'an upload producer cannot await its own client shutdown');
    if (isCallbackContext(this)) throw new PhantomError('InvalidOperation', 'a request callback cannot await its own client shutdown');
  }

  /** @param {number} timeoutMs */
  async #finishClose(timeoutMs) {
    const started = performance.now();
    try {
      await this.#native.close(timeoutMs);

      if (this.#uploads.size || this.#headerPumps.size) {
        let timer;
        try {
          await Promise.race([Promise.all([...this.#uploads, ...this.#headerPumps]), new Promise((_, reject) => {
            timer = setTimeout(() => reject(new PhantomError('Timeout', 'request callback cleanup deadline expired')), Math.max(0, timeoutMs - (performance.now() - started)));
          })]);
        } finally {
          clearTimeout(timer);
        }
      }
      if (this.#uploadCleanupError) throw this.#uploadCleanupError;
      const callbackFailure = consumeCallbackFailure(this.#headerCleanupError);
      this.#headerCleanupError = undefined;
      if (callbackFailure) throw callbackFailure.error;
    } catch (error) {
      throw translated(error);
    }
  }

  async [Symbol.asyncDispose]() {
    await this.close();
  }
}

module.exports = { Client };
