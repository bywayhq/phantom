// @ts-check
'use strict';

const {AsyncLocalStorage, AsyncResource} = require('node:async_hooks');
const {types, toUSVString} = require('node:util');
const {PhantomError, translated, caused} = require('./errors.cjs');
const native = require('./native.cjs');
const environment = require('./environment.cjs');
const {integer, orderedDataArray, policyFields, positiveCount} = require('./validation.cjs');

/** @typedef {import('./resolver-native.cjs').NativeDnsResolver} NativeResolver */
/** @type {WeakMap<object, object>} */
const answers = new WeakMap();
/** @type {WeakMap<object, NativeResolver>} */
const resolvers = new WeakMap();
/** @type {FinalizationRegistry<NativeResolver>} */
const abandoned = new FinalizationRegistry((owner) => owner.stop());
/** @type {AsyncLocalStorage<{owner: WeakRef<DnsResolver>; active: boolean}>} */
const active = new AsyncLocalStorage();
const answerToken = {};

/** @param {unknown} value @param {boolean} [positive] */
function duration(value, positive = false) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || (positive && value <= 0)) {
    throw new PhantomError('InvalidArgument', 'DNS duration must be finite and in range');
  }
  return value;
}

class DnsAnswer {
  /** @param {object} token @param {object} handle */
  constructor(token, handle) {
    if (token !== answerToken) throw new PhantomError('InvalidArgument', 'use a DnsAnswer factory');
    answers.set(this, handle);
    Object.freeze(this);
  }
  /** @param {readonly string[]} addresses @param {{ttlMs: number}} options */
  static positive(addresses, options) {
    const fields = policyFields(options, ['ttlMs']);
    const ttlMs = duration(fields.ttlMs);
    let remaining = 65536;
    const entries = orderedDataArray(addresses, 1024, 'DNS addresses').map((address, index) => {
      if (typeof address !== 'string' || toUSVString(address) !== address) throw new PhantomError('InvalidArgument', `DNS address ${index} must be a UTF-8 string`);
      if (address.length > remaining || (remaining -= Buffer.byteLength(address)) < 0) throw new PhantomError('InputLimit', 'DNS answer exceeds its text limit');
      return address;
    });
    if (entries.length === 0) throw new PhantomError('InvalidArgument', 'a positive DNS answer needs an address');
    try { return new DnsAnswer(answerToken, native.dnsAnswerPositive(entries, ttlMs)); }
    catch (error) { throw translated(error); }
  }
  /** @param {'nxdomain' | 'no_data'} kind @param {{ttlMs?: number}} [options] */
  static negative(kind, options = {}) {
    const fields = policyFields(options, ['ttlMs']);
    if (kind !== 'nxdomain' && kind !== 'no_data') throw new PhantomError('InvalidArgument', 'invalid negative DNS kind');
    const ttlMs = fields.ttlMs === undefined ? undefined : duration(fields.ttlMs);
    try { return new DnsAnswer(answerToken, native.dnsAnswerNegative(kind, ttlMs)); }
    catch (error) { throw translated(error); }
  }
}

/** @param {Promise<unknown>} pending @param {number} deadline */
async function bounded(pending, deadline) {
  let timer;
  try {
    return await Promise.race([pending, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new PhantomError('Timeout', 'DNS callback cleanup deadline expired')), Math.max(0, deadline - performance.now()));
    })]);
  } finally { clearTimeout(timer); }
}

class DnsResolver {
  /** @type {NativeResolver} */
  #native;
  /** @type {import('../index.js').DnsLookup | undefined} */
  #lookup;
  /** @type {AsyncResource | undefined} */
  #resource;
  /** @type {Set<Promise<void>>} */
  #tasks = new Set();
  /** @type {{error: unknown; ticket?: bigint} | undefined} */
  #failure;
  #destroyed = false;
  /** @type {Promise<void> | undefined} */
  #closing;

  /** @param {import('../index.js').DnsLookup} lookup @param {import('../index.js').DnsResolverOptions} [options] */
  constructor(lookup, options = {}) {
    if (typeof lookup !== 'function' || types.isProxy(lookup)) throw new PhantomError('InvalidArgument', 'DNS lookup must be a function');
    const fields = policyFields(options, ['timeoutMs', 'maxConcurrent']);
    const timeout = duration(fields.timeoutMs === undefined ? 2000 : fields.timeoutMs, true);
    const maximum = positiveCount(fields.maxConcurrent === undefined ? 8 : fields.maxConcurrent);
    try { this.#native = environment.resolver(timeout, maximum); }
    catch (error) { throw translated(error); }
    this.#lookup = lookup;
    this.#resource = new AsyncResource('PhantomDnsResolver');
    try {
      this.#native.subscribe(DnsResolver.#listener(new WeakRef(this)));
    } catch (error) {
      this.#stopAfterFailure();
      this.#releaseLookup();
      throw translated(error);
    }
    resolvers.set(this, this.#native);
    abandoned.register(this, this.#native, this);
  }

  /** @param {unknown} error @param {bigint} [ticket] */
  #remember(error, ticket) {
    if (this.#failure?.ticket !== undefined && this.#native.wasReported(this.#failure.ticket)) this.#failure = undefined;
    this.#failure ??= {error, ticket};
  }

  /** @param {WeakRef<DnsResolver>} reference */
  static #listener(reference) {
    return function onReady() {
      const owner = reference.deref();
      if (!owner) return;
      try {
        for (;;) {
          const invocation = owner.#native.take();
          if (invocation === null) return;
          owner.#launch(invocation);
        }
      } catch (error) {
        owner.#readinessFailed(error);
      }
    };
  }

  /** @param {unknown} error */
  #readinessFailed(error) {
    try {
      this.#remember(translated(error));
    } catch {
      this.#failure ??= {error: caused(new PhantomError('NativeFailure', 'DNS readiness failed'), error)};
    }
    this.#stopAfterFailure();
  }

  #stopAfterFailure() {
    try { this.#native.stop(); }
    catch {
      // Keep the original bridge failure if native shutdown also fails.
    }
  }

  /** @param {{ticket: bigint; host: string}} invocation */
  #launch(invocation) {
    const task = this.#invoke(invocation);
    this.#tasks.add(task);
    void task.then(() => this.#tasks.delete(task), (error) => {this.#tasks.delete(task); this.#remember(error);});
  }

  /** @param {{ticket: bigint; host: string}} invocation */
  async #invoke({ticket, host}) {
    const controller = new AbortController();
    let watch = Promise.resolve();
    try {
      watch = this.#native.cancelled(ticket).then(() => controller.abort(), (error) => {
        this.#remember(translated(error)); this.#native.stop(); controller.abort();
      });
      if (!this.#native.isActive(ticket)) return;
      const lookup = this.#lookup, resource = this.#resource;
      if (!lookup || !resource) return;
      const lease = {owner: new WeakRef(this), active: true};
      let answer;
      try {
        answer = await resource.runInAsyncScope(() => active.run(lease, () => lookup(host, Object.freeze({signal: controller.signal}))));
      } finally {lease.active = false;}
      if (controller.signal.aborted) return;
      const handle = answer !== null && typeof answer === 'object' ? answers.get(answer) : undefined;
      if (handle === undefined) throw new PhantomError('InvalidArgument', 'DNS lookup must return a DnsAnswer');
      this.#native.complete(ticket, handle);
    } catch (error) {
      if (!controller.signal.aborted || error !== controller.signal.reason) {
        try { if (this.#native.fail(ticket, error)) this.#remember(error, ticket); }
        catch (failure) { this.#remember(caused(translated(failure), error)); }
      }
    } finally {
      try { this.#native.discard(ticket); }
      catch (error) { this.#remember(translated(error)); }
      await watch;
    }
  }

  /** @param {{timeoutMs?: number}} [options] */
  async close(options = {}) {
    const fields = policyFields(options, ['timeoutMs']);
    const timeout = integer(fields.timeoutMs === undefined ? 5000 : fields.timeoutMs, 'timeoutMs');
    const lease = active.getStore();
    if (lease?.active && lease.owner.deref() === this) throw new PhantomError('InvalidOperation', 'a DNS callback cannot await its own resolver close');
    const deadline = performance.now() + timeout;
    if (this.#closing) { await bounded(this.#closing, deadline); return; }
    const pending = this.#finishClose(deadline);
    this.#closing = pending;
    try { await pending; }
    finally { if (this.#closing === pending) this.#closing = undefined; }
  }

  /** @param {number} deadline */
  async #finishClose(deadline) {
    /** @type {{error: unknown} | undefined} */
    let failure;
    try { await bounded(this.#native.close(Math.max(0, deadline - performance.now())), deadline); }
    catch (error) { failure = {error: translated(error)}; }
    // Native close stops admission before returning its promise.
    try { await bounded(Promise.all(this.#tasks), deadline); }
    catch (error) { throw failure?.error ?? error; }
    this.#releaseLookup();
    if (failure) throw failure.error;
    const observed = this.#failure;
    this.#failure = undefined;
    if (observed && (observed.ticket === undefined || !this.#native.wasReported(observed.ticket))) {
      if (observed.ticket !== undefined) this.#native.acknowledge(observed.ticket);
      throw observed.ticket === undefined ? observed.error : caused(new PhantomError('Dns', 'caller DNS callback failed'), observed.error);
    }
  }

  #releaseLookup() {
    if (this.#destroyed) return;
    this.#destroyed = true;
    abandoned.unregister(this);
    this.#resource?.emitDestroy();
    this.#resource = undefined;
    this.#lookup = undefined;
  }

  async [Symbol.asyncDispose]() { await this.close(); }
}

/** @param {unknown} value */
function resolverHandle(value) { return value !== null && typeof value === 'object' ? resolvers.get(value) : undefined; }

module.exports = {DnsAnswer, DnsResolver, resolverHandle};
