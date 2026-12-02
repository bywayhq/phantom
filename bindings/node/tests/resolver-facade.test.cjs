'use strict';

const assert = require('node:assert/strict');
const {AsyncLocalStorage, createHook} = require('node:async_hooks');
const {setImmediate: turn} = require('node:timers/promises');
const path = require('node:path');
const {test} = require('node:test');
const {loadFacade} = require('./load-facade.cjs');
const {execFileSync} = require('node:child_process');
const entry = path.join(__dirname, '..', 'index.cjs');

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => {resolve = yes; reject = no;});
  return {promise, resolve, reject};
}

function facade({subscribeError, stopError} = {}) {
  const owners = [], answers = [], clients = [];
  class Owner {
    constructor(timeout, maximum) {
      this.timeout = timeout;
      this.maximum = maximum;
      this.queue = [];
      this.entries = new Map();
      this.serial = 0n;
      this.closed = false;
      this.notificationQueued = false;
      this.result = [];
    }
    subscribe(onReady) {
      this.onReady = onReady;
      if (subscribeError) throw subscribeError;
    }
    take() {
      if (this.closed) return null;
      const invocation = this.queue.shift();
      if (invocation === undefined) return null;
      this.entries.get(invocation.ticket).claimed = true;
      return invocation;
    }
    emit(host = 'example.test') {
      const ticket = ++this.serial, entry = {ticket, host, cancelled: deferred(), done: deferred()};
      this.entries.set(ticket, entry);
      this.queue.push({ticket, host});
      if (!this.notificationQueued) {
        this.notificationQueued = true;
        setImmediate(() => {
          this.notificationQueued = false;
          this.onReady?.();
        });
      }
      return entry;
    }
    isActive(ticket) {return !this.closed && this.entries.has(ticket);}
    cancelled(ticket) {return this.entries.get(ticket)?.cancelled.promise ?? Promise.resolve();}
    complete(ticket, answer) {this.result.push({ticket, answer}); this.discard(ticket);}
    fail(ticket, error) {
      this.result.push({ticket, error});
      const retain = !this.retained || this.retained.reported;
      if (retain) this.retained = {ticket, reported: false};
      this.discard(ticket); return retain;
    }
    wasReported(ticket) {return this.retained?.ticket !== ticket || this.retained.reported;}
    acknowledge(ticket) {if (this.retained?.ticket === ticket) this.retained = undefined;}
    discard(ticket) {const entry = this.entries.get(ticket); this.entries.delete(ticket); if (entry) {entry.cancelled.resolve(); entry.done.resolve();}}
    stop() {
      if (stopError) throw stopError;
      this.closed = true;
      this.onReady = undefined;
      this.queue.length = 0;
      for (const entry of this.entries.values()) {
        if (entry.claimed) entry.cancelled.resolve();
        else this.discard(entry.ticket);
      }
    }
    async close(timeout) {
      this.stop();
      let timer;
      try { await Promise.race([Promise.all([...this.entries.values()].map((entry) => entry.done.promise)), new Promise((_, reject) => {
        timer = setTimeout(() => reject(Error('PHANTOM:Timeout:DNS cleanup deadline expired')), timeout);
      })]); } finally {clearTimeout(timer);}
    }
  }
  const client = () => ({close: async () => {}, destroy() {}});
  const native = {
    NativeEnvironment: class {
      resolver(timeout, maximum) {const owner = new Owner(timeout, maximum); owners.push(owner); return owner;}
      client(options, profile, resolver) {clients.push({options, profile, resolver}); return client();}
      fork() {return client();}
      async restoreSession() {return client();}
    },
    dnsAnswerPositive(addresses, ttl) {const answer = {addresses, ttl}; answers.push(answer); return answer;},
    dnsAnswerNegative(kind, ttl) {const answer = {kind, ttl}; answers.push(answer); return answer;},
  };
  return {...loadFacade(entry, native), owners, answers, clients};
}

test('caller DNS validates bounded data before native construction and preserves TTL and address order', async () => {
  const {DnsAnswer, DnsResolver, answers, owners} = facade();
  for (const value of [[], Array(1025).fill('127.0.0.1'), ['x'.repeat(65537)], ['\ud800'], [1], new Proxy([], {})]) {
    assert.throws(() => DnsAnswer.positive(value, {ttlMs: 1}));
  }
  for (const ttlMs of [undefined, NaN, Infinity, -1, '1']) assert.throws(() => DnsAnswer.positive(['127.0.0.1'], {ttlMs}));
  let getters = 0;
  assert.throws(() => DnsAnswer.positive(['127.0.0.1'], {get ttlMs() {getters++; return 1;}}));
  assert.equal(getters, 0); assert.equal(answers.length, 0);
  const answer = DnsAnswer.positive(['::1', '127.0.0.1', '::1'], {ttlMs: 0.125});
  assert(Object.isFrozen(answer));
  assert.deepEqual(answers[0], {addresses: ['::1', '127.0.0.1', '::1'], ttl: 0.125});
  DnsAnswer.negative('no_data'); assert.equal(answers[1].ttl, undefined);
  DnsAnswer.negative('nxdomain', {ttlMs: 0}); assert.equal(answers[2].ttl, 0);
  for (const options of [{timeoutMs: 0}, {timeoutMs: NaN}, {maxConcurrent: 0}, {maxConcurrent: 1.5}]) assert.throws(() => new DnsResolver(() => answer, options));
  assert.equal(owners.length, 0);
  const resolver = new DnsResolver(() => answer);
  assert.equal(owners[0].timeout, 2000); assert.equal(owners[0].maximum, 8n);
  await resolver.close();
});

test('caller DNS uses the registration async context and permits concurrent host callbacks', async () => {
  const {DnsAnswer, DnsResolver, owners} = facade(), context = new AsyncLocalStorage();
  const entered = [], release = deferred();
  const answer = DnsAnswer.positive(['127.0.0.1'], {ttlMs: 1});
  const resolver = context.run('registration', () => new DnsResolver(async (host, {signal}) => {
    entered.push({host, context: context.getStore(), signal}); await release.promise; return answer;
  }));
  const first = context.run('caller', () => owners[0].emit('first.test'));
  const second = owners[0].emit('second.test');
  await turn();
  assert.deepEqual(entered.map(({host, context}) => [host, context]), [['first.test', 'registration'], ['second.test', 'registration']]);
  assert(entered.every(({signal}) => signal instanceof AbortSignal && !signal.aborted));
  release.resolve(); await Promise.all([first.done.promise, second.done.promise]);
  assert.equal(owners[0].result.length, 2); await resolver.close();
});

test('caller DNS stops the native owner when subscribing to readiness fails', () => {
  const original = Error('private readiness setup failure');
  const {DnsResolver, owners} = facade({subscribeError: original});
  assert.throws(() => new DnsResolver(() => {}), (error) => error.code === 'NativeFailure' && error.cause === original);
  assert.equal(owners[0].closed, true);
  assert.equal(owners[0].onReady, undefined);
});

test('caller DNS preserves the subscription error and releases its resource when rollback also fails', async () => {
  const original = Error('private readiness setup failure');
  const {DnsResolver} = facade({subscribeError: original, stopError: Error('native stop failed')});
  let resourceId;
  let destroyed = false;
  const hook = createHook({
    init(id, type) { if (type === 'PhantomDnsResolver') resourceId = id; },
    destroy(id) { if (id === resourceId) destroyed = true; },
  }).enable();
  try {
    assert.throws(() => new DnsResolver(() => {}), (error) => error.code === 'NativeFailure' && error.cause === original);
    assert.notEqual(resourceId, undefined);
    await turn();
    assert.equal(destroyed, true);
  } finally {
    hook.disable();
  }
});

test('caller DNS retains a readiness failure for close and discards undelivered lookups', async () => {
  const {DnsResolver, owners} = facade();
  const original = Error('private readiness delivery failure');
  let calls = 0;
  const resolver = new DnsResolver(() => { calls++; });
  owners[0].take = () => { throw original; };
  const queued = owners[0].emit();

  await turn();
  assert.equal(owners[0].closed, true);
  await queued.done.promise;
  assert.equal(calls, 0);
  await assert.rejects(resolver.close(), (error) => error.code === 'NativeFailure' && error.cause === original);
  await resolver.close();
});

test('caller DNS close retains actual callback exit and reports a late original failure once', async () => {
  const {DnsResolver, owners} = facade(), entered = deferred(), cancelled = deferred(), release = deferred(), original = Error('private');
  const resolver = new DnsResolver(async (_host, {signal}) => {
    entered.resolve(); await new Promise((resolve) => signal.addEventListener('abort', resolve, {once: true}));
    cancelled.resolve(); await release.promise; throw original;
  });
  owners[0].emit(); await entered.promise;
  await assert.rejects(resolver.close({timeoutMs: 5}), (error) => error.code === 'Timeout');
  await cancelled.promise; assert.equal(owners[0].entries.size, 1);
  release.resolve();
  await assert.rejects(resolver.close(), (error) => error.code === 'Dns' && error.cause === original);
  await resolver.close();
});

test('caller DNS preserves thrown undefined and does not repeat publicly observed failures', async () => {
  const {DnsResolver, owners} = facade();
  const resolver = new DnsResolver(() => {throw undefined;});
  const entry = owners[0].emit(); await entry.done.promise;
  assert(Object.hasOwn(owners[0].result[0], 'error')); assert.equal(owners[0].result[0].error, undefined);
  await assert.rejects(resolver.close(), (error) => error.code === 'Dns' && Object.hasOwn(error, 'cause') && error.cause === undefined);
  await resolver.close();
  const second = new DnsResolver(() => {throw Error('original');});
  const request = owners[1].emit(); await request.done.promise;
  owners[1].retained.reported = true;
  await second.close();
});

test('caller DNS rejects untyped callback results and bounds a stalled native close', async () => {
  const {DnsResolver, owners} = facade();
  const resolver = new DnsResolver(() => ['127.0.0.1']);
  const entry = owners[0].emit(); await entry.done.promise;
  assert.equal(owners[0].result[0].error.code, 'InvalidArgument');
  owners[0].retained.reported = true;
  const close = owners[0].close.bind(owners[0]);
  owners[0].close = () => new Promise(() => {});
  await assert.rejects(resolver.close({timeoutMs: 5}), (error) => error.code === 'Timeout');
  owners[0].close = close; await resolver.close();
});

test('concurrent caller DNS close uses each caller deadline without releasing active work', async () => {
  const {DnsResolver, DnsAnswer, owners} = facade(), entered = deferred(), release = deferred();
  const resolver = new DnsResolver(async () => {entered.resolve(); await release.promise; return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 1});});
  owners[0].emit(); await entered.promise;
  const pending = resolver.close();
  await assert.rejects(resolver.close({timeoutMs: 0}), (error) => error.code === 'Timeout');
  assert.equal(owners[0].entries.size, 1); release.resolve(); await pending;
});

test('caller DNS rejects awaiting own close and preserves provider selection after closed-client fork', async () => {
  const {Client, DnsAnswer, DnsResolver, owners, clients} = facade();
  let resolver;
  resolver = new DnsResolver(async () => {
    await assert.rejects(resolver.close(), (error) => error.code === 'InvalidOperation');
    return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 0});
  });
  const client = new Client({profile: 'exact', route: 'direct', network: {dns: resolver}});
  assert.equal(clients[0].resolver, owners[0]); assert.equal(clients[0].options.network.dns, undefined);
  assert.equal(Object.hasOwn(clients[0].options.network, 'callerProvider'), false);
  await client.close(); const child = client.fork();
  assert.equal(owners[0].closed, false);
  const lookup = owners[0].emit(); await lookup.done.promise;
  await child.close(); await resolver.close();
  const configured = client.fork();
  assert.equal(owners[0].closed, true);
  await configured.close();
});

test('native request error translation retains an own undefined cause through origin metadata', () => {
  const {Client, PhantomError} = facade();
  assert.equal(typeof Client, 'function');
  const {translated} = require(path.join(path.dirname(entry), 'lib', 'errors.cjs'));
  for (const message of ['PHANTOM_REQUEST:Connect:http2::failed', 'PHANTOM_ORIGIN:https:443:example.test\nPHANTOM_REQUEST:Connect:http2::failed']) {
    const original = Error(message); Object.defineProperty(original, 'cause', {value: undefined});
    const failure = translated(original);
    assert.equal(failure.code, 'Connect'); assert(Object.hasOwn(failure, 'cause')); assert.equal(failure.cause, undefined);
  }
  assert.equal(typeof PhantomError, 'function');
});

test('a DNS callback descendant can close the provider after actual callback exit', async () => {
  const {DnsResolver, DnsAnswer, owners} = facade();
  const afterExit = deferred();
  let descendant;
  const resolver = new DnsResolver(() => {
    descendant = (async () => {await afterExit.promise; await resolver.close();})();
    return DnsAnswer.negative('no_data');
  });
  try {
    const lookup = owners[0].emit();
    await lookup.done.promise;
    assert.equal(owners[0].entries.size, 0);
    afterExit.resolve();
    await descendant;
    assert.equal(owners[0].closed, true);
  } finally {await resolver.close();}
});

test('idle provider subscription permits collection and explicit close releases the callback reference', () => {
  execFileSync(process.execPath, ['--expose-gc', '-e', `
    const assert = require('node:assert/strict');
    const path = require('node:path');
    const __dirname = ${JSON.stringify(__dirname)};
    const entry = ${JSON.stringify(entry)};
    const {loadFacade} = require(${JSON.stringify(path.join(__dirname, 'load-facade.cjs'))});
    const {setImmediate: turn} = require('node:timers/promises');
    const deferred = ${deferred.toString()};
    const facade = ${facade.toString()};
    async function collected(reference) {
      for (let i = 0; i < 100; i++) {await turn(); global.gc(); await turn(); if (!reference.deref()) return;}
      assert.fail('host reference retained');
    }
    (async () => {
      const api = facade();
      let provider = new api.DnsResolver(() => api.DnsAnswer.negative('no_data'));
      const weak = new WeakRef(provider); provider = undefined;
      await collected(weak);
      for (let i = 0; i < 100 && !api.owners[0].closed; i++) await turn();
      assert.equal(api.owners[0].closed, true);
      let callback = () => api.DnsAnswer.negative('no_data');
      const callbackReference = new WeakRef(callback);
      const closed = new api.DnsResolver(callback); callback = undefined;
      await closed.close(); await collected(callbackReference);
      assert(closed);
    })().catch(error => {console.error(error); process.exitCode = 1;});
  `], {timeout: 15000, stdio: 'pipe'});
});
