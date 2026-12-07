'use strict';

const assert = require('node:assert/strict');
const {execFile, execFileSync} = require('node:child_process');
const {X509Certificate} = require('node:crypto');
const {once} = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const path = require('node:path');
const tls = require('node:tls');
const {test} = require('node:test');
const {setTimeout: delay} = require('node:timers/promises');
const {promisify} = require('node:util');

const {Client, DnsAnswer, DnsResolver, Profile} = require('..');
const native = require('../phantom.node');

const modulePath = require.resolve('..');
const execChild = promisify(execFile);
const resolverScenario = `
  async function exerciseResolver(modulePath, url, mode, report) {
    const assert = require('node:assert/strict');
    const {Client, DnsAnswer, DnsResolver} = require(modulePath);
    let lookups = 0;
    globalThis.retainedResolver = new DnsResolver((host) => {
      assert.equal(host, 'caller-dns.invalid');
      lookups++;
      if (mode === 'blocked') {
        const pending = new Promise(() => {});
        report('lookup entered');
        return pending;
      }
      return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 0});
    }, {timeoutMs: 60000});
    if (mode === 'idle') {
      report('resolver retained');
      return;
    }

    const client = new Client({
      profile: 'chrome-154-windows', route: 'direct', network: {dns: globalThis.retainedResolver},
    });
    const response = await client.get(url, {context: 'raw', protocol: 'http1'});
    assert.equal(lookups, 1);
    assert.equal(await response.text(2), 'ok');
    report('request completed');
  }
`;
const resolverWorker = `
  const {parentPort, workerData} = require('node:worker_threads');
  ${resolverScenario}
  exerciseResolver(workerData.modulePath, workerData.url, workerData.mode, (message) => {
    parentPort.postMessage(message);
  }).catch((error) => {
    parentPort.postMessage({error: String(error)});
    process.exitCode = 1;
  });
`;

async function runChild(source, args, timeout) {
  try {
    return await execChild(process.execPath, ['-e', source, modulePath, ...args], {timeout});
  } catch (error) {
    if (!error.killed) throw error;
    const output = (error.stdout + error.stderr).trim();
    assert.fail(`subprocess did not exit within ${timeout} ms. Output was ${JSON.stringify(output)}`);
  }
}

function runResolverChild(mode, url = '') {
  const source = `
    ${resolverScenario}
    exerciseResolver(process.argv[1], process.argv[2], process.argv[3], console.log)
      .catch((error) => {console.error(error); process.exitCode = 1;});
  `;
  return runChild(source, [url, mode], 10000);
}

function runWorkerScenario(scenario, url = '') {
  const source = `
    const assert = require('node:assert/strict');
    const {once} = require('node:events');
    const {Worker} = require('node:worker_threads');
    const start = (mode) => new Worker(${JSON.stringify(resolverWorker)}, {
      eval: true, workerData: {modulePath: process.argv[1], url: process.argv[2], mode},
    });
    async function expectCleanExit(mode, expectedMessage) {
      const worker = start(mode);
      const messages = [];
      worker.on('message', (message) => {
        messages.push(message);
        console.log(message);
      });
      const [code] = await once(worker, 'exit');
      assert.deepEqual(messages, [expectedMessage]);
      assert.equal(code, 0);
    }
    (async () => {
      ${scenario}
      console.log('worker checks completed');
    })().catch((error) => {console.error(error); process.exitCode = 1;});
  `;
  return runChild(source, [url], 15000);
}

function deferred() {let resolve; const promise = new Promise((done) => {resolve = done;}); return {promise, resolve};}
const options = (resolver, extra = {}) => ({profile: 'chrome-154-windows', route: 'direct', network: {dns: resolver}, ...extra});
const send = (client, url, extra = {}) => client.get(url, {context: 'raw', protocol: 'http1', timeoutMs: 5000, ...extra});
async function origin(t, secure = false) {
  const requests = [], serverNames = [], sockets = new Set();
  const credentials = secure ? {
    key: fs.readFileSync(path.join(__dirname, 'fixtures', 'key.pem')),
    cert: fs.readFileSync(path.join(__dirname, 'fixtures', 'certificate.pem')),
  } : undefined;
  const context = secure ? tls.createSecureContext(credentials) : undefined;
  const server = secure ? http2.createSecureServer({...credentials, SNICallback(host, reply) {
    serverNames.push(host); reply(null, context);
  }}) : http.createServer();
  server.on('request', (request, response) => {requests.push({host: request.headers.host ?? request.headers[':authority'], path: request.url}); response.end('ok');});
  server.on('connection', (socket) => {sockets.add(socket); socket.on('close', () => sockets.delete(socket));});
  server.on('tlsClientError', () => {});
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => {for (const socket of sockets) socket.destroy(); await new Promise((resolve) => server.close(resolve));});
  return {url: `${secure ? 'https' : 'http'}://localhost:${server.address().port}`, requests, serverNames};
}

test('native caller DNS validates direct input before copying and keeps typed absence distinct', () => {
  for (const addresses of [[], Array(1025).fill('127.0.0.1'), ['x'.repeat(65537)], ['127.0.0.1:80'], ['localhost'], ['fe80::1%3']]) {
    assert.throws(() => native.dnsAnswerPositive(addresses, 1));
  }
  for (const ttl of [-1, NaN, Infinity, Number.MAX_VALUE]) assert.throws(() => native.dnsAnswerPositive(['127.0.0.1'], ttl));
  assert.throws(() => native.dnsAnswerNegative('missing', 1));
  assert(native.dnsAnswerPositive(['127.0.0.1', '::1', '127.0.0.1'], 0.0001));
  assert(native.dnsAnswerNegative('no_data'));
});

test('native caller DNS rejects a provider from another environment before client construction', async () => {
  const first = new native.NativeEnvironment(), second = new native.NativeEnvironment();
  const resolver = first.resolver(2000, 8n);
  assert.throws(() => second.client({profile: 'chrome-154-windows', route: 'direct'}, undefined, resolver));
  await resolver.close(1000);
  const configured = first.client({profile: 'chrome-154-windows', route: 'direct'}, undefined, resolver);
  await configured.close(1000);
});

test('caller DNS uses native cache and preserves origin authority across closed-client forks', async (t) => {
  const peer = await origin(t); let calls = 0;
  const resolver = new DnsResolver((host) => {assert.equal(host, 'localhost'); calls++; return DnsAnswer.positive(['127.0.0.1', '127.0.0.1'], {ttlMs: 60000});});
  t.after(() => resolver.close());
  const client = new Client(options(resolver)); t.after(() => client.close());
  for (let i = 0; i < 2; i++) {const response = await send(client, peer.url); assert.equal(await response.text(2), 'ok'); await client.refreshConnections();}
  assert.equal(calls, 1); assert.equal(peer.requests[0].host, new URL(peer.url).host);
  await client.close();
  const child = client.fork(); t.after(() => child.close());
  assert.equal(await (await send(child, peer.url)).text(2), 'ok'); assert.equal(calls, 2);
  const snapshot = await child.exportSession(Buffer.alloc(32, 7));
  const restored = await child.restoreSession(snapshot, Buffer.alloc(32, 7)); t.after(() => restored.close());
  assert.equal(await (await send(restored, peer.url)).text(2), 'ok');
  const callsBeforeClose = calls;
  await resolver.close();
  const cached = child.fork({dns: true}); t.after(() => cached.close());
  assert.equal(await (await send(cached, peer.url)).text(2), 'ok');
  await assert.rejects(send(cached, peer.url.replace('localhost', 'fresh.invalid')), (error) => error.code === 'Connect');
  assert.equal(calls, callsBeforeClose);
});

test('a sparse DNS cache capacity override evicts a different hostname', async (t) => {
  const peer = await origin(t);
  const hosts = [];
  const resolver = new DnsResolver((host) => {
    hosts.push(host);
    return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 60000});
  });
  t.after(() => resolver.close());
  const client = new Client(options(resolver, {network: {dns: resolver, dnsCache: {maxEntries: 1}}}));
  t.after(() => client.close());

  for (const host of ['first.invalid', 'first.invalid', 'second.invalid', 'first.invalid']) {
    const response = await send(client, peer.url.replace('localhost', host));
    assert.equal(await response.text(2), 'ok');
    await client.refreshConnections();
  }
  assert.deepEqual(hosts, ['first.invalid', 'second.invalid', 'first.invalid']);
});

test('enabling DNS cache on an uncached profile requires capacity and TTL', async (t) => {
  const peer = await origin(t);
  const document = Profile.browser('chrome-154-windows').describe();
  document.profile.dns_cache = null;
  const profile = Profile.fromDescription(document);
  let calls = 0;
  const resolver = new DnsResolver(() => {
    calls++;
    return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 60000});
  });
  t.after(() => resolver.close());

  for (const dnsCache of [{maxEntries: 1}, {ttlMs: 60000}]) {
    assert.throws(() => new Client(options(resolver, {profile, network: {dns: resolver, dnsCache}})),
      {code: 'InvalidConfiguration'});
  }

  const uncached = new Client(options(resolver, {profile}));
  t.after(() => uncached.close());
  const cached = new Client(options(resolver, {
    profile, network: {dns: resolver, dnsCache: {maxEntries: 1, ttlMs: 60000}},
  }));
  t.after(() => cached.close());
  for (const [client, expected] of [[uncached, 2], [cached, 3]]) {
    for (let attempt = 0; attempt < 2; attempt++) {
      assert.equal(await (await send(client, peer.url)).text(2), 'ok');
      await client.refreshConnections();
    }
    assert.equal(calls, expected);
  }
});

test('coalesced caller DNS survives one cancelled waiter without cancelling its callback', async (t) => {
  const peer = await origin(t), entered = deferred(), release = deferred(); let calls = 0, signal;
  const resolver = new DnsResolver(async (_host, context) => {calls++; signal = context.signal; entered.resolve(); await release.promise; return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 5000});});
  t.after(() => resolver.close()); t.after(() => release.resolve());
  const client = new Client(options(resolver)); t.after(() => client.close());
  const controller = new AbortController();
  const first = send(client, peer.url, {signal: controller.signal});
  const firstResult = first.then(() => undefined, (error) => error);
  const second = send(client, peer.url);
  await entered.promise; controller.abort();
  assert.equal((await firstResult).code, 'Cancelled'); assert.equal(signal.aborted, false);
  release.resolve(); assert.equal(await (await second).text(2), 'ok'); assert.equal(calls, 1);
});

test('detached cache lookup survives all cancelled waiters and publishes for a shared-cache fork', async (t) => {
  const peer = await origin(t), entered = deferred(), release = deferred(); let calls = 0, signal;
  const resolver = new DnsResolver(async (_host, context) => {calls++; signal = context.signal; entered.resolve(); await release.promise; return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 5000});});
  t.after(() => resolver.close()); t.after(() => release.resolve());
  const client = new Client(options(resolver)); t.after(() => client.close());
  const a = new AbortController(), b = new AbortController();
  const results = [send(client, peer.url, {signal: a.signal}), send(client, peer.url, {signal: b.signal})].map((pending) => pending.then(() => undefined, (error) => error));
  await entered.promise; a.abort(); b.abort(); await Promise.all(results); await client.close();
  assert.equal(signal.aborted, false);
  const child = client.fork({dns: true}); t.after(() => child.close());
  const next = send(child, peer.url); release.resolve();
  assert.equal(await (await next).text(2), 'ok'); assert.equal(calls, 1);
});

test('caller DNS failures preserve the original cause and are not cached', async (t) => {
  for (const original of [Error('private callback cause'), undefined]) {
    let calls = 0; const seen = [];
    const resolver = new DnsResolver(async () => {calls++; throw original;});
    t.after(() => resolver.close());
    const client = new Client(options(resolver, {requestHooks: {onError(context) {seen.push(context.error);}}})); t.after(() => client.close());
    const matchesFailure = (error) => error.code === 'Connect' && Object.hasOwn(error, 'cause') && error.cause === original;
    for (let attempt = 1; attempt <= 2; attempt++) {
      await assert.rejects(send(client, 'http://caller-dns.invalid/'), matchesFailure);
      assert.equal(calls, attempt);
      assert.equal(seen.length, attempt);
      assert(matchesFailure(seen[attempt - 1]));
    }
    await client.close(); await resolver.close();
  }
});

test('caller DNS timeout holds capacity through late callback exit and reports its original late failure', async (t) => {
  const entered = deferred(), cancelled = deferred(), release = deferred(), original = Error('late private failure'); let calls = 0;
  const resolver = new DnsResolver(async (_host, {signal}) => {
    calls++; entered.resolve(); await new Promise((resolve) => signal.addEventListener('abort', resolve, {once: true}));
    cancelled.resolve(); await release.promise; throw original;
  }, {timeoutMs: 100, maxConcurrent: 1});
  t.after(() => resolver.close()); t.after(() => release.resolve());
  const client = new Client(options(resolver)); t.after(() => client.close());
  const request = send(client, 'http://first.invalid/').then(() => undefined, (error) => error);
  await entered.promise; await cancelled.promise; assert.equal((await request).code, 'Connect');
  await assert.rejects(send(client, 'http://second.invalid/'), (error) => error.code === 'Connect'); assert.equal(calls, 1);
  await assert.rejects(resolver.close({timeoutMs: 5}), (error) => error.code === 'Timeout');
  release.resolve(); await assert.rejects(resolver.close(), (error) => error.code === 'Dns' && error.cause === original); await resolver.close();
});

test('typed answer lifetime is not restarted when a delayed callback returns it', async (t) => {
  const peer = await origin(t); let calls = 0;
  const resolver = new DnsResolver(async () => {calls++; const answer = DnsAnswer.positive(['127.0.0.1'], {ttlMs: 1}); await delay(20); return answer;});
  t.after(() => resolver.close()); const client = new Client(options(resolver)); t.after(() => client.close());
  for (let i = 0; i < 2; i++) {assert.equal(await (await send(client, peer.url)).text(2), 'ok'); await client.refreshConnections();}
  assert.equal(calls, 2);
});

test('typed positive zero TTL remains uncacheable with a configured floor and stale grace', async (t) => {
  const peer = await origin(t);
  let calls = 0;
  const resolver = new DnsResolver(() => {
    calls++;
    return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 0});
  });
  t.after(() => resolver.close());
  const client = new Client(options(resolver, {
    network: {dns: resolver, dnsCache: {minRecordTtlMs: 60000, staleGraceMs: 60000}},
  }));
  t.after(() => client.close());

  for (let attempt = 0; attempt < 2; attempt++) {
    assert.equal(await (await send(client, peer.url)).text(2), 'ok');
    await client.refreshConnections();
  }
  assert.equal(calls, 2);
});

test('typed negative answers without a lifetime do not cache or invoke a system fallback', async (t) => {
  let calls = 0;
  const resolver = new DnsResolver(() => {calls++; return DnsAnswer.negative('no_data');});
  t.after(() => resolver.close()); const client = new Client(options(resolver)); t.after(() => client.close());
  for (let i = 0; i < 2; i++) await assert.rejects(send(client, 'http://negative.invalid/'), (error) => error.code === 'Connect');
  assert.equal(calls, 2);
});

test('DNS cache negative TTL overrides cap or disable typed negative retention', async (t) => {
  const document = Profile.browser('chrome-154-windows').describe();
  document.profile.dns_cache.negative_ttl = {seconds: 60, nanoseconds: 0};
  const negativeCacheProfile = Profile.fromDescription(document);

  for (const [name, profile, dnsCache, expectedCalls] of [
    ['inherited profile cap', negativeCacheProfile, undefined, 1],
    ['explicit cap on Chrome', 'chrome-154-windows', {negativeTtlMs: 60000}, 1],
    ['zero cap', negativeCacheProfile, {negativeTtlMs: 0}, 2],
    ['disabled cap', negativeCacheProfile, {negativeTtlMs: null}, 2],
  ]) {
    await t.test(name, async (t) => {
      let calls = 0;
      const resolver = new DnsResolver(() => {
        calls++;
        return DnsAnswer.negative('nxdomain', {ttlMs: 60000});
      });
      t.after(() => resolver.close());
      const network = dnsCache === undefined ? {dns: resolver} : {dns: resolver, dnsCache};
      const client = new Client(options(resolver, {profile, network}));
      t.after(() => client.close());

      for (let attempt = 0; attempt < 2; attempt++) {
        await assert.rejects(send(client, 'http://negative.invalid/'), {code: 'Connect'});
      }
      assert.equal(calls, expectedCalls);
    });
  }
});

test('caller DNS original failures survive dedicated EventSource and WebSocket opening errors', async (t) => {
  const original = Error('private resolver failure'); let calls = 0;
  const resolver = new DnsResolver(() => {calls++; throw original;});
  t.after(() => resolver.close()); const client = new Client(options(resolver)); t.after(() => client.close());
  await assert.rejects(client.eventSource('http://source.invalid/', {protocol: 'http1', maximumReconnects: 0}), (error) => error.code === 'Sse' && error.cause.code === 'Connect' && error.cause.cause === original);
  await assert.rejects(client.websocket('ws://socket.invalid/', {protocol: 'http1'}), (error) => error.code === 'WebSocket' && error.cause === original);
  assert.equal(calls, 2); await client.close(); await resolver.close();
});

test('caller DNS keeps Rust TLS hostname verification and original HTTP2 authority', async (t) => {
  const peer = await origin(t, true), roots = [fs.readFileSync(path.join(__dirname, 'fixtures', 'certificate.der'))]; const hosts = [];
  const certificate = new X509Certificate(roots[0]);
  assert.equal(certificate.checkHost('localhost'), 'localhost');
  assert.equal(certificate.checkHost('wrong.invalid'), undefined);
  const resolver = new DnsResolver((host) => {hosts.push(host); return DnsAnswer.positive(['127.0.0.1'], {ttlMs: 0});});
  t.after(() => resolver.close()); const client = new Client(options(resolver, {additionalRoots: roots})); t.after(() => client.close());
  assert.equal(await (await send(client, peer.url, {protocol: 'http2'})).text(2), 'ok');
  await assert.rejects(send(client, peer.url.replace('localhost', 'wrong.invalid'), {protocol: 'http2'}), (error) => error.code === 'Tls' && error.protocol === 'http2');
  assert.deepEqual(hosts, ['localhost', 'wrong.invalid']);
  assert.deepEqual(peer.serverNames, ['localhost', 'wrong.invalid']);
  assert.deepEqual(peer.requests, [{host: new URL(peer.url).host, path: '/'}]);
});

test('a retained idle caller DNS resolver allows normal process exit', async () => {
  const {stdout} = await runResolverChild('idle');
  assert.equal(stdout.trim(), 'resolver retained');
});

test('caller DNS and HTTP complete without extra JS handles in a subprocess', async (t) => {
  const peer = await origin(t);
  const url = peer.url.replace('localhost', 'caller-dns.invalid');
  const {stdout} = await runResolverChild('request', url);
  assert.equal(stdout.trim(), 'request completed');
  assert.deepEqual(peer.requests, [{host: new URL(url).host, path: '/'}]);
});

test('a Worker with a retained idle caller DNS resolver can exit naturally', async () => {
  const {stdout} = await runWorkerScenario("await expectCleanExit('idle', 'resolver retained');");
  assert.deepEqual(stdout.trim().split(/\r?\n/), ['resolver retained', 'worker checks completed']);
});

test('a Worker blocked in caller DNS can terminate and a fresh Worker can resolve', async (t) => {
  const peer = await origin(t);
  const url = peer.url.replace('localhost', 'caller-dns.invalid');
  const {stdout} = await runWorkerScenario(`
    const blocked = start('blocked');
    const exited = once(blocked, 'exit').then(([code]) => {
      throw new Error('Worker exited before entering DNS with code ' + code);
    });
    const [message] = await Promise.race([once(blocked, 'message'), exited]);
    assert.equal(message, 'lookup entered');
    assert.equal(await blocked.terminate(), 1);
    console.log('blocked worker terminated');
    await expectCleanExit('request', 'request completed');
  `, url);
  assert.deepEqual(stdout.trim().split(/\r?\n/), [
    'blocked worker terminated', 'request completed', 'worker checks completed',
  ]);
  assert.deepEqual(peer.requests, [{host: new URL(url).host, path: '/'}]);
});

test('idle caller DNS owner can be collected after its final public owner disappears', () => {
  execFileSync(process.execPath, ['--expose-gc', '-e', `
    const assert = require('node:assert/strict');
    const {setImmediate: turn} = require('node:timers/promises');
    const {DnsResolver, DnsAnswer} = require(${JSON.stringify(modulePath)});
    (async () => {
      let owner = new DnsResolver(() => DnsAnswer.positive(['127.0.0.1'], {ttlMs: 1}));
      const weak = new WeakRef(owner); owner = undefined;
      for (let i = 0; i < 100; i++) {
        await turn(); global.gc(); await turn();
        if (!weak.deref()) {for (let j = 0; j < 3; j++) {global.gc(); await turn();} return;}
      }
      assert.fail('idle pump retained the public provider');
    })().catch(error => {console.error(error); process.exitCode = 1;});
  `], {timeout: 15000, stdio: 'pipe'});
});
