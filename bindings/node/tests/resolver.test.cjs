'use strict';

const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {X509Certificate} = require('node:crypto');
const {once} = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const path = require('node:path');
const tls = require('node:tls');
const {test} = require('node:test');
const {setTimeout: delay} = require('node:timers/promises');
const {Client, DnsAnswer, DnsResolver} = require('..');
const native = require('../phantom.node');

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

test('caller DNS failures retain identical original values for coalesced callers and error observers', async (t) => {
  for (const original of [Error('private callback cause'), undefined]) {
    const entered = deferred(), release = deferred(); let calls = 0; const seen = [];
    const resolver = new DnsResolver(async () => {calls++; entered.resolve(); await release.promise; throw original;});
    t.after(() => resolver.close()); t.after(() => release.resolve());
    const client = new Client(options(resolver, {requestHooks: {onError(context) {seen.push(context.error);}}})); t.after(() => client.close());
    const request = () => send(client, 'http://caller-dns.invalid/').then(() => assert.fail('must fail'), (error) => error);
    const first = request(), second = request(); await entered.promise; release.resolve();
    for (const error of await Promise.all([first, second])) {assert.equal(error.code, 'Connect'); assert(Object.hasOwn(error, 'cause')); assert.equal(error.cause, original);}
    assert.equal(calls, 1); assert.equal(seen.length, 2);
    for (const error of seen) {assert(Object.hasOwn(error, 'cause')); assert.equal(error.cause, original);}
    await request(); assert.equal(calls, 2); await client.close(); await resolver.close();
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

test('typed negative answers without a lifetime do not cache or invoke a system fallback', async (t) => {
  let calls = 0;
  const resolver = new DnsResolver(() => {calls++; return DnsAnswer.negative('no_data');});
  t.after(() => resolver.close()); const client = new Client(options(resolver)); t.after(() => client.close());
  for (let i = 0; i < 2; i++) await assert.rejects(send(client, 'http://negative.invalid/'), (error) => error.code === 'Connect');
  assert.equal(calls, 2);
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

test('idle caller DNS owner can be collected after its final public owner disappears', () => {
  const modulePath = require.resolve('..');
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
