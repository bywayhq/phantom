'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { test: run } = require('node:test');
const { Worker } = require('node:worker_threads');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { Client, AttemptBudget, HeaderHookContext, PhantomError, profiles } = require('..');
const test = (name, action) => run(name, { timeout: 30000 }, action);

const profile = process.platform === 'win32'
  ? 'chrome/154.0.8037.97/windows-11-26200/r1'
  : process.platform === 'darwin' ? 'chrome/154.0.8037.95/macos-15.5-arm64/r1'
  : 'chrome/154.0.8037.57/android-17-pixel7-emulator/r1';
const request = { method: 'GET', protocol: 'http1', context: 'raw', timeoutMs: 5000 };
const makeClient = (options = {}) => new Client({ profile, route: 'direct', ...options });
const code = (expected) => (error) => error instanceof PhantomError && error.code === expected;

async function peer(t, handler) {
  const server = http.createServer(handler);
  const sockets = new Set();
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  });
  return { server, url: `http://127.0.0.1:${server.address().port}` };
}

test('CJS and ESM share the native catalog and classes', async () => {
  const esm = await import('../index.mjs');
  assert.equal(esm.Client, Client);
  assert.equal(esm.AttemptBudget, AttemptBudget);
  assert.equal(esm.HeaderHookContext, HeaderHookContext);
  assert.equal('_trackHeaderPump' in Client.prototype, false);
  assert.equal('_finish' in HeaderHookContext.prototype, false);
  assert.ok(profiles().includes(profile));
  assert.deepEqual(esm.profiles(), profiles());
});

test('reports successful status and looks up ordered response header bytes', async (t) => {
  const { url } = await peer(t, (req, res) => {
    const status = req.url === '/ok' ? 299 : 300;
    res.writeHead(status, ['X-Duplicate', 'first', 'X-Other', 'middle', 'x-duplicate', '\x80']);
    res.end();
  });
  const client = makeClient();
  t.after(() => client.close());

  const success = await client.request(url + '/ok', request);
  success.close();
  assert.equal(success.ok, true);
  assert.deepEqual(success.headerValues('missing'), []);
  assert.throws(() => success.headerValues('bad name'), { code: 'ERR_INVALID_HTTP_TOKEN' });

  const values = success.headerValues('X-DuPLiCate');
  assert.deepEqual(values, [Buffer.from('first'), Buffer.from([0x80])]);
  values[0].fill(0);
  assert.deepEqual(success.headerValues('x-duplicate'), [Buffer.from('first'), Buffer.from([0x80])]);

  const other = await client.request(url + '/other', request);
  other.close();
  assert.equal(other.status, 300);
  assert.equal(other.ok, false);
});

test('reuses connections and preserves ordered duplicate byte fields and owned uploads', async (t) => {
  const observed = [];
  const { url } = await peer(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    observed.push({ port: req.socket.remotePort, headers: req.rawHeaders, body: Buffer.concat(chunks) });
    res.writeHead(200, ['X-First', 'one', 'X-Dup', 'a', 'X-Last', 'z', 'X-Dup', 'b']);
    res.end(Buffer.from([0, 255, 1]));
  });
  const client = makeClient();
  t.after(() => client.close());
  const value = Buffer.from([0x80]);
  const body = Buffer.from('original');
  const pending = client.request(url, {
    ...request, method: 'POST', body,
    headers: [{ name: 'X-Dup', value }, { name: 'X-Other', value: Buffer.from('middle') }, { name: 'X-Dup', value: Buffer.from('last') }],
  });
  body.fill(120); value[0] = 0x79;
  const response = await pending;
  assert.deepEqual(await response.bytes(3), Buffer.from([0, 255, 1]));
  const ordered = response.headers.filter(({ name }) => name.startsWith('X-'));
  assert.ok(ordered.every(({sensitive}) => sensitive === false));
  assert.deepEqual(ordered.map(({ name, value }) => [name, value.toString()]), [['X-First', 'one'], ['X-Dup', 'a'], ['X-Last', 'z'], ['X-Dup', 'b']]);
  assert.equal(observed[0].body.toString(), 'original');
  const index = observed[0].headers.indexOf('X-Dup');
  assert.deepEqual(observed[0].headers.slice(index, index + 6), ['X-Dup', '\x80', 'X-Other', 'middle', 'X-Dup', 'last']);
  const second = await client.request(url, request);
  await second.bytes(3);
  assert.equal(observed[0].port, observed[1].port);
});

test('native attempt budgets atomically gate concurrent sends and stay independent', async (t) => {
  let received = 0;
  const { url } = await peer(t, (_req, res) => { received++; res.end('ok'); });
  const client = makeClient();
  t.after(() => client.close());
  const budget = new AttemptBudget(1);
  const outcomes = await Promise.allSettled([0, 1].map(() => client.request(url, { ...request, attemptBudget: budget })));
  const successful = outcomes.filter(({ status }) => status === 'fulfilled');
  assert.equal(successful.length, 1);
  const rejected = outcomes.find(({ status }) => status === 'rejected');
  assert.match(rejected.reason.code, /AttemptBudget/);
  assert.equal(budget.remaining, 0);
  assert.equal(received, 1);
  await successful[0].value.bytes(2);
  const independent = await client.request(url, { ...request, attemptBudget: new AttemptBudget(1) });
  await independent.bytes(2);
  assert.equal(received, 2);
});

test('external admissions and concurrent native sends spend the same allowance', async (t) => {
  let received = 0;
  const {url} = await peer(t, (_req, res) => { received++; res.end('ok'); });
  const client = makeClient();
  const other = makeClient();
  t.after(() => client.close());
  t.after(() => other.close());
  const budget = new AttemptBudget(13);
  budget.tryAdmit();
  await (await client.request(url, {...request, attemptBudget: budget})).bytes(2);
  assert.equal(budget.remaining, 11);
  const outcomes = await Promise.allSettled(Array.from({length: 16}, async (_, index) => {
    await Promise.resolve();
    if (index % 2 === 0) { budget.tryAdmit(); return 'external'; }
    const owner = index % 4 === 1 ? client : other;
    await (await owner.request(url, {...request, attemptBudget: budget})).bytes(2);
    return 'http';
  }));
  const admitted = outcomes.filter(({status}) => status === 'fulfilled');
  assert.equal(admitted.length, 11);
  for (const outcome of outcomes.filter(({status}) => status === 'rejected')) {
    assert.ok(code('AttemptBudgetExhausted')(outcome.reason));
  }
  assert.equal(received, 1 + admitted.filter(({value}) => value === 'http').length);
  assert.equal(budget.remaining, 0);
  const before = received;
  assert.throws(() => budget.tryAdmit(), code('AttemptBudgetExhausted'));
  await assert.rejects(client.request(url, {...request, attemptBudget: budget}), code('AttemptBudgetExhausted'));
  assert.equal(received, before);
  const independent = new AttemptBudget(2);
  independent.tryAdmit();
  await (await client.request(url, {...request, attemptBudget: independent})).bytes(2);
  assert.equal(independent.remaining, 0);
  assert.equal(received, before + 1);
});

test('attempt counts preserve exact values above u32 and the safe-number boundary', () => {
  for (const maximum of [0, 1, 0x100000000, Number.MAX_SAFE_INTEGER]) {
    const budget = new AttemptBudget(maximum);
    assert.equal(budget.remaining, maximum);
    if (maximum === 0) assert.throws(() => budget.tryAdmit(), code('AttemptBudgetExhausted'));
    else { budget.tryAdmit(); assert.equal(budget.remaining, maximum - 1); }
  }
  const crossing = new AttemptBudget(9007199254740993n);
  assert.equal(crossing.remaining, 9007199254740993n);
  crossing.tryAdmit();
  assert.equal(crossing.remaining, 9007199254740992n);
  crossing.tryAdmit();
  assert.equal(crossing.remaining, Number.MAX_SAFE_INTEGER);
  const maximum = new AttemptBudget(0xffffffffffffffffn);
  assert.equal(maximum.remaining, 0xffffffffffffffffn);
  maximum.tryAdmit();
  assert.equal(maximum.remaining, 0xfffffffffffffffen);
});

test('invalid or unsupported attempt counts fail before creating an allowance', () => {
  for (const value of [-1, -1n, 0.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1,
    '1', true, null, undefined, {}, Object(1n), 1n << 64n]) {
    assert.throws(() => new AttemptBudget(value), code('InvalidArgument'));
  }
  const {NativeAttemptBudget} = require('../phantom.node');
  for (const value of [-1n, 1n << 64n]) {
    assert.throws(() => new NativeAttemptBudget(value), /PHANTOM:InvalidArgument:/);
  }
  const empty = new NativeAttemptBudget(0n);
  assert.equal(empty.remaining, 0);
  assert.throws(() => empty.tryAdmit(), /PHANTOM:AttemptBudgetExhausted:/);
});

test('compiled navigation headers remain protocol-specific and response encoding stays explicit', async (t) => {
  let fields;
  const encoded = require('node:zlib').gzipSync('encoded body');
  const {url} = await peer(t, (req, res) => {
    fields = req.headers;
    res.writeHead(200, {'Content-Encoding': 'gzip'});
    res.end(encoded);
  });
  const client = makeClient();
  t.after(() => client.close());
  // The macOS navigation template requires a caller-owned User-Agent.
  const userAgent = 'Phantom-Node-Test Chrome/154.0.0.0';
  const response = await client.request(url, {
    ...request, context: 'navigation',
    headers: [{name: 'User-Agent', value: Buffer.from(userAgent)}],
  });
  assert.equal(fields['user-agent'], userAgent);
  assert.match(fields['user-agent'], /Chrome\/154\./);
  assert.equal(fields.priority, undefined);
  assert.deepEqual(await response.bytes(encoded.length), encoded);
});

test('native cookies and explicit authenticated forward proxy remain isolated', async (t) => {
  let observed;
  const authentication = [];
  const { url } = await peer(t, (req, res) => {
    observed = req;
    if (req.url.startsWith('http://')) {
      authentication.push(req.headers['proxy-authorization']);
      if (!req.headers['proxy-authorization']) {
        res.writeHead(407, {'Proxy-Authenticate': 'Basic realm="loopback"'});
        res.end();
        return;
      }
    }
    res.setHeader('Set-Cookie', 'peer=yes; Path=/'); res.end('ok');
  });
  const client = makeClient({ cookies: true });
  t.after(() => client.close());
  client.setCookie(url, 'caller=yes; Path=/');
  let response = await client.request(url, request);
  await response.bytes(2);
  assert.equal(observed.headers.cookie, 'caller=yes');
  assert.match(client.cookieValue(url), /peer=yes/);
  const proxy = makeClient({ route: 'proxy', proxy: url, proxyUsername: 'user', proxyPassword: 'password' });
  t.after(() => proxy.close());
  response = await proxy.request('http://origin.invalid/path', request);
  await response.bytes(2);
  assert.equal(observed.url, 'http://origin.invalid/path');
  assert.equal(observed.headers['proxy-authorization'], `Basic ${Buffer.from('user:password').toString('base64')}`);
  assert.deepEqual(authentication, [undefined, `Basic ${Buffer.from('user:password').toString('base64')}`]);
  assert.equal(observed.headers.cookie, undefined);
});

test('pull reads remain bounded, reject overlap and release capacity on iterator return', async (t) => {
  let release;
  const { url } = await peer(t, (_req, res) => {
    res.writeHead(200); res.flushHeaders();
    release = () => res.end('abcdefghij');
  });
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  const response = await client.request(url, request);
  await assert.rejects(client.request(url, request), code('Capacity'));
  const read = response.read(3);
  await assert.rejects(response.read(3), code('ConcurrentRead'));
  release();
  assert.equal((await read).toString(), 'abc');
  assert.equal((await response.read(3)).toString(), 'def');
  await response[Symbol.asyncIterator]().return();
  const next = await client.request(url, request);
  await next[Symbol.asyncIterator]().return();
});

test('bounded collection refuses overflow and never blocks another client', async (t) => {
  const { url } = await peer(t, (_req, res) => res.end('0123456789'));
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  const response = await client.request(url, request);
  await assert.rejects(response.bytes(9), code('ResponseBodyLimit'));
  assert.equal((await (await client.request(url, request)).bytes(10)).length, 10);
});

test('native collection honors zero, exact and large bounds and the remaining cursor', async (t) => {
  const payload = Buffer.alloc(131075, 0x61);
  const { url } = await peer(t, (req, res) => res.end(
    req.url === '/empty' ? '' : req.url === '/tiny' ? 'ok' : payload,
  ));
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  for (const bound of [0, 0xffffffff]) {
    assert.deepEqual(await (await client.request(url + '/empty', request)).bytes(bound), Buffer.alloc(0));
  }
  assert.equal((await (await client.request(url + '/tiny', request)).bytes(0xffffffff)).toString(), 'ok');
  let response = await client.request(url, request);
  assert.deepEqual(await response.bytes(payload.length), payload);
  assert.deepEqual(await response.bytes(0), Buffer.alloc(0));
  response = await client.request(url, request);
  assert.deepEqual(await response.read(3), payload.subarray(0, 3));
  assert.deepEqual(await response.bytes(payload.length - 3), payload.subarray(3));
  assert.equal(await response.read(), null);
  response = await client.request(url + '/tiny', request);
  await assert.rejects(response.bytes(0), code('ResponseBodyLimit'));
});

test('bytesInto copies the remaining body into a reusable view only after success', async (t) => {
  const payload = Buffer.alloc(1 << 20, 42);
  const { url } = await peer(t, (_req, res) => res.end(payload));
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  const buffer = Buffer.alloc(payload.length + 2, 99);
  const destination = buffer.subarray(1, -1);
  const tooSmall = await client.request(url, request);
  await assert.rejects(tooSmall.bytesInto(destination.subarray(1)), code('ResponseBodyLimit'));
  assert.ok(buffer.every(byte => byte === 99));
  const response = await client.request(url, request);
  response.bytes = async () => destination;
  await response.read(1);
  assert.equal(await response.bytesInto(destination), payload.length - 1);
  assert.deepEqual(destination.subarray(0, -1), payload.subarray(1));
  assert.equal(buffer[0], 99);
  assert.equal(destination.at(-1), 99);
  assert.equal(buffer.at(-1), 99);
  assert.equal(response.trailers.state, 'complete');
  assert.equal(await response.bytesInto(new Uint8Array(0)), 0);
  const next = await client.request(url, request);
  assert.equal(await next.bytesInto(destination), payload.length);
  assert.deepEqual(destination, payload);
});

test('bytesInto validates destination storage before and after collection', async (t) => {
  let release;
  const { url } = await peer(t, (_req, res) => {
    res.write('a');
    release = () => res.end('b');
  });
  const client = makeClient();
  t.after(() => client.close());
  const response = await client.request(url, request);
  const detached = new Uint8Array(2);
  detached.buffer.transfer();
  for (const invalid of [null, 1, new Uint16Array(2), detached, new Uint8Array(new SharedArrayBuffer(2)),
    new Uint8Array(new ArrayBuffer(2, {maxByteLength: 4}))]) {
    await assert.rejects(response.bytesInto(invalid), code('InvalidArgument'));
  }
  const destination = new Uint8Array(2);
  const pending = response.bytesInto(destination);
  await assert.rejects(response.read(), code('ConcurrentRead'));
  const transferred = destination.buffer.transfer();
  release();
  await assert.rejects(pending, code('InvalidArgument'));
  assert.deepEqual(new Uint8Array(transferred), new Uint8Array(2));
  assert.equal(response.trailers.state, 'complete');
});

test('a native collection holds one reader until all remaining frames arrive', async (t) => {
  let release;
  const { url } = await peer(t, (_req, res) => {
    res.write('prefix');
    release = () => res.end('suffix');
  });
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  const response = await client.request(url, request);
  assert.equal((await response.read(2)).toString(), 'pr');
  const collection = response.bytes(10);
  await assert.rejects(response.read(), code('ConcurrentRead'));
  await assert.rejects(client.request(url, request), code('Capacity'));
  release();
  assert.equal((await collection).toString(), 'efixsuffix');
  const next = await client.request(url, request);
  next.close();
});

test('explicit close interrupts a pending collection and releases admission', async (t) => {
  const { url } = await peer(t, (req, res) => {
    if (req.url === '/healthy') return res.end('ok');
    res.write('prefix');
  });
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  const response = await client.request(url, request);
  const collection = response.bytes(100);
  response.close();
  await assert.rejects(collection, code('Cancelled'));
  assert.equal((await (await client.request(url + '/healthy', request)).bytes(2)).toString(), 'ok');
});

test('text uses a byte bound, strict UTF-8 and the remaining body cursor', async (t) => {
  const payload = Buffer.from('\ufeffh\u00e9\ud83d\ude80');
  const { url } = await peer(t, (req, res) => res.end(req.url === '/empty' ? '' : payload));
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  let response = await client.request(url, request);
  assert.equal(await response.text(payload.length), 'h\u00e9\ud83d\ude80');
  assert.equal(await response.text(0), '');
  response = await client.request(url, request);
  await assert.rejects(response.text(payload.length - 1), code('ResponseBodyLimit'));
  response = await client.request(url, request);
  assert.deepEqual(await response.read(3), Buffer.from([0xef, 0xbb, 0xbf]));
  assert.equal(await response.text(payload.length - 3), 'h\u00e9\ud83d\ude80');
  response = await client.request(url + '/empty', request);
  assert.equal(await response.text(0), '');
  response = await client.request(url, request);
  await assert.rejects(response.text(), code('InvalidArgument'));
  await assert.rejects(response.text(-1), code('InvalidArgument'));
  assert.equal(await response.text(payload.length), 'h\u00e9\ud83d\ude80');
});

test('text preserves embedded NUL and removes exactly one UTF-8 BOM', async (t) => {
  const payload = Buffer.from('\ufeff\ufeffa\0b');
  const { url } = await peer(t, (req, res) => res.end(payload));
  const client = makeClient();
  t.after(() => client.close());
  const response = await client.request(url, request);
  assert.equal(await response.text(payload.length), '\ufeffa\0b');
});

test('JSON returns parsed values without content-type or status coercion', async (t) => {
  const cases = [
    ['null', null], ['true', true], ['42', 42], ['"text"', 'text'],
    ['[1,"two"]', [1, 'two']], ['{"answer":42}', { answer: 42 }],
  ];
  const { url } = await peer(t, (req, res) => {
    res.writeHead(503, { 'Content-Type': 'text/plain' });
    res.end('\ufeff' + cases[Number(req.url.slice(1))][0]);
  });
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  for (const [index, [source, expected]] of cases.entries()) {
    const response = await client.request(`${url}/${index}`, request);
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(Buffer.byteLength(source) + 3), expected);
    await assert.rejects(response.json(0), code('JsonDecode'));
  }
});

test('text and JSON failures are redacted and release body admission', async (t) => {
  const secret = 'private-response-sentinel';
  const payloads = {
    '/utf8': Buffer.concat([Buffer.from(secret), Buffer.from([0xff])]),
    '/json': Buffer.from(secret),
    '/valid': Buffer.from('{"ok":true}'),
  };
  const { url } = await peer(t, (req, res) => res.end(payloads[req.url]));
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  for (const [pathname, method, expected] of [
    ['/utf8', 'text', 'TextDecode'], ['/utf8', 'json', 'TextDecode'],
    ['/json', 'json', 'JsonDecode'], ['/valid', 'json', 'ResponseBodyLimit'],
  ]) {
    const response = await client.request(url + pathname, request);
    await assert.rejects(response[method](pathname === '/valid' ? 0 : 100), (error) => {
      assert.ok(code(expected)(error));
      assert.ok(!String(error).includes(secret));
      return true;
    });
    assert.deepEqual(await (await client.request(url + '/valid', request)).json(11), { ok: true });
  }
});

test('abort stays attached after response head and cancels an idle body', async (t) => {
  const { url } = await peer(t, (_req, res) => { res.writeHead(200); res.flushHeaders(); });
  const client = makeClient({ maximumActiveRequests: 1 });
  t.after(() => client.close());
  const controller = new AbortController();
  controller.signal.addEventListener('abort', (event) => event.stopImmediatePropagation());
  const response = await client.request(url, { ...request, signal: controller.signal });
  controller.abort();
  await assert.rejects(response.read(), code('Cancelled'));
  const next = await client.request(url, request);
  next.close();
});

test('aborting pending setup and body reads rejects without affecting independent requests', async (t) => {
  let heads;
  const { url } = await peer(t, (req, res) => {
    if (req.url === '/healthy') return res.end('ok');
    if (req.url === '/body') { res.writeHead(200); res.flushHeaders(); }
    heads?.();
  });
  const client = makeClient();
  t.after(() => client.close());
  for (const pathname of ['/setup', '/body']) {
    const controller = new AbortController();
    const seen = new Promise((resolve) => { heads = resolve; });
    const pending = client.request(url + pathname, { ...request, signal: controller.signal });
    await seen;
    const operation = pathname === '/body' ? (await pending).read() : pending;
    controller.abort();
    await assert.rejects(operation, code('Cancelled'));
    assert.equal((await (await client.request(url + '/healthy', request)).bytes(2)).toString(), 'ok');
  }
});

test('one total deadline covers pending response body completion', async (t) => {
  const { url } = await peer(t, (_req, res) => { res.writeHead(200); res.flushHeaders(); });
  const client = makeClient();
  t.after(() => client.close());
  for (const method of ['read', 'bytes']) {
    const response = await client.request(url, { ...request, timeoutMs: 1000 });
    await assert.rejects(response[method](100), code('Timeout'));
  }
});

test('text and JSON retain native deadlines and concurrent-read failures', async (t) => {
  const responses = new Map();
  const { url } = await peer(t, (req, res) => {
    res.writeHead(200);
    res.flushHeaders();
    responses.set(req.url, res);
  });
  const client = makeClient();
  t.after(() => client.close());

  for (const method of ['text', 'json']) {
    const response = await client.request(url, { ...request, timeoutMs: 1000 });
    await assert.rejects(response[method](100), code('Timeout'));

    const pathname = '/' + method;
    const overlapping = await client.request(url + pathname, request);
    const received = assert.doesNotReject(async () => {
      const parts = [];
      let remaining = Buffer.byteLength('still readable');
      while (remaining > 0) {
        const part = await overlapping.read(remaining);
        assert.notEqual(part, null, 'body ended before the peer payload');
        parts.push(part);
        remaining -= part.length;
      }
      assert.equal(Buffer.concat(parts).toString(), 'still readable');
    });
    await assert.rejects(overlapping[method](100), code('ConcurrentRead'));
    responses.get(pathname).write('still readable');
    await received;

    const cancelled = assert.rejects(overlapping.read(), code('Cancelled'));
    overlapping.close();
    await cancelled;
  }
});

test('file uploads use bounded one-shot streams and reject metadata beyond the caller limit', async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'phantom-node-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const filename = path.join(directory, 'upload.bin');
  const payload = Buffer.alloc(131075, 0x61);
  await fs.writeFile(filename, payload);
  let received;
  const { url } = await peer(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    received = Buffer.concat(chunks);
    res.end('ok');
  });
  const client = makeClient();
  t.after(() => client.close());
  const response = await client.request(url, { ...request, method: 'POST', file: { path: filename, maximumBytes: payload.length } });
  await response.bytes(2);
  assert.deepEqual(received, payload);
  await assert.rejects(client.request(url, { ...request, method: 'POST', file: { path: filename, maximumBytes: 1 } }), code('InputLimit'));
});

test('abort interrupts an unfinished request and destroy cancels an idle body', async (t) => {
  let uploading;
  let resolveUpload;
  const uploadSeen = new Promise((resolve) => { resolveUpload = resolve; });
  const { url } = await peer(t, (req, res) => {
    if (req.url === '/upload') { uploading = req; req.pause(); resolveUpload(); }
    else if (req.url === '/idle') { res.writeHead(200); res.flushHeaders(); }
    else res.end('ok');
  });
  const client = makeClient();
  t.after(() => client.close());
  const controller = new AbortController();
  const pending = client.request(url + '/upload', { ...request, method: 'POST', body: Buffer.alloc(8 * 1024 * 1024), signal: controller.signal });
  await uploadSeen;
  assert.equal(uploading.complete, false);
  controller.abort();
  await assert.rejects(pending, code('Cancelled'));
  assert.equal((await (await client.request(url + '/healthy', request)).bytes(2)).toString(), 'ok');
  const idle = await client.request(url + '/idle', request);
  await client.destroy();
  await assert.rejects(idle.read(), code('Cancelled'));
});

test('graceful close leaves an admitted body usable after timeout and rejects new work', async (t) => {
  let held;
  const {url} = await peer(t, (_req, res) => {held = res; res.writeHead(200); res.flushHeaders();});
  const client = makeClient(); t.after(() => client.destroy());
  const response = await client.get(url, request);
  await assert.rejects(client.close({timeoutMs: 0}), code('Timeout'));
  await assert.rejects(client.get(url, request), code('ClientClosed'));
  const closing = client.close();
  held.end('complete');
  assert.equal(await response.text(8), 'complete');
  await closing;
});

test('graceful close drains an admitted file request before shutting down transport', async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'phantom-node-drain-'));
  t.after(() => fs.rm(directory, {recursive: true, force: true}));
  const filename = path.join(directory, 'body');
  await fs.writeFile(filename, 'file body');
  let received;
  const {url} = await peer(t, async (req, res) => {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    received = Buffer.concat(chunks).toString(); res.end('ok');
  });
  const client = makeClient(); t.after(() => client.destroy());
  const pending = client.post(url, {...request, method: 'POST', file: {path: filename, maximumBytes: 9}});
  const closing = client.close();
  const response = await pending;
  assert.equal(await response.text(2), 'ok');
  await closing;
  assert.equal(received, 'file body');
});

test('invalid inputs produce typed redacted errors and explicit shutdown rejects new work', async () => {
  assert.throws(() => makeClient({ profile: 'secret-profile' }), (error) => code('UnknownProfile')(error) && !error.message.includes('secret-profile'));
  const client = makeClient();
  await assert.rejects(client.request('http://secret.invalid', { ...request, protocol: 'secret-protocol' }), (error) => code('InvalidProtocol')(error) && !error.message.includes('secret'));
  await assert.rejects(client.request('http://127.0.0.1', undefined), code('InvalidArgument'));
  await assert.rejects(client.request('http://127.0.0.1', { ...request, signal: {} }), code('InvalidArgument'));
  const shared = new Uint8Array(new SharedArrayBuffer(4));
  await assert.rejects(client.request('http://127.0.0.1', { ...request, body: shared }), code('InvalidArgument'));
  const hidden = Buffer.from(new SharedArrayBuffer(4));
  Object.defineProperty(hidden, 'buffer', {value: new ArrayBuffer(4)});
  await assert.rejects(client.request('http://127.0.0.1', { ...request, body: hidden }), code('InvalidArgument'));
  const foreign = require('node:vm').runInNewContext('new SharedArrayBuffer(4)');
  await assert.rejects(client.request('http://127.0.0.1', { ...request, body: Buffer.from(foreign) }), code('InvalidArgument'));
  await client.close();
  await assert.rejects(client.request('http://127.0.0.1', request), code('ClientClosed'));
});

test('Worker teardown cancels its native work without closing another environment', async (t) => {
  const { url } = await peer(t, (req, res) => {
    if (req.url === '/healthy') res.end('ok');
    else { res.writeHead(200); res.flushHeaders(); }
  });
  const worker = new Worker(`
    const { parentPort, workerData } = require('node:worker_threads');
    const { Client } = require(workerData.module);
    (async () => {
      const client = new Client({profile: workerData.profile, route: 'direct'});
      const response = await client.request(workerData.url, workerData.request);
      parentPort.postMessage('ready');
      await response.read();
    })().catch(error => parentPort.postMessage({error: error.code}));
  `, { eval: true, workerData: { module: path.resolve(__dirname, '..'), profile, url, request } });
  t.after(() => worker.terminate());
  assert.deepEqual(await once(worker, 'message'), ['ready']);
  await worker.terminate();
  const client = makeClient();
  t.after(() => client.close());
  assert.equal((await (await client.request(url + '/healthy', request)).bytes(2)).toString(), 'ok');
});

test('a fresh Worker reloads after the last native environment terminates pending work', async () => {
  const source = `
    const assert = require('node:assert/strict');
    const http = require('node:http');
    const { once } = require('node:events');
    const { Worker } = require('node:worker_threads');
    const modulePath = process.argv[1];
    const profile = process.argv[2];
    const sockets = new Set();
    const closures = [];
    let sawSetup;
    const setup = new Promise(resolve => { sawSetup = resolve; });
    const server = http.createServer((req, res) => {
      if (req.url === '/healthy') { res.end('ok'); return; }
      closures.push(once(req.socket, 'close', {signal: AbortSignal.timeout(5000)}));
      if (req.url === '/setup') sawSetup();
      else { res.writeHead(200); res.flushHeaders(); }
    });
    server.on('connection', socket => {
      sockets.add(socket); socket.on('close', () => sockets.delete(socket));
    });
    const workerSource = \`
      const {parentPort, workerData} = require('node:worker_threads');
      const {Client} = require(workerData.modulePath);
      (async () => {
        const client = new Client({profile: workerData.profile, route: 'direct'});
        const options = {method: 'GET', protocol: 'http1', context: 'raw', timeoutMs: 10000};
        if (workerData.pending) {
          // The Android profile admits one HTTP/1 request per origin. Keep both
          // operations pending without making the body request wait for setup.
          const setupClient = new Client({profile: workerData.profile, route: 'direct'});
          const setup = setupClient.request(workerData.url + '/setup', options);
          const body = await client.request(workerData.url + '/body', options);
          const read = body.read();
          parentPort.postMessage('pending');
          await Promise.all([setup, read]);
          throw new Error('unfinished requests unexpectedly completed');
        }
        const response = await client.request(workerData.url + '/healthy', options);
        const value = (await response.bytes(2)).toString();
        await client.close();
        parentPort.postMessage(value);
      })().catch(error => { console.error(error); process.exitCode = 1; });
    \`;
    (async () => {
      const timer = setTimeout(() => { console.error('Worker reload control timed out'); process.exit(1); }, 15000);
      timer.unref();
      const workers = [];
      try {
        assert.equal(require.cache[require.resolve(modulePath)], undefined);
        server.listen(0, '127.0.0.1'); await once(server, 'listening');
        const url = 'http://127.0.0.1:' + server.address().port;
        const first = new Worker(workerSource, {eval: true, workerData: {modulePath, profile, url, pending: true}});
        workers.push(first);
        assert.deepEqual(await once(first, 'message'), ['pending']);
        await setup;
        assert.equal(closures.length, 2);
        await first.terminate();
        await Promise.all(closures);
        const second = new Worker(workerSource, {eval: true, workerData: {modulePath, profile, url, pending: false}});
        workers.push(second);
        const exited = once(second, 'exit');
        assert.deepEqual(await once(second, 'message'), ['ok']);
        assert.deepEqual(await exited, [0]);
        assert.equal(require.cache[require.resolve(modulePath)], undefined);
        assert.equal(Object.keys(require.cache).some(name => name.endsWith('phantom.node')), false);
        console.log('worker-only reload ok');
      } finally {
        for (const worker of workers) await worker.terminate();
        for (const socket of sockets) socket.destroy();
        await new Promise(resolve => server.close(resolve));
        clearTimeout(timer);
      }
    })().catch(error => { console.error(error); process.exitCode = 1; });
  `;
  const {stdout, stderr} = await promisify(execFile)(process.execPath, ['-e', source, path.resolve(__dirname, '..'), profile], {timeout: 20000});
  assert.equal(stdout.trim(), 'worker-only reload ok');
  assert.equal(stderr, '');
});

test('a live response retains its client across forced garbage collection', async () => {
  const source = `
    const assert = require('node:assert/strict');
    const http = require('node:http');
    const { once } = require('node:events');
    const { setImmediate } = require('node:timers/promises');
    const { Client } = require(process.argv[1]);
    (async () => {
      let finish;
      const server = http.createServer((_req, res) => {
        res.writeHead(200); res.flushHeaders(); finish = () => res.end('alive');
      });
      server.listen(0, '127.0.0.1'); await once(server, 'listening');
      let client = new Client({profile: process.argv[2], route: 'direct'});
      const response = await client.request('http://127.0.0.1:' + server.address().port,
        {method: 'GET', protocol: 'http1', context: 'raw', timeoutMs: 5000});
      const weak = new WeakRef(client);
      client = null;
      for (let i = 0; i < 10; i++) { global.gc(); await setImmediate(); }
      assert.ok(weak.deref(), 'response must retain its client');
      finish();
      assert.equal((await response.bytes(5)).toString(), 'alive');
      await new Promise(resolve => server.close(resolve));
    })().catch(error => { console.error(error); process.exitCode = 1; });
  `;
  await promisify(execFile)(process.execPath, ['--expose-gc', '-e', source, path.resolve(__dirname, '..'), profile], { timeout: 20000 });
});

test('direct native state, byte and redirect inputs enforce typed bounds and ownership', async (t) => {
  const native = require('../phantom.node');
  for (const mask of [-1, 1.5, NaN, Infinity, 8, 2 ** 32 + 1]) {
    assert.throws(() => new native.NativeHeaderHooks(0, false, mask), /PHANTOM:InvalidArgument:/);
  }
  for (let mask = 0; mask <= 7; mask++) {
    const hooks = new native.NativeHeaderHooks(0, false, mask); hooks.stop(); hooks.settled();
  }
  const environment = new native.NativeEnvironment();
  const invalidKeyBacking = new ArrayBuffer(4), invalidKey = Buffer.from(invalidKeyBacking);
  structuredClone(invalidKeyBacking, {transfer: [invalidKeyBacking]});
  for (const input of [Buffer.from(new SharedArrayBuffer(4)), invalidKey]) {
    assert.throws(() => native.clientCertificatePem(input, Buffer.alloc(1)), /PHANTOM:InvalidArgument:/);
    assert.throws(() => native.clientCertificatePem(Buffer.alloc(1), input), /PHANTOM:InvalidArgument:/);
    assert.throws(() => native.clientCertificateDer([input], Buffer.alloc(1)), /PHANTOM:InvalidArgument:/);
    assert.throws(() => native.clientCertificateDer([Buffer.alloc(1)], input), /PHANTOM:InvalidArgument:/);
  }
  for (const chain of [[], Array(257).fill(Buffer.alloc(1))]) {
    assert.throws(() => native.clientCertificateDer(chain, Buffer.alloc(1)), /PHANTOM_CERTIFICATE:invalid_chain_count:/);
  }
  const maximumCertificate = Buffer.alloc(16 * 1024 * 1024);
  assert.throws(() => native.clientCertificatePem(maximumCertificate, Buffer.alloc(1)), /PHANTOM_CERTIFICATE:too_large:/);
  assert.throws(() => native.clientCertificateDer([maximumCertificate], Buffer.alloc(1)), /PHANTOM_CERTIFICATE:too_large:/);
  const identity = await native.clientCertificatePem(
    await fs.readFile(path.join(__dirname, 'fixtures', 'certificate.pem')),
    await fs.readFile(path.join(__dirname, 'fixtures', 'key.pem')));
  assert.throws(() => environment.client({profile, route: 'direct', clientCertificatesFor:
    Array(257).fill({origin: 'https://example.com', certificate: identity})}), /PHANTOM:InvalidArgument:/);
  assert.throws(() => environment.client({profile, route: 'direct', clientCertificatesFor:
    [{origin: 'x'.repeat(65537), certificate: identity}]}), /PHANTOM:InputLimit:/);
  for (const field of ['serverSpkiPins', 'proxyServerSpkiPins']) {
    for (const pins of [[], Array(33).fill(Buffer.alloc(32)), [Buffer.alloc(31)], [Buffer.alloc(33)],
      [Buffer.from(new SharedArrayBuffer(32))]]) {
      assert.throws(() => environment.client({profile, route: 'direct', [field]: pins}), /PHANTOM:InvalidArgument:/);
    }
    const backing = new ArrayBuffer(32), detached = Buffer.from(backing);
    structuredClone(backing, {transfer: [backing]});
    assert.throws(() => environment.client({profile, route: 'direct', [field]: [detached]}), /PHANTOM:InvalidArgument:/);
  }
  const shared = Buffer.from(new SharedArrayBuffer(4));
  Object.defineProperty(shared, 'buffer', {value: new ArrayBuffer(4)});
  assert.throws(() => environment.client({profile, route: 'direct', additionalRoots: [shared]}), /PHANTOM:InvalidArgument:/);
  const client = environment.client({profile, route: 'direct', cookies: true, network: {maxAltSvcOrigins: 8n}});
  t.after(() => client.close(5000));
  const entry = {sourceScheme: 'https', name: 'state', value: 'private', domain: 'example.test', path: '/',
    hostOnly: true, secure: true, httpOnly: false, sameSite: null, partitionKey: null, expiresAtNanoseconds: null};
  assert.throws(() => client.importCookies(Array(16385).fill(entry)), /PHANTOM_STATE:CookieSnapshot:too_large:/);
  assert.throws(() => client.importCookies([{...entry, value: 'x'.repeat(32 * 1024 * 1024 + 1)}]), /PHANTOM_STATE:StateSnapshot:too_large:/);
  for (const expiry of [1n << 128n, -(1n << 128n), (1n << 127n) - 1n]) {
    assert.throws(() => client.importCookies([{...entry, expiresAtNanoseconds: expiry}]), /PHANTOM_STATE:StateSnapshot:invalid_expiry:/);
  }
  assert.throws(() => client.importCookies([{...entry, expiresAtNanoseconds: 1.5}]), /type mismatch/);
  client.importCookies([{...entry, expiresAtNanoseconds: -100n}]);
  assert.deepEqual(client.exportCookies(), []);
  if (process.platform === 'win32') {
    assert.throws(() => client.importCookies([{...entry, expiresAtNanoseconds: 1n}]), /PHANTOM_STATE:StateSnapshot:invalid_expiry:/);
  } else client.importCookies([{...entry, expiresAtNanoseconds: 1n}]);
  for (const port of [1.5, 4294967297]) {
    assert.throws(() => client.importAltSvc([{origin: 'https://example.test', alternativeHost: 'alt.example.test',
      alternativePort: port, expiresAtNanoseconds: 100n}]), /PHANTOM_STATE:AltSvcSnapshot:invalid_alternative:/);
  }
  for (const input of [Buffer.from(new SharedArrayBuffer(32)), invalidKey]) {
    assert.throws(() => client.exportSessionTickets(input), /PHANTOM:InvalidArgument:/);
  }
  assert.throws(() => client.importSessionTickets(Buffer.alloc(16 * 1024 * 1024 + 1), Buffer.alloc(32), []), /PHANTOM_STATE:SessionTickets:too_large:/);
  const oversizedRoute = {route: 'proxy', proxy: 'http://127.0.0.1:80', proxyUsername: 'user', proxyPassword: 'x'.repeat(65537)};
  const alias = 'x'.repeat(33000);
  const boundedRoute = {...oversizedRoute, proxyPassword: 'x'.repeat(16384)};
  const oversizedRoutes = [
    Array(257).fill({route: 'direct'}),
    [oversizedRoute],
    [{...oversizedRoute, proxy: 'x'.repeat(65537), proxyPassword: ''}],
    [{...oversizedRoute, proxyUsername: 'x'.repeat(65537), proxyPassword: ''}],
    [{route: 'proxy', proxy: 'socks4://127.0.0.1:80', proxyUserId: 'x'.repeat(65537)}],
    [{...oversizedRoute, proxyUsername: alias, proxyPassword: alias}],
    Array(4).fill(boundedRoute),
    [{...oversizedRoute, proxyPassword: '\u00e9'.repeat(32768)}],
  ];
  for (const routes of oversizedRoutes) {
    assert.throws(() => client.importSessionTickets(Buffer.alloc(0), Buffer.alloc(32), routes), /PHANTOM_STATE:SessionTickets:too_large:/);
    assert.throws(() => environment.restoreSession(client, Buffer.alloc(0), Buffer.alloc(32), routes), /PHANTOM_SNAPSHOT:too_large:/);
  }
  await assert.rejects(client.importSessionTickets(Buffer.alloc(0), Buffer.alloc(32), [boundedRoute]), /PHANTOM_STATE:SessionTickets:invalid_snapshot:/);
  const options = {url: 'http://127.0.0.1', ...request};
  const customRedirect = environment.client({profile, route: 'direct', redirectPolicy: {mode: 'custom', maximumHops: 1n}});
  t.after(() => customRedirect.close(5000));
  const submitCustom = (redirectPolicy) => customRedirect.request({...options, redirectPolicy}, new native.NativeCancellation());
  assert.throws(() => submitCustom(undefined), /PHANTOM:InvalidArgument:/);
  assert.throws(() => submitCustom({mode: 'custom', maximumHops: 1n}), /PHANTOM:InvalidArgument:/);
  const source = new native.NativeEventSource();
  t.after(() => source.close());
  assert.throws(() => customRedirect.eventSource({url: options.url, protocol: 'http1', headers: [], maximumLineBytes: 65536,
    maximumEventBytes: 1048576, initialRetryMs: 0, maximumReconnects: 0}, source), /PHANTOM:InvalidArgument:/);
  const reentrant = environment.client({profile, route: 'direct'});
  t.after(() => reentrant.close(5000));
  const closingRoute = {get route() { reentrant.destroy(); return 'direct'; }};
  assert.throws(() => reentrant.importSessionTickets(Buffer.alloc(0), Buffer.alloc(32), [closingRoute]), /PHANTOM:ClientClosed:/);
  const submit = (overrides) => client.request({...options, ...overrides}, new native.NativeCancellation());
  assert.throws(() => submit({body: shared}), /PHANTOM:InvalidArgument:/);
  assert.throws(() => submit({headers: [{name: 'x-shared', value: shared}]}), /PHANTOM:InvalidArgument:/);
  const foreign = Buffer.from(require('node:vm').runInNewContext('new SharedArrayBuffer(4)'));
  assert.throws(() => submit({body: foreign}), /PHANTOM:InvalidArgument:/);
  const backing = new ArrayBuffer(4);
  const detached = Buffer.from(backing);
  structuredClone(backing, {transfer: [backing]});
  assert.throws(() => submit({body: detached}), /PHANTOM:InvalidArgument:/);
  const {url} = await peer(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    res.end(Buffer.concat(chunks));
  });
  for (const body of [Buffer.alloc(0), Buffer.from('before-offset-after').subarray(7, 13), Buffer.from(new ArrayBuffer(4, {maxByteLength: 8}))]) {
    const response = await client.request({url, ...request, method: 'POST', body}, new native.NativeCancellation());
    const chunks = [];
    for (;;) { const part = await response.read(65536); if (part === null) break; chunks.push(part); }
    assert.deepEqual(Buffer.concat(chunks), body);
  }
});
