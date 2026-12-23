'use strict';

const assert = require('node:assert/strict');
const {getEventListeners} = require('node:events');
const path = require('node:path');
const {test} = require('node:test');

const {loadFacade} = require('./load-facade.cjs');

function facade(connect) {
  const sockets = [], calls = [];
  class Socket {
    constructor() {this.events = []; this.sent = []; sockets.push(this);}
    receive() {return this.read ? this.read() : Promise.resolve(this.events.shift() ?? null);}
    send(...args) {this.sent.push(args); return this.write ? this.write() : Promise.resolve();}
    abort() {this.aborted = true; this.reject?.(Error('PHANTOM:Cancelled:WebSocket was aborted'));}
  }
  const owner = {
    async websocket(options, socket) {
      calls.push(options);
      if (connect) return connect(options, socket);
      return {status: 101, protocol: 'http1', selectedProtocol: null, headers: [{name: 'X-Order', value: Buffer.from('one'), sensitive: false}]};
    },
    async close() {for (const socket of sockets) socket.abort();},
  };
  const native = {NativeWebSocket: Socket, NativeEnvironment: class {client() {return owner;}}};
  return {...loadFacade(path.resolve(__dirname, '../index.cjs'), native), sockets, calls};
}

test('WebSocket preparation inherits only ordered headers and forwards explicit native policies', async () => {
  const {Client, WebSocketConnection, calls, sockets} = facade();
  const headers = [{name: 'X-First', value: Buffer.from('first')}, {name: 'X-Replace', value: Buffer.from('old')}];
  const client = new Client({profile: 'exact', route: 'direct', headers, protocol: 'http3', context: 'fetch'});
  headers[0].value.fill(0);
  const socket = await client.websocket(new URL('ws://example.test/chat'), {
    protocol: 'profile', headers: [{name: 'x-replace', value: Buffer.from('one')}, {name: 'x-replace', value: Buffer.from('two')}],
    handshakeTimeoutMs: null, maximumFrameBytes: 128, maximumMessageBytes: 512, maximumMessageFragments: 4,
    maximumConnectionFailures: 2, retryDelayMs: 10, perMessageDeflate: true,
  });
  assert(socket instanceof WebSocketConnection);
  assert.equal(calls[0].protocol, 'profile'); assert.equal(calls[0].context, undefined);
  assert.equal(calls[0].handshakeTimeoutMs, 0);
  assert.equal(calls[0].perMessageDeflate, true);
  assert.deepEqual(calls[0].headers.map(({name, value}) => [name, value.toString()]), [['X-First', 'first'], ['x-replace', 'one'], ['x-replace', 'two']]);
  assert(Object.isFrozen(socket.handshake)); assert(Object.isFrozen(socket.handshake.headers));
  assert.equal(socket.handshake.selectedProtocol, null);
  socket.abort(); assert(sockets[0].aborted);
  const ordinary = await client.websocket('ws://example.test/default');
  assert.equal(calls[1].protocol, 'http1');
  assert.equal(calls[1].perMessageDeflate, undefined);
  ordinary.abort(); await client.close();
});

test('WebSocket message projection preserves strings, bytes and control events without prefetching', async () => {
  const {Client, sockets} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  const socket = await client.websocket('ws://example.test/');
  const native = sockets[0];
  native.events.push({kind: 'text', text: 'hello'}, {kind: 'binary', data: Buffer.from([0, 255])}, {kind: 'ping', data: Buffer.from('p')}, {kind: 'pong', data: Buffer.alloc(0)}, {kind: 'close', code: 1000, reason: 'done'});
  assert.equal(native.events.length, 5);
  const events = [];
  for await (const message of socket) events.push(message);
  assert.deepEqual(events, [{type: 'text', data: 'hello'}, {type: 'binary', data: Buffer.from([0, 255])}, {type: 'ping', data: Buffer.from('p')}, {type: 'pong', data: Buffer.alloc(0)}, {type: 'close', code: 1000, reason: 'done'}]);
  assert.equal(await socket.receive(), null); assert(native.aborted);
  await client.close();
});

test('WebSocket route overrides snapshot credentials and leave omission distinct from direct', async () => {
  const {Client, calls} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  const route = {route: 'proxy', proxy: 'http://127.0.0.1:8080', proxyUsername: 'user', proxyPassword: 'private'};
  const pending = client.websocket('ws://example.test/', {route});
  route.proxyPassword = 'changed';
  const proxied = await pending;
  assert.deepEqual({...calls[0].route}, {route: 'proxy', proxy: 'http://127.0.0.1:8080', proxyUsername: 'user', proxyPassword: 'private'});
  proxied.abort();

  const direct = await client.websocket('ws://example.test/', {route: {route: 'direct'}});
  assert.deepEqual({...calls[1].route}, {route: 'direct'});
  direct.abort();
  const inherited = await client.websocket('ws://example.test/');
  assert.equal(calls[2].route, undefined);
  inherited.abort();
  await client.close();
});

test('invalid or executable WebSocket routes fail without opening or invoking getters', async () => {
  const {Client, calls} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  let reads = 0;
  const getter = Object.defineProperty({}, 'route', {get() {reads++; return 'direct';}});
  const options = Object.defineProperty({}, 'route', {get() {reads++; return {route: 'direct'};}});
  for (const input of [options, {route: null}, {route: 'direct'}, {route: getter},
    {route: new Proxy({route: 'direct'}, {})}, {route: {route: 'direct', proxy: 'http://private.invalid'}},
    {route: {route: 'proxy', proxy: 'http://private.invalid', proxyPassword: 'private'}}]) {
    await assert.rejects(client.websocket('ws://example.test/', input), (error) => {
      assert.equal(error.code, 'InvalidArgument');
      assert(!String(error).includes('private'));
      return true;
    });
  }
  assert.equal(reads, 0);
  assert.equal(calls.length, 0);
  await client.close();
});

test('WebSocket routes bound aggregate URI and credential UTF-8 bytes before native opening', async () => {
  const {Client, calls} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  for (const route of [{route: 'proxy', proxy: 'é'.repeat(32769)},
    {route: 'proxy', proxy: 'http://127.0.0.1:8080', proxyUsername: 'é'.repeat(16384), proxyPassword: 'é'.repeat(16384)}]) {
    await assert.rejects(client.websocket('ws://example.test/', {route}), {code: 'InputLimit'});
  }
  assert.equal(calls.length, 0);
  const socket = await client.websocket('ws://example.test/', {route: {route: 'proxy', proxy: 'é'.repeat(32768)}});
  assert.equal(Buffer.byteLength(calls[0].route.proxy), 65536);
  socket.abort();
  await client.close();
});

test('WebSocket routes preserve validation precedence for malformed SOCKS4 IDs', async () => {
  const {Client, calls} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  const proxyUserId = 'private\0id';
  const cases = [
    [{route: 'direct', proxyUserId: 7}, 'InvalidProxy', 'proxyUserId must be at most 255 UTF-8 bytes without NUL'],
    [{route: 'proxy', proxy: '\uD800', proxyUserId}, 'InvalidArgument', 'receiving route fields must be UTF-8 strings'],
    [{route: 'proxy', proxy: 'é'.repeat(32769), proxyUserId}, 'InputLimit', 'route input exceeds its limit'],
  ];
  for (const [route, code, message] of cases) {
    await assert.rejects(client.websocket('ws://example.test/', {route}), {code, message});
  }
  assert.equal(calls.length, 0);
  await client.close();
});

test('one pending receive and send progress independently while duplicate operations fail', async () => {
  const {Client, sockets} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  const socket = await client.websocket('ws://example.test/');
  const native = sockets[0];
  let receive, send;
  native.read = () => new Promise((resolve) => {receive = resolve;});
  native.write = () => new Promise((resolve) => {send = resolve;});
  const reading = socket.receive();
  const writing = socket.send('hello');
  await assert.rejects(socket.receive(), {code: 'InvalidOperation'});
  await assert.rejects(socket.send('again'), {code: 'InvalidOperation'});
  assert.equal(native.sent.length, 1);
  send(); await writing;
  receive({kind: 'text', text: 'received'});
  assert.deepEqual(await reading, {type: 'text', data: 'received'});
  native.write = undefined;
  await socket.send(Buffer.from([0, 255])); await socket.ping(); await socket.pong(Buffer.from('p')); await socket.close(1000, 'done');
  assert.deepEqual(native.sent.map((message) => message[0]), ['text', 'binary', 'ping', 'pong', 'close']);
  await assert.rejects(socket.ping(Buffer.alloc(126)), {code: 'InputLimit'});
  await assert.rejects(socket.close(1000, 'é'.repeat(62)), {code: 'InputLimit'});
  socket.abort(); await client.close();
});

test('WebSocket AbortSignal covers setup and reads, detaches listeners, and iteration break aborts', async () => {
  const controller = new AbortController();
  const {Client, sockets} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  const socket = await client.websocket('ws://example.test/', {signal: controller.signal});
  assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
  sockets[0].read = () => new Promise((_resolve, reject) => {sockets[0].reject = reject;});
  const reading = socket.receive(); const rejected = assert.rejects(reading, {code: 'Cancelled'});
  controller.abort(); await rejected;
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  const second = await client.websocket('ws://example.test/');
  sockets[1].events.push({kind: 'text', text: 'one'});
  for await (const message of second) {assert.equal(message.data, 'one'); break;}
  assert(sockets[1].aborted);
  await client.close();
  const unopened = new AbortController(); unopened.abort();
  await assert.rejects(client.websocket('ws://example.test/', {signal: unopened.signal}), {code: 'Cancelled'});
});

test('invalid WebSocket inputs fail before opening and native handshake failures retain category', async () => {
  const {Client, calls} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  for (const options of [{protocol: null}, {protocol: 'negotiated'}, {signal: {}}, {maximumFrameBytes: 0}, {maximumMessageBytes: 67108865}, {handshakeTimeoutMs: 0}, {maximumMessageFragments: 1.5}, {retryDelayMs: -1}]) {
    await assert.rejects(client.websocket('ws://example.test/', options), (error) => ['InvalidProtocol', 'InvalidArgument'].includes(error.code));
  }
  assert.equal(calls.length, 0);
  await client.close();
  const failed = facade(() => {throw Error('PHANTOM_WEBSOCKET:HandshakeRejected::403:WebSocket opening was rejected');});
  await assert.rejects(new failed.Client({profile: 'exact', route: 'direct'}).websocket('ws://example.test/'), {code: 'WebSocket', kind: 'HandshakeRejected', status: 403});
  assert(failed.sockets[0].aborted);
});

test('fatal sends release signal ownership while capacity and invalid close failures remain recoverable', async () => {
  const {Client, sockets} = facade();
  const client = new Client({profile: 'exact', route: 'direct'});
  for (const kind of ['Capacity', 'InvalidRequest', 'Io']) {
    const controller = new AbortController();
    const socket = await client.websocket('ws://example.test/', {signal: controller.signal});
    const native = sockets.at(-1);
    native.write = () => Promise.reject(Error(`PHANTOM_WEBSOCKET:${kind}:::WebSocket send failed`));
    await assert.rejects(socket.send('hello'), {code: 'WebSocket', kind});
    if (kind === 'Io') {
      assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
      assert(native.aborted);
    } else {
      assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
      assert.equal(native.aborted, undefined);
      native.write = undefined; await socket.send('still open'); socket.abort();
    }
  }
  const socket = await client.websocket('ws://example.test/');
  await socket.close();
  assert.deepEqual(sockets.at(-1).sent[0], ['close', undefined, undefined, undefined, '']);
  await assert.rejects(socket.close(undefined, 'reason without a code'), {code: 'InvalidArgument'});
  socket.abort(); await client.close();
});

test('a rejected opening retains ordered response fields and bounded body ownership', async () => {
  const replies = [];
  const failed = facade(() => {
    const response = {
      status: 403, protocol: 'http1', url: 'ws://example.test/', redirects: 0,
      connectionRetries: null, decodedContentCodings: [], redirectHistory: null,
      headers: [{name: 'X-Duplicate', value: Buffer.from('one'), sensitive: false},
        {name: 'X-Duplicate', value: Buffer.from('two'), sensitive: false}],
      close() {this.closed = true;},
      async collectText(maximum) {return (await this.collect(maximum)).toString();},
      async collect(maximum) {
        if (this.closed) throw Error('PHANTOM:Cancelled:request was cancelled');
        if (maximum < 6) throw Error('PHANTOM:ResponseBodyLimit:response exceeds maximumBytes');
        return Buffer.from('denied');
      },
    };
    replies.push(response);
    return {error: 'PHANTOM_WEBSOCKET:HandshakeRejected::403:WebSocket opening was rejected', response};
  });
  const client = new failed.Client({profile: 'exact', route: 'direct'});
  for (const action of ['read', 'limit', 'abort', 'close']) {
    const controller = new AbortController();
    let failure;
    await assert.rejects(client.websocket('ws://example.test/', {signal: controller.signal}), (error) => {
      failure = error; return error.code === 'WebSocket' && error.kind === 'HandshakeRejected';
    });
    assert(failure.response instanceof failed.Response);
    assert.equal(failure.response.connectionRetries, null);
    assert.deepEqual(failure.response.headers.map(({name, value}) => [name, value.toString()]), [['X-Duplicate', 'one'], ['X-Duplicate', 'two']]);
    assert.equal(replies.at(-1).closed, undefined);
    assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
    if (action === 'read') assert.equal(await failure.response.text(6), 'denied');
    if (action === 'limit') await assert.rejects(failure.response.bytes(5), {code: 'ResponseBodyLimit'});
    if (action === 'abort') {
      controller.abort(); await assert.rejects(failure.response.bytes(6), {code: 'Cancelled'});
    }
    failure.response.close();
    assert(replies.at(-1).closed);
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  }
  await client.close();
});

test('abort during rejection handoff closes the response before reporting cancellation', async () => {
  const controller = new AbortController();
  const response = {close() {this.closed = true;}};
  const failed = facade(() => {
    controller.abort();
    return {error: 'PHANTOM_WEBSOCKET:HandshakeRejected::403:WebSocket opening was rejected', response};
  });
  const client = new failed.Client({profile: 'exact', route: 'direct'});
  await assert.rejects(client.websocket('ws://example.test/', {signal: controller.signal}), (error) => error.code === 'Cancelled' && error.response === undefined);
  assert(response.closed);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  await client.close();
});
