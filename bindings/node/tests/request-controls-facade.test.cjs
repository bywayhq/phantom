'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const { loadFacade } = require('./load-facade.cjs');
const {test} = require('node:test');

function facade() {
  const requests = [];
  const defaults = [];
  const native = {
    NativeEnvironment: class {client() {return {async close() {},
      async requestDefault(...args) {
        defaults.push(args);
        return {status: 200, headers: [], protocol: 'http1', url: args[0], redirects: 0,
          decodedContentCodings: [], close() {}};
      },
      async request(options) {
      requests.push(options);
      return {status: 204, headers: [], protocol: 'http1', url: 'http://example.test/', redirects: 0,
        connectionRetries: 0, decodedContentCodings: [], redirectHistory: null, close() {}};
    }};}},
    NativeCancellation: class {cancel() {}},
  };
  const filename = path.resolve(__dirname, '../index.cjs');
  const loaded = {exports: loadFacade(filename, native)};
  return {...loaded.exports, requests, defaults};
}
const options = {method: 'GET', protocol: 'http1', context: 'raw'};

test('compact dispatch preserves method and defaults, deferring options and headers to full requests', async () => {
  const {Client, requests, defaults} = facade();
  const config = {profile: 'exact', route: 'direct', protocol: 'http1', context: 'raw'};
  const client = new Client(config);
  const url = new URL('http://example.test/');
  (await client.request(url)).close();
  (await client.head(url)).close();
  (await client.get(url, {timeoutMs: 500})).close();
  await assert.rejects(client.get(null), {code: 'InvalidArgument'});
  await client.close();
  const headers = [{name: 'x-test', value: Buffer.from('default')}];
  const custom = new Client({...config, headers});
  (await custom.get(url)).close();
  await custom.close();
  assert.deepEqual(defaults, [
    [url.href, 'GET', 'http1', 'raw'],
    [url.href, 'HEAD', 'http1', 'raw'],
  ]);
  assert.equal(requests.length, 2);
  assert.equal(requests[0].timeoutMs, 500);
  assert.deepEqual(requests[1].headers[0].value, headers[0].value);
});

test('request controls preserve exact waits, duplicate order, sensitivity and absence', async () => {
  const {Client, requests} = facade(); const client = new Client({profile: 'exact', route: 'direct'});
  const trailers = [{name: 'X-Repeat', value: Buffer.from('first'), sensitive: true},
    {name: 'x-other', value: Buffer.from('middle')}, {name: 'X-Repeat', value: Buffer.from('last')}];
  for (const wait of [0, 0n, Number.MAX_SAFE_INTEGER, 18446744073709551615n]) {
    (await client.request('http://example.test/', {...options, trailers, expectContinueMs: wait})).close();
    assert.equal(requests.at(-1).expectContinueMs, BigInt(wait));
    assert.deepEqual(requests.at(-1).trailers.map((field) => ({...field})), trailers);
    assert.notEqual(requests.at(-1).trailers, trailers); assert.notEqual(requests.at(-1).trailers[0], trailers[0]);
  }
  (await client.request('http://example.test/', options)).close();
  assert.equal(requests.at(-1).trailers, undefined); assert.equal(requests.at(-1).expectContinueMs, undefined);
  let reads = 0;
  (await client.request('http://example.test/', {...options,
    headers: [{name: 'x-existing', get value() {reads++; return Buffer.from('value');}}]})).close();
  assert.ok(reads > 0); assert.equal(requests.at(-1).headers[0].value.toString(), 'value');
  await client.close();
});

test('invalid waits and executable trailer records fail with field-specific redacted errors', async () => {
  const {Client, requests} = facade(); const client = new Client({profile: 'exact', route: 'direct'});
  for (const value of [null, true, 'private', -1, -1n, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, 18446744073709551616n]) {
    await assert.rejects(client.request('http://example.test/', {...options, expectContinueMs: value}),
      (error) => error.code === 'InvalidArgument' && error.message.includes('expectContinueMs') && !String(error).includes('private'));
  }
  let invoked = 0;
  for (const trailers of [null, {}, new Proxy([], {}), [{name: 'x', get value() {invoked++; throw new Error('private');}}],
    [{name: 'x', value: Buffer.alloc(0), sensitive: 1}], [{name: 1, value: Buffer.alloc(0)}]]) {
    await assert.rejects(client.request('http://example.test/', {...options, trailers}), {code: 'InvalidArgument'});
  }
  assert.equal(invoked, 0); assert.equal(requests.length, 0); await client.close();
});

test('headers and trailers share count and byte caps before native requests', async () => {
  const {Client, requests} = facade(); const client = new Client({profile: 'exact', route: 'direct'});
  const field = {name: 'x', value: Buffer.alloc(0)};
  (await client.request('http://example.test/', {...options, headers: Array(255).fill(field), trailers: [field]})).close();
  await assert.rejects(client.request('http://example.test/', {...options, headers: Array(256).fill(field), trailers: [field]}), {code: 'InputLimit'});
  (await client.request('http://example.test/', {...options, headers: [{name: 'x', value: Buffer.alloc(65534)}], trailers: [field]})).close();
  await assert.rejects(client.request('http://example.test/', {...options, headers: [{name: 'x', value: Buffer.alloc(65535)}], trailers: [field]}), {code: 'InputLimit'});
  assert.equal(requests.length, 2); await client.close();
});

test('redirect credential names are copied and bounded before submission', async () => {
  const {Client, requests} = facade(); const client = new Client({profile: 'exact', route: 'direct'});
  const names = ['X-Api-Key'];
  (await client.request('http://example.test/', {...options,
    redirectPolicy: {mode: 'limited', maximumHops: 2, credentialHeaders: names}})).close();
  names[0] = 'changed';
  assert.deepEqual(requests[0].redirectPolicy.credentialHeaders, ['X-Api-Key']);
  for (const credentialHeaders of [null, ['x'.repeat(65537)], Array(257).fill('x'), [1]]) {
    await assert.rejects(client.request('http://example.test/', {...options,
      redirectPolicy: {mode: 'none', credentialHeaders}}));
  }
  assert.equal(requests.length, 1); await client.close();
});
