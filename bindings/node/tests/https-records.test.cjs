'use strict';

const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const dgram = require('node:dgram');
const {once} = require('node:events');
const path = require('node:path');
const readline = require('node:readline');
const {test} = require('node:test');
const {setTimeout: delay} = require('node:timers/promises');

const {Client} = require('..');

const originName = 'origin.example.test';
const profile = 'chrome-154-windows';
const peerExecutable = process.env.PHANTOM_ECH_PEER;
const peerRequired = process.env.PHANTOM_ECH_PEER_REQUIRED === '1';
const h3Python = process.env.PHANTOM_H3_PEER_PYTHON;

async function bounded(pending, milliseconds, message) {
  let timer;
  try {
    return await Promise.race([pending, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), milliseconds);
    })]);
  } finally {
    clearTimeout(timer);
  }
}

async function startPeer(t, executable, args, name) {
  const peer = spawn(executable, args, {stdio: ['pipe', 'pipe', 'pipe']});
  const output = readline.createInterface({input: peer.stdout, terminal: false});
  let stderr = '';
  peer.stderr.setEncoding('utf8').on('data', (chunk) => {
    stderr = (stderr + chunk).slice(-8192);
  });
  peer.stdin.on('error', (error) => {
    if (error.code !== 'EPIPE') stderr = (stderr + String(error)).slice(-8192);
  });
  const stopped = new Promise((resolve) => {
    peer.once('error', (error) => resolve({error}));
    peer.once('close', (code, signal) => resolve({code, signal}));
  });
  t.after(async () => {
    if (!peer.stdin.destroyed) peer.stdin.end();
    try {
      assert.deepEqual(await bounded(stopped, 5000, `${name} peer did not stop`), {code: 0, signal: null}, stderr);
    } finally {
      output.close();
      if (peer.exitCode === null && peer.signalCode === null) peer.kill();
      peer.stdout.destroy();
      peer.stderr.destroy();
    }
  });

  const [line] = await bounded(Promise.race([
    once(output, 'line'),
    stopped.then(({error, code, signal}) => {
      throw error ?? new Error(`${name} peer stopped before readiness (${signal ?? code}) ${stderr}`);
    }),
  ]), 5000, `${name} peer did not announce readiness`);
  assert.ok(Buffer.byteLength(line) <= 16384);
  const {port, rootDer, echConfigList} = JSON.parse(line);
  assert.ok(Number.isInteger(port) && port > 0 && port <= 65535);
  const root = Buffer.from(rootDer, 'base64');
  assert.ok(root.length > 0);
  return {port, root, echConfigList};
}

async function bindNameserver() {
  for (let retries = 0; ; retries++) {
    const socket = dgram.createSocket('udp4');
    try {
      const listening = once(socket, 'listening');
      socket.bind(0, '127.0.0.1');
      await listening;
      return socket;
    } catch (error) {
      await new Promise((resolve) => socket.close(resolve));
      if (process.platform !== 'win32' || error.code !== 'ENOBUFS' || retries >= 3) throw error;
    }
  }
}

function httpsAnswer(query, expectedOwner, data) {
  assert.equal(query.readUInt16BE(2) & 0x8000, 0);
  assert.equal(query.readUInt16BE(4), 1);
  const labels = [];
  let offset = 12;
  while (query[offset] !== 0) {
    const length = query[offset++];
    assert.ok(length > 0 && length <= 63 && offset + length < query.length);
    labels.push(query.toString('ascii', offset, offset + length));
    offset += length;
  }
  offset++;
  assert.equal(labels.join('.').toLowerCase(), expectedOwner);
  assert.equal(query.readUInt16BE(offset), 65);
  assert.equal(query.readUInt16BE(offset + 2), 1);

  const header = Buffer.alloc(12);
  header.writeUInt16BE(query.readUInt16BE(0));
  header.writeUInt16BE(0x8180, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(1, 6);

  const record = Buffer.alloc(12);
  record.writeUInt16BE(0xc00c);
  record.writeUInt16BE(65, 2);
  record.writeUInt16BE(1, 4);
  record.writeUInt32BE(300, 6);
  record.writeUInt16BE(data.length, 10);
  return Buffer.concat([header, query.subarray(12, offset + 4), record, data]);
}

function echRecord(config) {
  // ServiceMode, root target, and SvcParamKey ech (5).
  const service = Buffer.from([0, 1, 0, 0, 5, 0, 0]);
  service.writeUInt16BE(config.length, 5);
  return Buffer.concat([service, config]);
}

async function startRecordServer(t, originPort, record) {
  const owner = originPort === 443 ? originName : `_${originPort}._https.${originName}`;
  const socket = await bindNameserver();
  const failures = [];
  let answers = 0, delivered;
  const answered = new Promise((resolve) => {delivered = resolve;});
  socket.on('error', (error) => failures.push(error));
  socket.on('message', (query, {address, port}) => {
    try {
      const response = httpsAnswer(query, owner, record);
      socket.send(response, port, address, (error) => {
        if (error) {
          failures.push(error);
        } else {
          answers++;
          delivered();
        }
      });
    } catch (error) {
      failures.push(error);
    }
  });
  t.after(async () => {
    await new Promise((resolve) => socket.close(resolve));
    assert.deepEqual(failures, []);
  });
  return {server: `127.0.0.1:${socket.address().port}`, answered, answerCount: () => answers};
}

async function probe(client, url) {
  const response = await client.get(url, {context: 'raw', protocol: 'http1', timeoutMs: 5000});
  try {
    assert.equal(response.status, 200);
    assert.equal(response.protocol, 'http1');
    assert.equal(await response.text(2), 'ok');
    assert.deepEqual(response.headerValues('x-phantom-inner-name'), [Buffer.from(originName)]);
    const values = response.headerValues('x-phantom-ech-accepted');
    assert.equal(values.length, 1);
    const accepted = values[0].toString('ascii');
    assert.ok(accepted === 'true' || accepted === 'false');
    return accepted === 'true';
  } finally {
    response.close();
  }
}

test('explicit HTTPS-record discovery negotiates real ECH on a loopback origin', {
  skip: !peerExecutable && !peerRequired,
  timeout: 30000,
}, async (t) => {
  assert.ok(peerExecutable, 'PHANTOM_ECH_PEER must name the BoringSSL test peer');
  const {port, root, echConfigList} = await startPeer(t, peerExecutable, [], 'ECH');
  const config = Buffer.from(echConfigList, 'base64');
  assert.ok(config.length > 2);
  const records = await startRecordServer(t, port, echRecord(config));
  const url = `https://${originName}:${port}/probe`;
  const configuration = {profile, route: 'direct', additionalRoots: [root]};
  const network = {
    maxAltSvcOrigins: 16,
    hostOverrides: [{host: originName, addresses: ['127.0.0.1']}],
  };
  const control = new Client({...configuration, network});
  try {
    assert.equal(await probe(control, url), false);
  } finally {
    await control.destroy();
  }

  const client = new Client({
    ...configuration,
    network: {...network, httpsRecordDiscovery: {servers: [records.server]}},
  });
  try {
    let accepted = await probe(client, url);
    await bounded(records.answered, 5000, 'resolver did not answer a port-scoped HTTPS query');
    // The first exact request may finish before Rust publishes the record.
    for (let attempt = 0; !accepted && attempt < 20; attempt++) {
      await delay(100);
      await client.refreshConnections();
      accepted = await probe(client, url);
    }
    assert.equal(accepted, true, 'TLS peer did not accept ECH from the HTTPS record');
    assert.equal(records.answerCount(), 1);
  } finally {
    await client.destroy();
  }
});

test('explicit HTTPS-record discovery upgrades a loopback origin to HTTP/3', {timeout: 30000}, async (t) => {
  assert.ok(h3Python, 'PHANTOM_H3_PEER_PYTHON must name the pinned aioquic interpreter');
  const script = path.join(__dirname, 'fixtures', 'https-records-h3.py');
  const {port, root} = await startPeer(t, h3Python, [script, originName], 'HTTP/3 discovery');
  // ServiceMode, root target, and SvcParamKey alpn (1) with the h3 ALPN.
  const record = Buffer.from([0, 1, 0, 0, 1, 0, 3, 2, 0x68, 0x33]);
  const records = await startRecordServer(t, port, record);
  const url = `https://${originName}:${port}/probe`;
  const client = new Client({
    profile, route: 'direct', additionalRoots: [root],
    network: {
      maxAltSvcOrigins: 16,
      hostOverrides: [{host: originName, addresses: ['127.0.0.1']}],
      httpsRecordDiscovery: {servers: [records.server]},
    },
  });

  async function requestProtocol() {
    const response = await client.get(url, {context: 'raw', timeoutMs: 5000});
    try {
      assert.equal(response.status, 200);
      assert.ok(['http1', 'http3'].includes(response.protocol));
      assert.equal(await response.text(4), response.protocol === 'http3' ? 'quic' : 'tcp');
      assert.deepEqual(response.headerValues('alt-svc'), []);
      return response.protocol;
    } finally {
      response.close();
    }
  }

  try {
    // Force the priming response to HTTP/1.1 even when DNS completes first.
    const prime = await client.get(url, {context: 'raw', protocol: 'http1', timeoutMs: 5000});
    try {
      assert.equal(await prime.text(3), 'tcp');
    } finally {
      prime.close();
    }
    await bounded(records.answered, 5000, 'resolver did not answer a port-scoped HTTPS query');

    let negotiated;
    for (let attempt = 0; negotiated !== 'http3' && attempt < 20; attempt++) {
      negotiated = await requestProtocol();
      if (negotiated !== 'http3') await delay(100);
    }
    assert.equal(negotiated, 'http3');
    assert.equal(records.answerCount(), 1);
  } finally {
    await client.destroy();
  }
});

test('empty HTTPS-record discovery settings load OS nameservers without a request', async () => {
  let client;
  try {
    client = new Client({
      profile, route: 'direct',
      network: {maxAltSvcOrigins: 16, httpsRecordDiscovery: {}},
    });
  } catch (error) {
    assert.equal(error.code, 'InvalidConfiguration');
    assert.equal(error.message, 'system HTTPS-record nameservers could not be read');
    return;
  }
  await client.close();
});
