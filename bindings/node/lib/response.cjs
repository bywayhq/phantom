// @ts-check
'use strict';

const { validateHeaderName } = require('node:http');
const { inspect, types } = require('node:util');

const { apply, backingOf, lengthOf, offsetOf } = require('./bytes.cjs');
const { PhantomError, translated } = require('./errors.cjs');
const { EventStream, eventLimits } = require('./events.cjs');
const { isUploadContext, uploadError } = require('./upload.cjs');
const { integer } = require('./validation.cjs');

/** @typedef {import('../index.js').ResponseHeader} ResponseHeader */
/** @typedef {import('../index.js').ResponseTrailers} ResponseTrailers */
/** @typedef {import('./events.cjs').NativeEvents} NativeEvents */
/** @typedef {import('./upload.cjs').UploadOutcome} UploadOutcome */
/** @typedef {{
 * status: number, protocol: 'http1' | 'http2' | 'http3', url: string,
 * redirects: number, connectionRetries?: number | null,
 * decodedContentCodings: import('../index.js').ContentCoding[],
 * redirectHistory?: import('../index.js').RedirectHistory | null,
 * headers: ResponseHeader[], trailers: ResponseTrailers,
 * read(maximumBytes: number): Promise<Buffer | null>,
 * collect(maximumBytes: number): Promise<Buffer>,
 * collectText(maximumBytes: number): Promise<string | null>,
 * events(maximumLineBytes: number, maximumEventBytes: number): NativeEvents,
 * close(): void
 * }} NativeResponse */

const nativeCollect = require('./native.cjs').NativeResponse?.prototype.collect;
const transfer = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'transfer')?.value;
const detached = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'detached')?.get;
const resizable = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'resizable')?.get;
const setBytes = Uint8Array.prototype.set;

/** @param {Uint8Array} view */
function destinationLength(view) {
  if (types.isUint8Array(view)) {
    const backing = apply(backingOf, view, []);
    if (!types.isSharedArrayBuffer(backing) && detached && !apply(detached, backing, [])
        && resizable && !apply(resizable, backing, [])) return apply(lengthOf, view, []);
  }
  throw new PhantomError('InvalidArgument', 'destination must be a fixed, attached, non-shared Uint8Array or Buffer');
}

/** @type {FinalizationRegistry<() => void>} */
const abandonedResponses = new FinalizationRegistry((cleanup) => cleanup());

class Response {
  #native;
  /** @type {(() => void) | undefined} */
  #cleanup;
  #owner;
  #upload;
  #reading = false;
  #bodyStarted = false;
  #events = false;
  /** @type {readonly ResponseHeader[] | undefined} */
  #headers;
  /** @type {readonly import('../index.js').ContentCoding[] | undefined} */
  #codings;
  /** @type {import('../index.js').RedirectHistory | null | undefined} */
  #history;

  /** @param {NativeResponse} response @param {(() => void) | undefined} cleanup
   * @param {unknown} owner @param {UploadOutcome | undefined} [upload] */
  constructor(response, cleanup, owner, upload) {
    this.#native = response;
    this.#cleanup = cleanup;
    this.#owner = owner;
    this.#upload = upload;
    if (cleanup) abandonedResponses.register(this, cleanup, this);

    this.status = response.status;
    this.protocol = response.protocol;
    this.url = response.url;
    this.redirects = response.redirects;
    this.connectionRetries = response.connectionRetries ?? null;
    Object.defineProperty(this, 'decodedContentCodings', enumerableCodings);
    Object.defineProperty(this, 'redirectHistory', enumerableHistory);
    Object.defineProperty(this, 'headers', enumerableHeaders);
  }

  // The immutable native head survives close. Project each snapshot only on first access.
  get decodedContentCodings() {
    return this.#codings ??= Object.freeze(this.#native.decodedContentCodings);
  }

  get redirectHistory() {
    if (this.#history !== undefined) return this.#history;
    const history = this.#native.redirectHistory;
    this.#history = history == null ? null : Object.freeze(Object.defineProperty({
      entries: Object.freeze(history.entries.map((hop) => Object.freeze(Object.defineProperty(
        { ...hop }, inspect.custom, { value: () => 'RedirectHop { URLs redacted }' },
      )))),
      omittedHops: history.omittedHops,
    }, inspect.custom, { value: () => 'RedirectHistory { URLs redacted }' }));
    return this.#history;
  }

  get headers() {
    return this.#headers ??= Object.freeze(this.#native.headers.map(({ name, value, sensitive }) =>
      Object.freeze({ name, value, sensitive })));
  }

  get ok() {
    return this.status >= 200 && this.status < 300;
  }

  /** @param {string} name */
  headerValues(name) {
    validateHeaderName(name);
    const key = name.toLowerCase();
    const values = [];
    for (const header of this.headers) {
      if (header.name.toLowerCase() === key) {
        values.push(Buffer.from(header.value));
      }
    }
    return values;
  }

  /** @returns {ResponseTrailers} */
  get trailers() {
    try {
      const snapshot = this.#native.trailers;
      switch (snapshot.state) {
        case 'pending': case 'unavailable':
          return Object.freeze({ state: snapshot.state, headers: null });
        case 'complete':
          return Object.freeze({
            state: 'complete', headers: Object.freeze(snapshot.headers.map(
              ({ name, value, sensitive }) => Object.freeze({ name, value, sensitive }),
            ))
          });
        default: throw new PhantomError('UnsupportedResponseTrailers', 'unsupported response trailer state');
      }
    } catch (error) {
      throw translated(error);
    }
  }

  #finished() {
    if (this.#cleanup) {
      this.#cleanup();
      this.#cleanup = undefined;
      abandonedResponses.unregister(this);
    }
    this.#owner = undefined;
  }

  #checkMultipartWait() {
    if (this.#upload?.multipart && this.#upload.context !== undefined && isUploadContext(this.#upload.context)) throw new PhantomError('InvalidOperation', 'an upload producer cannot await its own response');
  }

  async #settleMultipart() {
    if (!this.#upload?.multipart) return;
    await this.#upload.finished;
    if (this.#upload.error) throw uploadError(this.#upload.error, this.#upload, true);
  }

  /** @param {number} [maximumBytes] @returns {Promise<Buffer | null>} */
  async read(maximumBytes = 65536) {
    this.#checkMultipartWait();
    integer(maximumBytes, 'maximumBytes', 1, 65536);
    if (this.#events) throw new PhantomError('BodyUsed', 'response body belongs to its event stream');
    if (this.#reading) throw new PhantomError('ConcurrentRead', 'only one body read may be pending');

    this.#reading = true;
    this.#bodyStarted = true;

    try {
      const part = await this.#native.read(maximumBytes);
      if (part === null) {
        this.#finished();
        if (this.#upload?.multipart) await this.#settleMultipart();
      }

      return part;
    } catch (error) {
      this.close();
      throw uploadError(error, this.#upload);
    } finally {
      this.#reading = false;
    }
  }

  /** @param {number} maximumBytes @returns {Promise<Buffer>} */
  bytes(maximumBytes) {
    return this.#collect(maximumBytes, this.#native.collect);
  }

  /** @param {Uint8Array} destination @returns {Promise<number>} */
  async bytesInto(destination) {
    const limit = destinationLength(destination);
    const collect = this.#native.collect;
    const body = await this.#collect(limit, collect);
    const count = apply(lengthOf, body, []);
    try {
      // The caller may have transferred the destination during the read.
      destinationLength(destination);
      apply(setBytes, destination, [body]);
      return count;
    } finally {
      // Release only a dedicated, private native allocation, never a pooled slice.
      if (collect === nativeCollect && transfer && count >= 65536 && apply(offsetOf, body, []) === 0) {
        const backing = apply(backingOf, body, []);
        if (backing.byteLength === count && backing !== apply(backingOf, destination, [])) {
          apply(transfer, backing, [0]);
        }
      }
    }
  }

  /** @template T
   * @param {number} maximumBytes
   * @param {(this: NativeResponse, maximum: number) => Promise<T>} collect
   * @returns {Promise<T>} */
  async #collect(maximumBytes, collect) {
    this.#checkMultipartWait();
    integer(maximumBytes, 'maximumBytes');
    if (this.#events) throw new PhantomError('BodyUsed', 'response body belongs to its event stream');
    if (this.#reading) {
      throw new PhantomError('ConcurrentRead', 'only one body read may be pending');
    }

    this.#reading = true;
    this.#bodyStarted = true;

    try {
      const body = await collect.call(this.#native, maximumBytes);
      this.#finished();
      if (this.#upload?.multipart) await this.#settleMultipart();
      return body;
    } catch (error) {
      this.close();
      throw uploadError(error, this.#upload);
    } finally {
      this.#reading = false;
    }
  }

  /** @param {number} maximumBytes @returns {Promise<string>} */
  async text(maximumBytes) {
    const text = await this.#collect(maximumBytes, this.#native.collectText);
    this.close();
    if (text == null) throw new PhantomError('TextDecode', 'response UTF-8 decoding failed');
    return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  }

  /** @param {number} maximumBytes @returns {Promise<unknown>} */
  async json(maximumBytes) {
    const text = await this.text(maximumBytes);
    try {
      return JSON.parse(text);
    } catch {
      throw new PhantomError('JsonDecode', 'response JSON parsing failed');
    }
  }

  /** @param {import('../index.js').SseOptions} [options] */
  events(options) {
    this.#checkMultipartWait();
    const limits = /** @type {[number, number]} */ (eventLimits(options));
    if (this.#reading) throw new PhantomError('ConcurrentRead', 'only one body read may be pending');
    if (this.#bodyStarted || this.#events) throw new PhantomError('BodyUsed', 'events require an unread response body');

    let native;
    try {
      native = this.#native.events(...limits);
    } catch (error) {
      throw translated(error);
    }

    this.#events = true;
    return new EventStream(native, () => this.#finished(), () => this.#settleMultipart(),
      (error) => uploadError(error, this.#upload), () => this.#checkMultipartWait());
  }

  close() {
    this.#native.close();
    this.#finished();
  }

  /** @returns {AsyncIterableIterator<Buffer>} */
  [Symbol.asyncIterator]() {
    const response = this;
    return {
      async next() {
        const value = await response.read();
        return value === null ? { done: true, value: undefined } : { done: false, value };
      },
      async return() {
        response.close();
        return { done: true, value: undefined };
      },
      /** @param {unknown} error */
      async throw(error) {
        response.close();
        throw error;
      },
      [Symbol.asyncIterator]() {
        return this;
      },
    };
  }

  async [Symbol.asyncDispose]() {
    this.#checkMultipartWait();
    this.close();
    if (this.#upload?.multipart) await this.#settleMultipart();
  }
}

/** @param {string} name */
function enumerableSnapshot(name) {
  return { get: Object.getOwnPropertyDescriptor(Response.prototype, name)?.get, enumerable: true };
}

const enumerableCodings = enumerableSnapshot('decodedContentCodings');
const enumerableHistory = enumerableSnapshot('redirectHistory');
const enumerableHeaders = {
  ...Object.getOwnPropertyDescriptor(Response.prototype, 'headers'),
  enumerable: true,
  // Preserve assignment to the original own data property for JavaScript callers.
  /** @param {readonly ResponseHeader[]} value */
  set(value) { Object.defineProperty(this, 'headers', { value, writable: true }); },
};

module.exports = { Response };
