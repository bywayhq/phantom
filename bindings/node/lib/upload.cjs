// @ts-check
'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { Readable } = require('node:stream');
const { finished } = require('node:stream/promises');
const { inspect, types } = require('node:util');

const { bytes, apply, lengthOf, backingOf, offsetOf } = require('./bytes.cjs');
const { translated, PhantomError } = require('./errors.cjs');
const { preparedBodyHandle, preparedOptions, preparedFailure, preparedArray } = require('./prepared-body.cjs');
const { policyFields, integer } = require('./validation.cjs');

/** @typedef {import('../index.js').RequestOptions} RequestOptions */
/** @typedef {import('./client-native.cjs').NativeUpload} UploadHandle */
/** @typedef {Error & {code: string, protocol?: string, timeoutPhase?: string,
 * kind?: string, field?: string}} UploadFailure */
/** @typedef {AsyncIterator<unknown, unknown, unknown>} UploadIterator */
/** @typedef {import('node:stream').Readable |
 * (AsyncIterableIterator<Uint8Array> & {return(value?: unknown): Promise<IteratorResult<Uint8Array>>})} MultipartSource */
/** @typedef {{ready(): Promise<boolean>, stopped(): Promise<void>,
 * nextPart(): Promise<number | null>, write(bytes: Buffer): void,
 * end(): void, fail(): void, stop(): void, settled(): void}} NativeUpload */
/** @typedef {{stopped: true, ready?: never, done?: never, value?: never,
 * index?: never}} UploadStopped */
/** @typedef {UploadStopped | {stopped?: false, ready: boolean}} UploadCredit */
/** @typedef {UploadStopped | {stopped?: false, done?: boolean, value?: unknown}} UploadStep */
/** @typedef {UploadStopped | {stopped?: false, index: number | null}} UploadPart */

/** @typedef {{
 * error?: UploadFailure, cleanupError?: UploadFailure,
 * original?: unknown, originalPresent?: boolean, cleanupOriginal?: unknown
 * }} UploadProgress */
/** @typedef {UploadProgress & {
 * multipart: boolean, context: object | undefined, finished: Promise<void>
 * }} UploadOutcome */

const multipartClaims = new WeakSet();
/** @type {AsyncLocalStorage<object>} */
const uploadContext = new AsyncLocalStorage();

/**
 * @param {Pick<RequestOptions, 'body' | 'bodyLength' | 'file' | 'multipart'>} options
 * @param {new (length?: bigint) => UploadHandle} NativeUpload
 */
function prepareRequestBody({ body, bodyLength, file, multipart: multipartInput }, NativeUpload) {
  if (multipartInput !== undefined && (body !== undefined || file !== undefined || bodyLength !== undefined)) {
    throw new PhantomError('InvalidArgument', 'multipart cannot be combined with body, file or bodyLength');
  }
  const multipart = multipartOptions(multipartInput);
  const preparedBody = body === undefined ? undefined : preparedBodyHandle(body);
  const streaming = body !== undefined && preparedBody === undefined && !types.isUint8Array(body);

  if (file !== undefined && body !== undefined) throw new PhantomError('InvalidArgument', 'choose body or file');
  if (bodyLength !== undefined && (body === undefined || file !== undefined)) {
    throw new PhantomError('InvalidArgument', 'bodyLength requires a body');
  }

  const length = bodyLength === undefined ? undefined : uploadLength(bodyLength);
  const byteBody = body === undefined || streaming || preparedBody !== undefined ? undefined : bytes(body);
  if (length !== undefined && ((preparedBody !== undefined && preparedBody.byteLength !== length)
    || (byteBody !== undefined && BigInt(apply(lengthOf, byteBody, [])) !== length))) {
    throw new PhantomError('UploadLength', 'body does not match bodyLength');
  }

  let streamUpload;
  if (streaming) {
    const source = /** @type {AsyncIterable<Uint8Array>} */ (body);
    if (typeof source?.[Symbol.asyncIterator] !== 'function') {
      throw new PhantomError('InvalidArgument', 'body must be bytes or an AsyncIterable of bytes');
    }
    const iterator = source[Symbol.asyncIterator]();
    if (iterator === null || typeof iterator?.next !== 'function') {
      throw new PhantomError('InvalidArgument', 'body must provide an async iterator');
    }
    streamUpload = requestUpload(new NativeUpload(length), { iterator });
  }

  // Multipart sources are claimed only after the other request options pass.
  const configureMultipart = multipart === undefined ? undefined : () => {
    const handle = new NativeUpload();
    handle.configureMultipart(multipart.boundary, multipart.fields, multipart.maximumBytes);
    multipartClaims.add(multipart.descriptor);
    return requestUpload(handle, { sources: multipart.sources });
  };

  return { fields: { body: byteBody, preparedBody, file }, streamUpload, configureMultipart };
}

/** @param {UploadHandle} handle
 * @param {{iterator: UploadIterator} | {sources: (MultipartSource | undefined)[]}} source */
function requestUpload(handle, source) {
  /** @type {UploadOutcome | undefined} */
  let outcome;
  return {
    handle,
    stop: () => handle.stop(),
    /** @param {object} owner @param {(outcome: UploadOutcome) => void} track */
    start(owner, track) {
      if (outcome) return outcome;
      /** @type {UploadProgress & {context: object, multipart: boolean}} */
      const progress = { error: undefined, context: owner, multipart: 'sources' in source };
      const pumping = uploadContext.run(owner, () => 'sources' in source
        ? pumpMultipart(source.sources, handle, progress)
        : pumpUpload(source.iterator, handle, progress));
      outcome = Object.assign(progress, { finished: pumping });
      track(outcome);
      return outcome;
    },
  };
}

/** @param {unknown} error @param {UploadProgress | undefined} outcome
 * @param {boolean} [preferSource] @returns {UploadFailure} */
function uploadError(error, outcome, preferSource = false) {
  const nativeError = translated(error);
  if (!outcome) return nativeError;
  const result = (preferSource || nativeError.code === 'RequestBody')
    && outcome.error && outcome.error !== outcome.cleanupError
    && !['Cancelled', 'Timeout'].includes(nativeError.code)
    ? outcome.error : nativeError;
  if (result !== nativeError) {
    for (const field of /** @type {const} */ (['protocol', 'timeoutPhase', 'kind', 'field'])) {
      if (result[field] === undefined) result[field] = nativeError[field];
    }
  }
  if (!Object.hasOwn(result, 'cleanupError')) {
    Object.defineProperties(result, {
      cause: { get: () => outcome.originalPresent ? outcome.original : outcome.cleanupOriginal },
      cleanupError: { get: () => outcome.cleanupOriginal },
      [inspect.custom]: { value: () => `PhantomError { code: ${inspect(result.code)}, protocol: ${inspect(result.protocol)}, timeoutPhase: ${inspect(result.timeoutPhase)}, upload details redacted }` },
    });
  }
  return result;
}

/** @param {import('../index.js').StreamingMultipartOptions | undefined} value */
function multipartOptions(value) {
  if (value === undefined) return undefined;
  const options = policyFields(value, ['boundary', 'maximumBytes', 'parts']);
  const { boundary, maximumBytes } = preparedOptions({ boundary: options.boundary, maximumBytes: options.maximumBytes }, true);
  const parts = options.parts;
  if (!Array.isArray(parts) || types.isProxy(parts)) throw new PhantomError('InvalidArgument', 'multipart parts must be an ordered array');
  if (parts.length > 1024) throw preparedFailure('too_many_parts');
  preparedArray(parts);
  let metadata = 65536, remaining = maximumBytes;
  const fields = [], sources = [], identities = new Set();
  for (const input of parts) {
    const part = policyFields(input, ['name', 'text', 'bytes', 'stream', 'file', 'filename', 'contentType']);
    if (['text', 'bytes', 'stream', 'file'].filter((key) => part[key] !== undefined).length !== 1) throw new PhantomError('InvalidArgument', 'multipart part requires one payload');
    for (const key of ['name', 'filename', 'contentType']) {
      if (part[key] === undefined && key !== 'name') continue;
      if (typeof part[key] !== 'string') throw new PhantomError('InvalidArgument', `multipart ${key} must be a string`);
      const count = Buffer.byteLength(part[key]);
      metadata -= count;
      if (count > 4096 || metadata < 0) throw new PhantomError('InputLimit', 'multipart metadata exceeds its limit');
    }
    const field = { ...part };
    let source;
    if (part.text !== undefined) {
      if (typeof part.text !== 'string') throw new PhantomError('InvalidArgument', 'multipart text must be a string');
      remaining -= BigInt(Buffer.byteLength(part.text));
    } else if (part.bytes !== undefined) {
      field.bytes = bytes(part.bytes);
      remaining -= BigInt(apply(lengthOf, field.bytes, []));
    } else if (part.file !== undefined) {
      const file = policyFields(part.file, ['path', 'maximumBytes']);
      if (typeof file.path !== 'string' || !file.path.length || Buffer.byteLength(file.path) > 4096) throw new PhantomError('InvalidArgument', 'multipart file requires a bounded path');
      integer(file.maximumBytes, 'multipart file maximumBytes');
      metadata -= Buffer.byteLength(file.path);
      if (metadata < 0) throw new PhantomError('InputLimit', 'multipart metadata exceeds its limit');
      field.file = file;
    } else {
      source = part.stream;
      if (source === null || typeof source !== 'object' || types.isProxy(source)
        || (!(source instanceof Readable) && (typeof source.next !== 'function' || typeof source.return !== 'function' || typeof source[Symbol.asyncIterator] !== 'function'))) {
        throw new PhantomError('InvalidArgument', 'multipart stream must be a Readable or closeable async iterator');
      }
      if (identities.has(source)) throw new PhantomError('InvalidArgument', 'multipart sources must be distinct');
      identities.add(source);
      field.stream = true;
    }
    if (remaining < 0n) throw preparedFailure('too_large');

    fields.push(field);
    sources.push(source);
  }
  if (multipartClaims.has(value)) throw new PhantomError('InvalidOperation', 'multipart belongs to one request');

  return { descriptor: value, boundary, maximumBytes, fields, sources };
}

/** @param {unknown} value @returns {bigint} */
function uploadLength(value) {
  if ((typeof value === 'number' && Number.isSafeInteger(value) && value >= 0)
    || (typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn)) return BigInt(value);
  throw new PhantomError('InvalidArgument', 'bodyLength must be an exact unsigned 64-bit integer');
}

/** @param {UploadIterator} iterator @param {NativeUpload} upload
 * @param {UploadProgress} outcome @returns {Promise<void>} */
async function pumpUpload(iterator, upload, outcome) {
  let ended = false;
  let terminated = false;
  const stopped = upload.stopped().then(/** @returns {UploadStopped} */ () => {
    terminated = true;
    return { stopped: true };
  });

  try {
    let credit = false;
    let emptyChunks = 0;
    while (true) {
      if (!credit) {
        const ready = await Promise.race([upload.ready().then(/** @returns {UploadCredit} */ (ready) => ({ ready })), stopped]);
        if (!ready.ready) return;
      }

      if (terminated) return;

      const next = await Promise.race([Promise.resolve().then(/** @returns {Promise<UploadStep>} */ async () => {
        try {
          if (terminated) return { stopped: true };
          const result = await iterator.next();
          if (result === null || typeof result !== 'object') throw new Error();
          return { done: Boolean(result.done), value: result.value };
        } catch (error) {
          outcome.original = error;
          outcome.originalPresent = true;
          throw new PhantomError('UploadSource', 'upload source failed');
        }
      }), stopped]);
      if (next.stopped) return;
      if (next === null || typeof next !== 'object') throw new PhantomError('UploadSource', 'upload iterator returned an invalid result');
      if (next.done) {
        if (!uploadOperation(() => upload.end())) return;
        ended = true;
        return;
      }

      const chunk = bytes(next.value);
      const length = apply(lengthOf, chunk, []);
      credit = length === 0;
      if (credit && ++emptyChunks >= 16) {
        await new Promise((resolve) => setImmediate(resolve));
        emptyChunks = 0;
      } else if (!credit) emptyChunks = 0;

      for (let offset = 0; offset < length; offset += 65536) {
        if (offset !== 0 && !await upload.ready()) return;
        // The native call copies this view synchronously on this environment.
        const view = Buffer.from(apply(backingOf, chunk, []), apply(offsetOf, chunk, []) + offset, Math.min(65536, length - offset));
        if (!uploadOperation(() => upload.write(view))) return;
      }
    }
  } catch (error) {
    outcome.error = error instanceof PhantomError ? error : new PhantomError('UploadSource', 'upload source failed');
    if (!(error instanceof PhantomError)) {
      outcome.original = error;
      outcome.originalPresent = true;
    }

    outcome.error = uploadError(outcome.error, outcome);
    upload.fail();
  } finally {
    upload.stop();
    try {
      if (!ended && typeof iterator.return === 'function') await iterator.return();
    } catch (error) {
      outcome.cleanupOriginal = error;
      outcome.cleanupError = uploadError(new PhantomError('UploadSource', 'upload cleanup failed'), outcome);
      outcome.error ??= outcome.cleanupError;
      upload.fail();
    } finally {
      upload.settled();
    }
  }
}

/** @param {(MultipartSource | undefined)[]} sources @param {NativeUpload} upload
 * @param {UploadProgress} outcome @returns {Promise<void>} */
async function pumpMultipart(sources, upload, outcome) {
  let terminated = false;
  const stopped = upload.stopped().then(/** @returns {UploadStopped} */ () => {
    terminated = true;
    return { stopped: true };
  });
  const closed = new Set();
  /** @type {unknown[]} */
  const cleanupFailures = [];
  /** @param {unknown} error */
  const rememberCleanup = (error) => {
    cleanupFailures.push(error);
    outcome.cleanupOriginal = cleanupFailures.length === 1 ? error : new AggregateError([...cleanupFailures], 'multipart cleanup failed');
    outcome.cleanupError ??= uploadError(new PhantomError('UploadSource', 'multipart cleanup failed'), outcome);
    outcome.error ??= outcome.cleanupError;
  };

  /** @param {MultipartSource | undefined} source */
  const closeSource = async (source) => {
    if (source === undefined || closed.has(source)) return;

    closed.add(source);
    try {
      if (source instanceof Readable) {
        const wasErrored = source.errored;
        const done = finished(source, { cleanup: true });
        source.destroy();
        try {
          await done;
        } catch (error) {
          if (wasErrored || /** @type {{code?: unknown} | null | undefined} */ (error)?.code !== 'ERR_STREAM_PREMATURE_CLOSE') throw error;
        }
      } else {
        const result = await source.return();
        if (result === null || typeof result !== 'object' || !result.done) throw new PhantomError('UploadSource', 'multipart source did not close');
      }
    } catch (error) {
      rememberCleanup(error);
    }
  };

  try {
    while (!terminated) {
      const selected = await Promise.race([upload.nextPart().then(/** @returns {UploadPart} */ (index) => ({ index })), stopped]);
      if (selected.stopped || selected.index === null || selected.index === undefined) return;

      const source = sources[selected.index];
      if (source === undefined || closed.has(source)) throw new PhantomError('UploadSource', 'multipart source demand is invalid');

      /** @type {UploadIterator} */
      let iterator;
      try {
        iterator = source[Symbol.asyncIterator]();
        if (iterator === null || typeof iterator?.next !== 'function' || (!(source instanceof Readable) && iterator !== source)) throw new PhantomError('UploadSource', 'multipart stream must be its own async iterator');
      } catch (error) {
        outcome.original = error;
        outcome.originalPresent = true;
        throw new PhantomError('UploadSource', 'multipart source failed');
      }

      let credit = false, empties = 0;
      while (!terminated) {
        if (!credit && !await upload.ready()) return;
        if (terminated) return;

        const next = await Promise.race([Promise.resolve().then(/** @returns {Promise<UploadStep>} */ async () => {
          try {
            if (terminated) return { stopped: true };
            const result = await iterator.next();
            if (result === null || typeof result !== 'object') throw new PhantomError('UploadSource', 'multipart iterator returned an invalid result');
            return result;
          } catch (error) {
            outcome.original = error;
            outcome.originalPresent = true;
            throw new PhantomError('UploadSource', 'multipart source failed');
          }
        }), stopped]);
        if (next.stopped) return;
        if (next.done) {
          // A child cannot advance the encoder until its host cleanup settles.
          await closeSource(source);
          if (outcome.error) {
            upload.fail();
            return;
          }
          if (!uploadOperation(() => upload.end())) return;
          break;
        }

        const chunk = bytes(next.value), length = apply(lengthOf, chunk, []);
        credit = length === 0;
        if (credit && ++empties >= 16) {
          await new Promise((resolve) => setImmediate(resolve));
          empties = 0;
        }
        else if (!credit) empties = 0;

        for (let offset = 0; offset < length; offset += 65536) {
          if (offset && !await upload.ready()) return;
          const view = Buffer.from(apply(backingOf, chunk, []), apply(offsetOf, chunk, []) + offset, Math.min(65536, length - offset));
          if (!uploadOperation(() => upload.write(view))) return;
        }
      }
    }
  } catch (error) {
    outcome.error = error instanceof PhantomError ? error : new PhantomError('UploadSource', 'multipart source failed');
    if (!(error instanceof PhantomError)) {
      outcome.original = error;
      outcome.originalPresent = true;
    }

    outcome.error = uploadError(outcome.error, outcome);
    upload.fail();
  } finally {
    upload.stop();
    // Begin all terminal closes before awaiting any cooperative source.
    await Promise.all(sources.map(closeSource));
    upload.settled();
  }
}

/** @param {() => void} operation @returns {boolean} */
function uploadOperation(operation) {
  try {
    operation();
    return true;
  } catch (error) {
    const translatedError = translated(error);
    if (translatedError.code === 'UploadClosed') return false;
    throw translatedError;
  }
}

/** @param {object} owner */
function isUploadContext(owner) { return uploadContext.getStore() === owner; }

module.exports = { prepareRequestBody, isUploadContext, uploadError };
