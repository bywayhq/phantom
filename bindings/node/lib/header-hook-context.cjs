// @ts-check
'use strict';

const { validateHeaderName, validateHeaderValue } = require('node:http');
const { inspect } = require('node:util');

const { PhantomError } = require('./errors.cjs');
const { requestFields } = require('./request-options.cjs');

/** @typedef {import('../index.js').Header} Header */
/** @typedef {import('./client-native.cjs').NativeHeader} NativeHeader */
/** @typedef {import('./client-native.cjs').NativeHeaderEdit} NativeHeaderEdit */
/** @typedef {import('./client-native.cjs').NativeHeaderInvocation} NativeHeaderInvocation */

const contextToken = {};

/** @type {(invocation: NativeHeaderInvocation, signal: AbortSignal) =>
 * {context: HeaderHookContext, finish: () => NativeHeaderEdit[]}} */
let createHeaderHookContext;

class HeaderHookContext {
  /** @type {NativeHeader[]} */
  #headers;
  /** @type {NativeHeaderEdit[]} */
  #edits = [];
  #active = true;
  #method;
  #url;
  #signal;

  static {
    createHeaderHookContext = (invocation, signal) => {
      const context = new HeaderHookContext(contextToken, invocation, signal);
      return { context, finish: () => context.#finish() };
    };
  }

  /** @param {object} token @param {NativeHeaderInvocation} invocation @param {AbortSignal} signal */
  constructor(token, invocation, signal) {
    if (token !== contextToken) throw new PhantomError('InvalidOperation', 'header contexts belong to callbacks');
    this.#headers = invocation.headers;
    this.#method = invocation.method;
    this.#url = invocation.uri;
    this.#signal = signal;
  }

  get method() { return this.#method; }
  get url() { return this.#url; }
  get signal() { return this.#signal; }

  get headers() {
    return Object.freeze(this.#headers.map((header) => Object.freeze({
      ...header,
      value: Buffer.from(header.value),
    })));
  }

  /** @param {Header} field */
  append(field) { this.#change('append', field); }

  /** @param {Header} field */
  set(field) { this.#change('set', field); }

  /** @param {string} name */
  remove(name) {
    this.#check();
    validateHeaderName(name);
    this.#edits.push({ action: 'remove', name });
    this.#headers = this.#headers.filter((header) => header.name.toLowerCase() !== name.toLowerCase());
  }

  [inspect.custom]() { return 'HeaderHookContext { headers and URL redacted }'; }

  /** @param {'append' | 'set'} action @param {Header} field */
  #change(action, field) {
    this.#check();
    const header = requestFields([field], undefined).headers?.[0];
    if (header === undefined) throw new PhantomError('InvalidArgument', 'a header is required');
    validateHeaderName(header.name);
    validateHeaderValue(header.name, header.value.toString('latin1'));

    const owned = { ...header, value: Buffer.from(header.value) };
    this.#edits.push({ action, ...owned });
    const name = owned.name.toLowerCase();
    const position = action === 'set' ? this.#headers.findIndex((old) => old.name.toLowerCase() === name) : -1;
    if (position < 0) {
      this.#headers.push(owned);
    } else {
      this.#headers[position] = owned;
      this.#headers = this.#headers.filter((old, index) => index <= position || old.name.toLowerCase() !== name);
    }
  }

  #check() {
    if (!this.#active) throw new PhantomError('InvalidOperation', 'header callback has finished');
    this.#signal.throwIfAborted();
    if (this.#edits.length >= 256) throw new PhantomError('InputLimit', 'a header hook exceeds 256 edits');
  }

  #finish() {
    this.#active = false;
    return this.#edits;
  }
}

module.exports = { HeaderHookContext, createHeaderHookContext };
