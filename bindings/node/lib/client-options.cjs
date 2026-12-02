// @ts-check
'use strict';

const { bytes } = require('./bytes.cjs');
const { PhantomError } = require('./errors.cjs');
const { networkOptions, poolOptions } = require('./network.cjs');
const { profileHandle } = require('./profile.cjs');
const { nativeRedirectPolicy, phaseTimeouts, retryPolicy } = require('./request-options.cjs');
const { requestDefaults } = require('./request-preparation.cjs');
const { socks4UserId } = require('./session.cjs');
const { clientCertificates, clientPins } = require('./tls.cjs');
const { integer } = require('./validation.cjs');

/** @typedef {import('../index.js').ClientOptions} ClientOptions */
/** @typedef {import('../index.js').DnsResolver} DnsResolver */
/** @typedef {import('./client-native.cjs').NativeClientOptions} NativeClientOptions */
/** @typedef {import('./client-native.cjs').NativeProfile} NativeProfile */

/** @param {unknown} options */
function prepareClientOptions(options) {
  if (options === null || typeof options !== 'object') {
    throw new PhantomError('InvalidArgument', 'client options are required');
  }

  const config = /** @type {ClientOptions} */ (options);
  const serverSpkiPins = clientPins(config, 'serverSpkiPins');
  const proxyServerSpkiPins = clientPins(config, 'proxyServerSpkiPins');
  /** @type {Pick<NativeClientOptions, 'clientCertificate' | 'clientCertificatesFor'>} */
  const certificates = clientCertificates(config);

  const selectedNetwork = networkOptions(config);
  const callerResolver = selectedNetwork?.callerResolver;
  /** @type {DnsResolver | undefined} */
  const resolver = selectedNetwork?.callerProvider;
  let network = selectedNetwork;
  if (selectedNetwork !== undefined && callerResolver !== undefined) {
    const { callerResolver: ignoredHandle, callerProvider: ignoredOwner, ...settings } = selectedNetwork;
    network = Object.freeze(settings);
  }

  const userId = Object.getOwnPropertyDescriptor(config, 'proxyUserId');
  if (userId && !Object.hasOwn(userId, 'value')) {
    throw new PhantomError('InvalidArgument', 'proxyUserId must be a data field');
  }
  const proxyUserId = userId?.value === undefined ? undefined : socks4UserId(userId.value);

  const pool = poolOptions(config);
  if (config.maximumActiveRequests !== undefined) {
    integer(config.maximumActiveRequests, 'maximumActiveRequests', 1, 1024);
  }

  /** @type {NativeProfile | undefined} */
  const profile = typeof config.profile === 'string' ? undefined : profileHandle(config.profile);
  const defaults = requestDefaults(config, profile?.contexts.includes('profile') ? 'profile' : undefined);

  /** @type {Omit<ClientOptions, 'clientCertificate' | 'clientCertificatesFor'>} */
  const { protocol, context, headers, headerHooks, requestHooks, ...remainingOptions } = config;
  /** @type {NativeClientOptions} */
  const nativeOptions = {
    ...remainingOptions,
    profile: typeof config.profile === 'string' ? config.profile : undefined,
    defaultContext: defaults.context,
    additionalRoots: config.additionalRoots?.map(bytes),
    additionalProxyRoots: config.additionalProxyRoots?.map(bytes),
    serverSpkiPins,
    proxyServerSpkiPins,
    ...certificates,
    timeouts: phaseTimeouts(config.timeouts),
    redirectPolicy: nativeRedirectPolicy(defaults.redirectPolicy),
    retryPolicy: retryPolicy(config.retryPolicy),
    network,
    proxyUserId,
    pool,
  };

  return { nativeOptions, profile, callerResolver, resolver, defaults };
}

module.exports = { prepareClientOptions };
