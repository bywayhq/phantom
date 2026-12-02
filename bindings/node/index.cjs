'use strict';

const { Client } = require('./lib/client.cjs');
const { AttemptBudget, RequestDiagnostics, TransferControl } = require('./lib/controls.cjs');
const { PhantomError } = require('./lib/errors.cjs');
const { EventSource } = require('./lib/event-source.cjs');
const { EventStream } = require('./lib/events.cjs');
const { HeaderHookContext } = require('./lib/header-hook-context.cjs');
const native = require('./lib/native.cjs');
const { PreparedBody } = require('./lib/prepared-body.cjs');
const { Profile } = require('./lib/profile.cjs');
const { RedirectDecision } = require('./lib/request-options.cjs');
const { Response } = require('./lib/response.cjs');
const {DnsAnswer, DnsResolver} = require('./lib/resolver.cjs');
const { ClientCertificate } = require('./lib/tls.cjs');
const { WebSocketConnection } = require('./lib/websocket.cjs');

module.exports = {
  AttemptBudget, Client, ClientCertificate, EventSource, EventStream, HeaderHookContext, PhantomError, PreparedBody, Profile,
  DnsAnswer, DnsResolver, RedirectDecision, RequestDiagnostics, Response, TransferControl, WebSocketConnection, profiles: () => native.profileIds(),
};
