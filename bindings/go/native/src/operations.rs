use crate::{
    client::{Config, Header, NativeClient, RequestSelection, SessionSharing},
    client_certificate,
    error::Failure,
    header_hook,
    policy::{ContentDecoding, RedirectPolicy, RequestPolicy},
    prepared_body,
    timeouts::Timeouts,
    upload::Upload,
};
use phantom::{Bytes, HttpAttemptBudget, TransferControl};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{
        Condvar, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::sync::{Notify, oneshot};

use response::{BodyOwner, Head, ReadLease, ReadResult, response_head};

pub(crate) mod caller_dns;
mod diagnostics;
pub(crate) mod event_source;
pub(crate) mod logical_hooks;
mod response;
pub(super) mod session;
pub(crate) mod sse;
pub(crate) mod state_transfer;
pub(crate) mod tcp_connector;
pub(crate) mod trailers;
mod transfer;
pub(crate) mod websocket;

pub(super) const MAX_METADATA: usize = 256 * 1024;
pub(super) const MAX_COMMAND: usize = 64 * 1024;
pub(super) const MAX_CHUNK: usize = 64 * 1024;
pub(super) const MAX_UPLOAD: usize = 8 * 1024 * 1024;
const MAX_UPLOADS: usize = 16 * 1024 * 1024;
const MAX_HANDLES: usize = 64;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Command {
    Identity,
    ParseClientCertificate {
        format: client_certificate::Format,
        certificate_chain: Vec<prepared_body::Span>,
        private_key: prepared_body::Span,
    },
    ReleaseClientCertificate {
        certificate: u64,
    },
    PrepareBody {
        encoding: prepared_body::Encoding,
        maximum: usize,
    },
    ReleasePreparedBody {
        prepared_body: u64,
    },
    NewClient {
        config: Config,
    },
    ForkClient {
        client: u64,
        sharing: SessionSharing,
        tcp_connector: Option<u64>,
    },
    ReleaseClient {
        client: u64,
    },
    NewBudget {
        maximum: usize,
    },
    ReleaseBudget {
        budget: u64,
    },
    BudgetRemaining {
        budget: u64,
    },
    BudgetAdmit {
        budget: u64,
    },
    NewTransfer {
        limits: transfer::Limits,
    },
    ReleaseTransfer {
        transfer: u64,
    },
    TransferSnapshot {
        transfer: u64,
    },
    NewDiagnostics {
        maximum: usize,
    },
    ReleaseDiagnostics {
        diagnostics: u64,
    },
    DiagnosticsSnapshot {
        diagnostics: u64,
    },
    CookieSet {
        client: u64,
        url: String,
        value: String,
    },
    CookieGet {
        client: u64,
        url: String,
    },
    CookieClear {
        client: u64,
    },
    NewUpload {
        client: u64,
        length: Option<u64>,
    },
    MultipartContentType {
        boundary: String,
    },
    NewMultipart {
        client: u64,
        boundary: String,
        parts: Vec<crate::multipart::Part>,
        maximum: usize,
    },
    WaitUploadPart {
        upload: u64,
    },
    WriteUpload {
        upload: u64,
        end: Option<bool>,
    },
    WaitUpload {
        upload: u64,
    },
    CloseUpload {
        upload: u64,
    },
    Request {
        client: u64,
        method: String,
        url: String,
        #[serde(default)]
        context: crate::policy::RequestContext,
        headers: Vec<Header>,
        #[serde(default)]
        trailers: Vec<Header>,
        expect_continue_nanoseconds: Option<u64>,
        budget: Option<u64>,
        transfer: Option<u64>,
        diagnostics: Option<u64>,
        #[serde(default)]
        timeouts: Timeouts,
        #[serde(default)]
        content_decoding: ContentDecoding,
        redirect_policy: Option<RedirectPolicy>,
        redirect_history_limit: Option<u64>,
        retry_policy: Option<crate::retry::RetryPolicy>,
        #[serde(default)]
        events: Option<sse::Limits>,
        has_body: bool,
        prepared_body: Option<u64>,
        upload: Option<u64>,
    },
    Read {
        body: u64,
        maximum: usize,
    },
    NextEvent {
        body: u64,
    },
    CloseBody {
        body: u64,
    },
    Shutdown {
        client: u64,
    },
    Maintain {
        client: u64,
        action: Maintenance,
    },
    ClearState {
        client: u64,
        category: Cache,
    },
    Cancel {
        operation: u64,
    },
    Ack {
        operation: u64,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Maintenance {
    CloseIdleConnections,
    RefreshConnections,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Cache {
    Dns,
    ClientHints,
    AltSvc,
    AltSvcRacingHistory,
    SessionTickets,
}

#[derive(Serialize)]
struct Reply {
    value: Option<Value>,
    error: Option<Failure>,
}

pub(super) fn failure(error: Failure) -> Vec<u8> {
    encode(Err(error))
}

fn native_identity() -> Value {
    json!({"abi": 2, "version": env!("CARGO_PKG_VERSION")})
}

fn encode(result: Result<Value, Failure>) -> Vec<u8> {
    let reply = match result {
        Ok(value) => Reply {
            value: Some(value),
            error: None,
        },
        Err(error) => Reply {
            value: None,
            error: Some(error),
        },
    };
    match serde_json::to_vec(&reply) {
        Ok(bytes) if bytes.len() <= MAX_METADATA => bytes,
        Ok(_) => b"{\"error\":{\"kind\":\"metadata_limit\"}}".to_vec(),
        Err(_) => b"{\"error\":{\"kind\":\"internal\"}}".to_vec(),
    }
}

pub(super) struct UploadPermit {
    bytes: usize,
    counter: &'static AtomicUsize,
}
impl Drop for UploadPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy)]
enum Target {
    DnsProvider,
    TcpProvider,
    Request(u64),
    WebSocketOpen(u64),
    EventSourceOpen(u64),
    EventSourceRead(u64),
    EventSourceHeader { client: u64, owner: u64 },
    WebSocketRead(u64),
    WebSocketWrite(u64),
    Read(u64),
    Shutdown(u64),
    Maintenance(u64),
    UploadWrite(u64),
    UploadWait(u64),
    UploadPart(u64),
    Session(u64),
    StateTransfer(u64),
}
struct Operation {
    target: Target,
    cancel: Option<oneshot::Sender<()>>,
    abandoned: bool,
    finished: bool,
    delivered: bool,
    reserved_response: Option<u64>,
    response: Option<u64>,
    snapshot: Option<phantom::SessionSnapshot>,
    state_transfer: Option<std::sync::Arc<crate::state_transfer::ResultData>>,
    event: Option<std::sync::Arc<sse::Read>>,
    websocket: Option<std::sync::Arc<websocket::ResultData>>,
    socket: Option<u64>,
    source: Option<u64>,
    source_result: Option<std::sync::Arc<event_source::ResultData>>,
    callback_call: Option<CallbackCall>,
    dns_cause: Option<std::sync::Arc<caller_dns::Cause>>,
    tcp_cause: Option<std::sync::Arc<tcp_connector::Cause>>,
}
struct CallbackCall {
    ticket: u64,
    invocation: CallbackInvocation,
    reply: Option<oneshot::Sender<Result<CallbackReply, header_hook::HostFailure>>>,
    host_owned: bool,
}
enum CallbackInvocation {
    Header(std::sync::Arc<header_hook::Invocation>),
    Redirect(std::sync::Arc<crate::redirect_hook::Invocation>),
    Logical(std::sync::Arc<logical_hooks::Invocation>),
}
enum CallbackReply {
    Header(Vec<header_hook::Edit>),
    Redirect(phantom::RedirectDecision),
    Logical,
}
pub(crate) struct Completion {
    pub(crate) operation: u64,
    pub(crate) result: Result<Completed, Failure>,
    pub(crate) data: Bytes,
}

pub(crate) enum Completed {
    Head(CompletedHead),
    Data,
    End(trailers::Snapshot),
    Complete,
    Part(usize),
    HeaderHook(u64),
    RedirectHook(u64),
    LogicalHook(u64),
    DnsWake,
    TcpWake,
}

#[derive(Serialize)]
pub(crate) struct CompletedHead {
    pub(crate) body: u64,
    pub(crate) status: u16,
    pub(crate) protocol: &'static str,
    pub(crate) headers: Vec<Header>,
    pub(crate) effective_url: String,
    pub(crate) redirects_followed: usize,
    pub(crate) connection_setup_retries: usize,
    pub(crate) decoded_content_codings: Vec<&'static str>,
    pub(crate) redirect_history: Option<crate::policy::RedirectHistory>,
}

impl Completion {
    // Unit tests inspect the same typed projection through JSON assertions.
    // The Go completion pump reads the owned typed result directly.
    #[cfg(test)]
    pub(super) fn metadata(&self) -> Vec<u8> {
        let (value, error) = match &self.result {
            Ok(Completed::Head(head)) => (
                Some(match serde_json::to_value(head) {
                    Ok(value) => value,
                    Err(_) => return terminal_error(self.operation, "internal"),
                }),
                None,
            ),
            Ok(Completed::Data) => (Some(json!({"eof":false})), None),
            Ok(Completed::End(trailers)) => (Some(json!({"eof":true,"trailers":trailers})), None),
            Ok(Completed::Complete) => (Some(json!({})), None),
            Ok(Completed::Part(part)) => (Some(json!({"part":part})), None),
            Ok(Completed::HeaderHook(ticket)) => (Some(json!({"header_hook":ticket})), None),
            Ok(Completed::RedirectHook(ticket)) => (Some(json!({"redirect_hook":ticket})), None),
            Ok(Completed::LogicalHook(ticket)) => (Some(json!({"logical_hook":ticket})), None),
            Ok(Completed::DnsWake) => (Some(json!({"dns":true})), None),
            Ok(Completed::TcpWake) => (Some(json!({"tcp":true})), None),
            Err(error) => (None, Some(error)),
        };
        serde_json::to_vec(&json!({"operation":self.operation,"value":value,"error":error,"data_length":self.data.len()}))
            .unwrap_or_else(|_| terminal_error(self.operation, "internal"))
    }
}

impl Completed {
    fn metadata_size(&self) -> usize {
        let fields = |headers: &[Header]| {
            headers.iter().fold(0usize, |size, header| {
                size.saturating_add(40)
                    .saturating_add(header.name.len())
                    .saturating_add(header.value.len())
            })
        };
        match self {
            Self::Head(head) => 256usize
                .saturating_add(head.effective_url.len())
                .saturating_add(fields(&head.headers))
                .saturating_add(
                    head.decoded_content_codings
                        .iter()
                        .map(|name| name.len() + 40)
                        .sum::<usize>(),
                )
                .saturating_add(
                    head.redirect_history
                        .as_ref()
                        .map_or(0, |history| history.metadata_size()),
                ),
            Self::End(trailers) => 256usize.saturating_add(fields(&trailers.headers)),
            _ => 256,
        }
    }
}

struct Queued {
    operation: u64,
    completion: Completion,
}
struct State {
    failed: bool,
    next: u64,
    clients: HashMap<u64, NativeClient>,
    dns_providers: HashMap<u64, std::sync::Arc<caller_dns::Provider>>,
    tcp_connectors: HashMap<u64, std::sync::Arc<tcp_connector::Provider>>,
    budgets: HashMap<u64, HttpAttemptBudget>,
    transfers: HashMap<u64, TransferControl>,
    diagnostics: HashMap<u64, std::sync::Arc<diagnostics::Owner>>,
    bodies: HashMap<u64, std::sync::Arc<BodyOwner>>,
    streams: HashMap<u64, std::sync::Arc<Upload>>,
    sockets: HashMap<u64, std::sync::Arc<websocket::Socket>>,
    sources: HashMap<u64, std::sync::Arc<event_source::Owner>>,
    source_hooks: HashMap<u64, std::sync::Arc<event_source::header_hooks::Owner>>,
    operations: HashMap<u64, Operation>,
    ready: VecDeque<Queued>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            failed: false,
            next: 1,
            clients: HashMap::new(),
            dns_providers: HashMap::new(),
            tcp_connectors: HashMap::new(),
            budgets: HashMap::new(),
            transfers: HashMap::new(),
            diagnostics: HashMap::new(),
            bodies: HashMap::new(),
            streams: HashMap::new(),
            sockets: HashMap::new(),
            sources: HashMap::new(),
            source_hooks: HashMap::new(),
            operations: HashMap::new(),
            ready: VecDeque::new(),
        }
    }
}
impl State {
    fn fork_client(
        &mut self,
        client: u64,
        sharing: SessionSharing,
        tcp_connector: Option<u64>,
    ) -> Result<Value, Failure> {
        if !self.clients.contains_key(&client) {
            return Err(Failure::new("client_closed"));
        }
        if self.clients.len() >= MAX_HANDLES {
            return Err(Failure::new("capacity"));
        }
        let id = self.id()?;
        let source = self
            .clients
            .get(&client)
            .ok_or_else(|| Failure::new("client_closed"))?;
        let fork = match tcp_connector {
            Some(id) => source.fork_with_connector(
                sharing,
                self.tcp_connectors
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| Failure::new("tcp_connector_closed"))?,
            )?,
            None if source.tcp_owner.is_some() => {
                return Err(Failure::new("tcp_connector_required"));
            }
            None => source.fork(sharing),
        };
        self.clients.insert(id, fork);
        Ok(json!({"id": id}))
    }

    fn id(&mut self) -> Result<u64, Failure> {
        let id = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| Failure::new("capacity"))?;
        Ok(id)
    }
    fn reserve(&mut self, target: Target) -> Result<(u64, oneshot::Receiver<()>), Failure> {
        match target {
            Target::DnsProvider | Target::TcpProvider => {}
            Target::EventSourceHeader { owner, .. } => {
                let pending = self.operations.values().any(|operation| {
                    matches!(operation.target, Target::EventSourceHeader { owner: current, .. } if current == owner)
                });
                if pending {
                    return Err(Failure::new("source_header_pending"));
                }
                if self
                    .operations
                    .values()
                    .filter(|operation| {
                        matches!(operation.target, Target::EventSourceHeader { .. })
                    })
                    .count()
                    >= MAX_HANDLES
                {
                    return Err(Failure::new("capacity"));
                }
            }
            Target::UploadWrite(upload)
            | Target::UploadWait(upload)
            | Target::UploadPart(upload) => {
                // Each bounded upload owns one writer, one terminal waiter
                // and, for multipart, one current-part demand waiter.
                // They do not reduce request or response-read admission capacity.
                if self
                    .operations
                    .values()
                    .filter(|op| {
                        matches!(
                            (target, op.target),
                            (Target::UploadWrite(_), Target::UploadWrite(_))
                                | (Target::UploadWait(_), Target::UploadWait(_))
                                | (Target::UploadPart(_), Target::UploadPart(_))
                        )
                    })
                    .count()
                    >= MAX_HANDLES
                {
                    return Err(Failure::new("capacity"));
                }
                if self
                    .operations
                    .values()
                    .any(|op| match (target, op.target) {
                        (Target::UploadWrite(_), Target::UploadWrite(id))
                        | (Target::UploadWait(_), Target::UploadWait(id)) => id == upload,
                        (Target::UploadPart(_), Target::UploadPart(id)) => id == upload,
                        _ => false,
                    })
                {
                    return Err(Failure::new("upload_operation_pending"));
                }
            }
            Target::WebSocketRead(socket) | Target::WebSocketWrite(socket) => {
                let pending = self.operations.values().any(|operation| {
                    matches!(
                        (target, operation.target),
                        (Target::WebSocketRead(_), Target::WebSocketRead(id))
                            | (Target::WebSocketWrite(_), Target::WebSocketWrite(id))
                            if id == socket
                    )
                });
                if pending {
                    return Err(Failure::new(match target {
                        Target::WebSocketRead(_) => "websocket_read_pending",
                        _ => "websocket_write_pending",
                    }));
                }
                if self
                    .operations
                    .values()
                    .filter(|operation| {
                        matches!(
                            (target, operation.target),
                            (Target::WebSocketRead(_), Target::WebSocketRead(_))
                                | (Target::WebSocketWrite(_), Target::WebSocketWrite(_))
                        )
                    })
                    .count()
                    >= MAX_HANDLES
                {
                    return Err(Failure::new("capacity"));
                }
            }
            Target::Shutdown(client) => {
                if self
                    .operations
                    .values()
                    .filter(|op| matches!(op.target, Target::Shutdown(_)))
                    .count()
                    >= MAX_HANDLES
                {
                    return Err(Failure::new("capacity"));
                }
                if self.operations.values().any(|op| {
                    matches!(op.target, Target::Shutdown(id) if id == client) && !op.abandoned
                }) {
                    return Err(Failure::new("shutdown_in_progress"));
                }
            }
            Target::Read(_) | Target::EventSourceRead(_) => {
                // Existing response bodies must remain readable while request,
                // maintenance or snapshot work fills ordinary admission.
                if self
                    .operations
                    .values()
                    .filter(|op| matches!(op.target, Target::Read(_) | Target::EventSourceRead(_)))
                    .count()
                    >= MAX_HANDLES
                {
                    return Err(Failure::new("capacity"));
                }
            }
            _ => {
                if self
                    .operations
                    .values()
                    .filter(|op| {
                        !matches!(
                            op.target,
                            Target::DnsProvider
                                | Target::TcpProvider
                                | Target::Read(_)
                                | Target::EventSourceHeader { .. }
                                | Target::EventSourceRead(_)
                                | Target::WebSocketRead(_)
                                | Target::WebSocketWrite(_)
                                | Target::Shutdown(_)
                                | Target::UploadWrite(_)
                                | Target::UploadWait(_)
                                | Target::UploadPart(_)
                        )
                    })
                    .count()
                    >= MAX_HANDLES
                {
                    return Err(Failure::new("capacity"));
                }
            }
        }
        let reserved_response = if matches!(
            target,
            Target::Request(_) | Target::WebSocketOpen(_) | Target::EventSourceOpen(_)
        ) {
            let pending = self
                .operations
                .values()
                .filter(|operation| operation.reserved_response.is_some())
                .count();
            if self
                .bodies
                .len()
                .saturating_add(self.sockets.len())
                .saturating_add(self.sources.len())
                .saturating_add(pending)
                >= MAX_HANDLES
            {
                return Err(Failure::new("capacity"));
            }
            // Both custody and the eventual body ID are acquired before send.
            // Receiving a response cannot introduce a new admission failure.
            Some(self.id()?)
        } else {
            None
        };
        let id = self.id()?;
        let (cancel, receiver) = oneshot::channel();
        self.operations.insert(
            id,
            Operation {
                target,
                cancel: Some(cancel),
                abandoned: false,
                finished: false,
                delivered: false,
                reserved_response,
                response: None,
                snapshot: None,
                state_transfer: None,
                event: None,
                websocket: None,
                socket: None,
                source: None,
                source_result: None,
                callback_call: None,
                dns_cause: None,
                tcp_cause: None,
            },
        );
        Ok((id, receiver))
    }
    fn close_body(&mut self, body: u64) {
        if let Some(owner) = self.bodies.remove(&body) {
            owner.close();
        }
    }
    fn close_socket(&mut self, socket: u64) {
        if let Some(owner) = self.sockets.remove(&socket) {
            owner.abort();
        }
    }
    fn close_source(&mut self, source: u64, closed_sources: &mut Vec<event_source::ClosedSource>) {
        if let Some(owner) = self.sources.remove(&source)
            && let Some(source) = owner.close()
        {
            closed_sources.push(source);
        }
    }
    fn release_client(
        &mut self,
        client: u64,
        closed_sources: &mut Vec<event_source::ClosedSource>,
    ) -> Option<NativeClient> {
        for owner in self
            .source_hooks
            .values()
            .filter(|owner| owner.client == client)
        {
            owner.close();
        }
        let sources: Vec<_> = self
            .sources
            .iter()
            .filter_map(|(id, owner)| (owner.client == client).then_some(*id))
            .collect();
        for source in &sources {
            self.close_source(*source, closed_sources);
        }
        let sockets: Vec<_> = self
            .sockets
            .iter()
            .filter_map(|(id, owner)| (owner.client == client).then_some(*id))
            .collect();
        for socket in &sockets {
            self.close_socket(*socket);
        }
        let released = self.clients.remove(&client);
        let uploads: Vec<_> = self
            .streams
            .iter()
            .filter_map(|(id, owner)| (owner.client == client).then_some(*id))
            .collect();
        for upload in &uploads {
            if let Some(owner) = self.streams.remove(upload) {
                owner.close();
            }
        }
        let bodies: Vec<_> = self
            .bodies
            .iter()
            .filter_map(|(id, owner)| (owner.client == client).then_some(*id))
            .collect();
        for body in &bodies {
            self.close_body(*body);
        }
        let operations: Vec<_> = self
            .operations
            .iter()
            .filter_map(|(id, op)| match op.target {
                Target::Request(owner)
                | Target::WebSocketOpen(owner)
                | Target::EventSourceOpen(owner)
                | Target::EventSourceHeader { client: owner, .. }
                | Target::Shutdown(owner)
                | Target::Maintenance(owner)
                | Target::Session(owner)
                | Target::StateTransfer(owner)
                    if owner == client =>
                {
                    Some(*id)
                }
                Target::Read(body) if bodies.contains(&body) => Some(*id),
                Target::EventSourceRead(source) if sources.contains(&source) => Some(*id),
                Target::WebSocketRead(socket) | Target::WebSocketWrite(socket)
                    if sockets.contains(&socket) =>
                {
                    Some(*id)
                }
                Target::UploadWrite(upload)
                | Target::UploadWait(upload)
                | Target::UploadPart(upload)
                    if uploads.contains(&upload) =>
                {
                    Some(*id)
                }
                _ => None,
            })
            .collect();
        for operation in operations {
            self.cancel(operation, closed_sources);
        }
        released
    }
    fn cancel(&mut self, id: u64, closed_sources: &mut Vec<event_source::ClosedSource>) {
        let Some(operation) = self.operations.get_mut(&id) else {
            return;
        };
        operation.abandoned = true;
        if let Some(cancel) = operation.cancel.take() {
            let _ = cancel.send(());
        }
        let body = operation.response.or(match operation.target {
            Target::Read(body) => Some(body),
            _ => None,
        });
        let socket = operation.socket.or(match operation.target {
            Target::WebSocketRead(socket) | Target::WebSocketWrite(socket) => Some(socket),
            _ => None,
        });
        let source = operation.source.or(match operation.target {
            Target::EventSourceRead(source) => Some(source),
            _ => None,
        });
        let finished = operation.finished;
        let host_owned = operation
            .callback_call
            .as_ref()
            .is_some_and(|call| call.host_owned);
        if let Some(source) = source {
            self.close_source(source, closed_sources);
        }
        if let Some(socket) = socket {
            self.close_socket(socket);
        }
        if let Some(body) = body {
            self.close_body(body);
        }
        if finished && !host_owned {
            self.operations.remove(&id);
            self.ready.retain(|entry| entry.operation != id);
        }
    }
}

struct Global {
    state: Mutex<State>,
    ready: Condvar,
    settled: Notify,
    uploads: AtomicUsize,
    websocket_bytes: AtomicUsize,
    runtime: tokio::runtime::Runtime,
}
fn global() -> Result<&'static Global, Failure> {
    static GLOBAL: OnceLock<Result<Global, Failure>> = OnceLock::new();
    GLOBAL
        .get_or_init(|| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| Failure::new("runtime_unavailable"))?;
            Ok(Global {
                state: Mutex::new(State::default()),
                ready: Condvar::new(),
                settled: Notify::new(),
                uploads: AtomicUsize::new(0),
                websocket_bytes: AtomicUsize::new(0),
                runtime,
            })
        })
        .as_ref()
        .map_err(Clone::clone)
}

enum Outcome {
    Head(Head),
    Read(ReadResult),
    Complete,
    Part(usize),
    Event(sse::Read),
    WebSocket(websocket::Finished),
    EventSource(event_source::Finished),
    StateTransfer(crate::state_transfer::ResultData),
}

impl Global {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => self.recover(poisoned.into_inner()),
        }
    }
    fn recover<'a>(
        &'a self,
        state: std::sync::MutexGuard<'a, State>,
    ) -> std::sync::MutexGuard<'a, State> {
        let mut closed_sources = Vec::new();
        let state = self.recover_locked(state, &mut closed_sources);
        if closed_sources.is_empty() {
            return state;
        }
        drop(state);
        drop(closed_sources);
        self.lock()
    }
    fn recover_locked<'a>(
        &self,
        mut state: std::sync::MutexGuard<'a, State>,
        closed_sources: &mut Vec<event_source::ClosedSource>,
    ) -> std::sync::MutexGuard<'a, State> {
        if !state.failed {
            state.failed = true;
            for (_, source) in state.sources.drain() {
                if let Some(source) = source.close() {
                    closed_sources.push(source);
                }
            }
            for (_, socket) in state.sockets.drain() {
                socket.abort();
            }
            for (_, body) in state.bodies.drain() {
                body.close();
            }
            for (_, upload) in state.streams.drain() {
                upload.close();
            }
            state.ready.clear();
            let mut terminal = Vec::new();
            state.operations.retain(|id, operation| {
                if let Some(cancel) = operation.cancel.take() {
                    let _ = cancel.send(());
                }
                operation.response = None;
                operation.reserved_response = None;
                operation.snapshot = None;
                operation.state_transfer = None;
                operation.event = None;
                operation.websocket = None;
                operation.socket = None;
                operation.source = None;
                operation.source_result = None;
                if operation
                    .callback_call
                    .as_ref()
                    .is_some_and(|call| !call.host_owned)
                {
                    operation.callback_call = None;
                } else if let Some(call) = &mut operation.callback_call {
                    // Delivered host code still owes handback after registry failure.
                    call.reply.take();
                }
                operation.finished = true;
                if operation.abandoned {
                    return operation
                        .callback_call
                        .as_ref()
                        .is_some_and(|call| call.host_owned);
                }
                if !operation.delivered {
                    terminal.push(*id);
                }
                true
            });
            for id in terminal {
                state.ready.push_back(Queued {
                    operation: id,
                    completion: Completion {
                        operation: id,
                        result: Err(Failure::new("internal")),
                        data: Bytes::new(),
                    },
                });
            }
            self.ready.notify_all();
            self.settled.notify_waiters();
        }
        state
    }
    fn upload(&'static self, size: usize) -> Result<UploadPermit, Failure> {
        if size > MAX_UPLOAD {
            return Err(Failure::new("upload_limit"));
        }
        let mut used = self.uploads.load(Ordering::SeqCst);
        loop {
            let next = used
                .checked_add(size)
                .filter(|next| *next <= MAX_UPLOADS)
                .ok_or_else(|| Failure::new("capacity"))?;
            match self
                .uploads
                .compare_exchange(used, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(actual) => used = actual,
            }
        }
        Ok(UploadPermit {
            bytes: size,
            counter: &self.uploads,
        })
    }
    fn websocket_bytes(&'static self, size: usize) -> Result<UploadPermit, Failure> {
        const MAXIMUM: usize = 128 * 1024 * 1024;
        let mut used = self.websocket_bytes.load(Ordering::SeqCst);
        loop {
            let next = used
                .checked_add(size)
                .filter(|next| *next <= MAXIMUM)
                .ok_or_else(|| Failure::new("websocket_capacity"))?;
            match self.websocket_bytes.compare_exchange(
                used,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Ok(UploadPermit {
                        bytes: size,
                        counter: &self.websocket_bytes,
                    });
                }
                Err(actual) => used = actual,
            }
        }
    }
    async fn shutdown(&self, client: u64, native: phantom::Client) -> Result<(), Failure> {
        // Sends/openings enter core lifecycle on their first poll. Preserve
        // work admitted by this registry before closing core admission. A
        // retry also waits for cancelled shutdown futures to release custody.
        loop {
            let settled = self.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            let pending = {
                let state = self.lock();
                if state.failed {
                    return Err(Failure::new("internal"));
                }
                if !state.clients.contains_key(&client) {
                    return Err(Failure::new("client_closed"));
                }
                state.operations.values().any(|operation| {
                    (!operation.finished
                        || operation
                            .callback_call
                            .as_ref()
                            .is_some_and(|call| call.host_owned))
                        && match operation.target {
                            Target::Request(owner)
                            | Target::WebSocketOpen(owner)
                            | Target::EventSourceOpen(owner)
                            | Target::EventSourceHeader { client: owner, .. } => owner == client,
                            Target::StateTransfer(owner) => owner == client,
                            Target::Shutdown(owner) => owner == client && operation.abandoned,
                            _ => false,
                        }
                }) || state
                    .sources
                    .values()
                    .any(|owner| owner.client == client && !owner.is_closed())
            };
            if !pending {
                break;
            }
            settled.await;
        }
        native.shutdown().await;
        Ok(())
    }
    fn spawn(
        &'static self,
        id: u64,
        cancel: oneshot::Receiver<()>,
        future: impl Future<Output = Result<Outcome, Failure>> + Send + 'static,
    ) {
        let task = self.runtime.spawn(async move {
            tokio::select! { result = future => result, _ = cancel => Err(Failure::new("cancelled")) }
        });
        self.runtime.spawn(async move {
            let result = task.await.unwrap_or_else(|_| Err(Failure::new("internal")));
            self.finish(id, result);
        });
    }
    fn finish(&self, id: u64, result: Result<Outcome, Failure>) {
        let mut closed_sources = Vec::new();
        let mut state = self.lock();
        let Some(operation) = state.operations.get_mut(&id) else {
            return;
        };
        if operation.abandoned {
            if operation
                .callback_call
                .as_ref()
                .is_some_and(|call| call.host_owned)
            {
                operation.finished = true;
                operation.cancel = None;
            } else {
                state.operations.remove(&id);
                state.ready.retain(|entry| entry.operation != id);
            }
            self.settled.notify_waiters();
            return;
        }
        if operation.finished {
            return;
        }
        let reserved_response = operation.reserved_response.take();
        let mut data = Bytes::new();
        let result = match result {
            Ok(Outcome::StateTransfer(result)) => {
                if let Some(operation) = state.operations.get_mut(&id) {
                    operation.state_transfer = Some(std::sync::Arc::new(result));
                }
                Ok(Completed::Complete)
            }
            Ok(Outcome::EventSource(finished)) => event_source::finish(
                &mut state,
                id,
                reserved_response,
                finished,
                &mut closed_sources,
            ),
            Ok(Outcome::WebSocket(finished)) => {
                websocket::finish(&mut state, id, reserved_response, finished)
            }
            Ok(Outcome::Head(head)) => reserved_response
                .ok_or_else(|| Failure::new("internal"))
                .map(|body| {
                    state.bodies.insert(body, head.body);
                    if let Some(operation) = state.operations.get_mut(&id) {
                        operation.response = Some(body);
                    }
                    Completed::Head(CompletedHead {
                        body,
                        status: head.status,
                        protocol: head.protocol,
                        headers: head.headers,
                        effective_url: head.effective_url,
                        redirects_followed: head.redirects_followed,
                        connection_setup_retries: head.connection_setup_retries,
                        decoded_content_codings: head.decoded_content_codings,
                        redirect_history: head.redirect_history,
                    })
                }),
            Ok(Outcome::Read(read)) => {
                if matches!(&read, ReadResult::End(_))
                    && let Some(Operation {
                        target: Target::Read(body),
                        ..
                    }) = state.operations.get(&id)
                {
                    let body = *body;
                    state.close_body(body);
                }
                match read {
                    ReadResult::Data(bytes) => {
                        data = bytes;
                        Ok(Completed::Data)
                    }
                    ReadResult::End(trailers) => trailers::snapshot(&trailers).map(Completed::End),
                }
            }
            Ok(Outcome::Event(mut event)) => {
                if event.finished()
                    && let Some(Operation {
                        target: Target::Read(body),
                        ..
                    }) = state.operations.get(&id)
                {
                    let body = *body;
                    state.close_body(body);
                }
                let completed = event
                    .trailers
                    .take()
                    .map_or(Completed::Complete, Completed::End);
                if let Some(operation) = state.operations.get_mut(&id) {
                    operation.event = Some(std::sync::Arc::new(event));
                }
                Ok(completed)
            }
            Ok(Outcome::Complete) => Ok(Completed::Complete),
            Ok(Outcome::Part(index)) => Ok(Completed::Part(index)),
            Err(error) => {
                if let Some(Operation {
                    target: Target::Read(body),
                    ..
                }) = state.operations.get(&id)
                {
                    let body = *body;
                    state.close_body(body);
                }
                Err(error)
            }
        };
        let result = match result {
            Ok(value) if value.metadata_size() > MAX_METADATA => {
                let body = state.operations.get(&id).and_then(|operation| {
                    operation.response.or(match operation.target {
                        Target::Read(body) => Some(body),
                        _ => None,
                    })
                });
                if let Some(body) = body {
                    state.close_body(body);
                }
                let socket = state
                    .operations
                    .get(&id)
                    .and_then(|operation| operation.socket);
                if let Some(socket) = socket {
                    state.close_socket(socket);
                }
                let source = state
                    .operations
                    .get(&id)
                    .and_then(|operation| operation.source);
                if let Some(source) = source {
                    state.close_source(source, &mut closed_sources);
                }
                if let Some(operation) = state.operations.get_mut(&id) {
                    operation.source = None;
                    operation.response = None;
                    operation.socket = None;
                }
                data = Bytes::new();
                Err(Failure::new("metadata_limit"))
            }
            result => result,
        };
        if let Some(operation) = state.operations.get_mut(&id) {
            operation.dns_cause = result
                .as_ref()
                .err()
                .and_then(|error| error.dns_cause.clone());
            operation.tcp_cause = result
                .as_ref()
                .err()
                .and_then(|error| error.tcp_cause.clone());
            operation.finished = true;
            operation.cancel = None;
        }
        state.ready.push_back(Queued {
            operation: id,
            completion: Completion {
                operation: id,
                result,
                data,
            },
        });
        self.ready.notify_one();
        self.settled.notify_waiters();
    }
}

#[cfg(test)]
fn terminal_error(id: u64, kind: &str) -> Vec<u8> {
    // Both fields are internal scalars; this fallback always retains correlation.
    format!("{{\"operation\":{id},\"error\":{{\"kind\":\"{kind}\"}},\"data_length\":0}}")
        .into_bytes()
}

pub(super) fn dispatch(input: &[u8], bytes: &[u8]) -> Vec<u8> {
    let command: Command = match serde_json::from_slice(input) {
        Ok(command) => command,
        Err(_) => return failure(Failure::new("invalid_command")),
    };
    if let Command::DiagnosticsSnapshot { diagnostics } = command {
        let result = (|| {
            let owner = global()?
                .lock()
                .diagnostics
                .get(&diagnostics)
                .cloned()
                .ok_or_else(|| Failure::new("invalid_handle"))?;
            // Copy/encode outside the HTTP registry lock. The observer retains
            // shared certificate bytes and survives a concurrent handle close.
            owner.reply()
        })();
        return result.unwrap_or_else(failure);
    }
    encode(execute(command, bytes).map(Execution::json))
}

pub(crate) enum Execution {
    Operation(u64),
    Complete,
    Json(Value),
}
impl Execution {
    fn json(self) -> Value {
        match self {
            Self::Operation(id) => json!({"operation":id}),
            Self::Complete => json!({}),
            Self::Json(value) => value,
        }
    }
}

pub(crate) fn event_result(id: u64) -> Result<std::sync::Arc<sse::Read>, Failure> {
    let state = global()?.lock();
    state
        .operations
        .get(&id)
        .filter(|operation| !operation.abandoned && operation.delivered)
        .and_then(|operation| operation.event.clone())
        .ok_or_else(|| Failure::new("sse_result_unavailable"))
}

pub(crate) fn execute(command: Command, bytes: &[u8]) -> Result<Execution, Failure> {
    execute_with_header_hooks(command, bytes, 0)
}

pub(crate) fn execute_with_header_hooks(
    command: Command,
    bytes: &[u8],
    hooks: usize,
) -> Result<Execution, Failure> {
    execute_with_callbacks(command, bytes, hooks, false)
}

pub(crate) fn execute_with_callbacks(
    command: Command,
    bytes: &[u8],
    hooks: usize,
    redirects: bool,
) -> Result<Execution, Failure> {
    execute_with_logical_hooks(command, bytes, hooks, redirects, 0)
}

pub(crate) fn execute_with_logical_hooks(
    command: Command,
    bytes: &[u8],
    hooks: usize,
    redirects: bool,
    phases: u8,
) -> Result<Execution, Failure> {
    execute_with_request_options(
        command,
        bytes,
        hooks,
        redirects,
        phases,
        RequestSelection::default(),
    )
}

pub(super) fn execute_with_request_options(
    command: Command,
    bytes: &[u8],
    hooks: usize,
    redirects: bool,
    phases: u8,
    selection: RequestSelection,
) -> Result<Execution, Failure> {
    let mut closed_sources = Vec::new();
    if phases > 7
        || hooks > 256
        || ((hooks != 0 || redirects || phases != 0)
            && !matches!(&command, Command::Request { .. }))
    {
        return Err(Failure::new("invalid_header_hooks"));
    }
    (|| {
        if matches!(command, Command::Identity) {
            return Ok(Execution::Json(native_identity()));
        }
        // Preparation owns CPU work and needs neither an HTTP runtime nor its lock.
        let mut multipart = None;
        let mut multipart_buffer = None;
        let command = match command {
            Command::ParseClientCertificate {
                format,
                certificate_chain,
                private_key,
            } => {
                return client_certificate::parse(format, certificate_chain, private_key, bytes)
                    .map(Execution::Json);
            }
            Command::ReleaseClientCertificate { certificate } => {
                return client_certificate::release(certificate).map(Execution::Json);
            }
            Command::MultipartContentType { boundary } => {
                return crate::multipart::content_type(&boundary)
                    .map(|content_type| Execution::Json(json!({"content_type": content_type})));
            }
            Command::NewMultipart {
                client,
                boundary,
                parts,
                maximum,
            } => {
                multipart_buffer = Some(global()?.upload(bytes.len())?);
                multipart = Some(crate::multipart::Multipart::new(
                    client, &boundary, parts, bytes, maximum,
                )?);
                Command::NewUpload {
                    client,
                    length: None,
                }
            }
            Command::PrepareBody { encoding, maximum } => {
                return prepared_body::prepare(encoding, bytes, maximum).map(Execution::Json);
            }
            Command::ReleasePreparedBody { prepared_body } => {
                return prepared_body::release(prepared_body).map(Execution::Json);
            }
            command => command,
        };
        let prepared = match &command {
            Command::Request {
                prepared_body: Some(id),
                has_body,
                upload,
                ..
            } => {
                if *has_body || upload.is_some() || !bytes.is_empty() {
                    return Err(Failure::new("invalid_prepared_body"));
                }
                Some(prepared_body::get(*id)?)
            }
            _ => None,
        };
        let global = global()?;
        let mut state = global.lock();
        if state.failed
            && !matches!(
                command,
                Command::ReleaseClient { .. }
                    | Command::ReleaseBudget { .. }
                    | Command::ReleaseDiagnostics { .. }
                    | Command::CloseBody { .. }
                    | Command::CloseUpload { .. }
                    | Command::Cancel { .. }
                    | Command::Ack { .. }
            )
        {
            return Err(Failure::new("internal"));
        }
        match command {
            Command::Identity => Ok(Execution::Json(native_identity())),
            Command::PrepareBody { .. }
            | Command::ReleasePreparedBody { .. }
            | Command::ParseClientCertificate { .. }
            | Command::ReleaseClientCertificate { .. }
            | Command::MultipartContentType { .. }
            | Command::NewMultipart { .. } => Err(Failure::new("internal")),
            Command::NewClient { mut config } => {
                if state.clients.len() >= MAX_HANDLES {
                    return Err(Failure::new("capacity"));
                }
                config.prepare_caller_dns(|id| {
                    state
                        .dns_providers
                        .get(&id)
                        .ok_or_else(|| Failure::new("dns_resolver_closed"))?
                        .resolver()
                })?;
                config.prepare_tcp_connector(|id| {
                    state
                        .tcp_connectors
                        .get(&id)
                        .cloned()
                        .ok_or_else(|| Failure::new("tcp_connector_closed"))
                })?;
                config.prepare_environment_proxies(bytes)?;
                let client = NativeClient::new(config)?;
                let id = state.id()?;
                state.clients.insert(id, client);
                Ok(Execution::Json(json!({"id":id})))
            }
            Command::ForkClient {
                client,
                sharing,
                tcp_connector,
            } => state
                .fork_client(client, sharing, tcp_connector)
                .map(Execution::Json),
            Command::ReleaseClient { client } => {
                let released = state.release_client(client, &mut closed_sources);
                drop(state);
                if let Some(client) = released {
                    if let Some(owner) = &client.tcp_owner {
                        owner.stop(false);
                    }
                    drop(client);
                }
                global.settled.notify_waiters();
                Ok(Execution::Complete)
            }
            Command::NewBudget { maximum } => {
                if state.budgets.len() >= MAX_HANDLES {
                    return Err(Failure::new("capacity"));
                }
                let id = state.id()?;
                state.budgets.insert(id, HttpAttemptBudget::new(maximum));
                Ok(Execution::Json(json!({"id":id})))
            }
            Command::ReleaseBudget { budget } => {
                state.budgets.remove(&budget);
                Ok(Execution::Complete)
            }
            Command::BudgetRemaining { budget } => Ok(Execution::Json(
                json!({"remaining":state.budgets.get(&budget).ok_or_else(|| Failure::new("invalid_handle"))?.remaining()}),
            )),
            Command::BudgetAdmit { budget } => {
                state
                    .budgets
                    .get(&budget)
                    .ok_or_else(|| Failure::new("invalid_handle"))?
                    .try_admit()
                    .map_err(|_| Failure::new("attempt_budget_exhausted"))?;
                Ok(Execution::Complete)
            }
            Command::NewTransfer { limits } => {
                let control = limits.control()?;
                if state.transfers.len() >= MAX_HANDLES {
                    return Err(Failure::new("capacity"));
                }
                let id = state.id()?;
                state.transfers.insert(id, control);
                Ok(Execution::Json(json!({"id": id})))
            }
            Command::ReleaseTransfer { transfer } => {
                state.transfers.remove(&transfer);
                Ok(Execution::Complete)
            }
            Command::TransferSnapshot { transfer } => {
                let control = state
                    .transfers
                    .get(&transfer)
                    .ok_or_else(|| Failure::new("invalid_handle"))?;
                Ok(Execution::Json(transfer::snapshot(control)))
            }
            Command::NewDiagnostics { maximum } => {
                let owner = diagnostics::Owner::new(maximum)?;
                if state.diagnostics.len() >= MAX_HANDLES {
                    return Err(Failure::new("capacity"));
                }
                let id = state.id()?;
                state.diagnostics.insert(id, std::sync::Arc::new(owner));
                Ok(Execution::Json(json!({"id": id})))
            }
            Command::ReleaseDiagnostics { diagnostics } => {
                state.diagnostics.remove(&diagnostics);
                Ok(Execution::Complete)
            }
            Command::DiagnosticsSnapshot { .. } => Err(Failure::new("internal")),
            Command::CookieSet { client, url, value } => {
                state
                    .clients
                    .get(&client)
                    .ok_or_else(|| Failure::new("invalid_handle"))?
                    .client
                    .cookie_jar()
                    .ok_or_else(|| Failure::new("cookies_disabled"))?
                    .set_cookie(&url, &value)
                    .map_err(|_| Failure::new("invalid_cookie"))?;
                Ok(Execution::Complete)
            }
            Command::CookieGet { client, url } => Ok(Execution::Json(
                json!({"cookie":state.clients.get(&client).ok_or_else(|| Failure::new("invalid_handle"))?.client.cookie_jar().ok_or_else(|| Failure::new("cookies_disabled"))?.request_value(&url).map_err(|_| Failure::new("invalid_cookie_url"))?}),
            )),
            Command::CookieClear { client } => {
                state
                    .clients
                    .get(&client)
                    .ok_or_else(|| Failure::new("invalid_handle"))?
                    .client
                    .cookie_jar()
                    .ok_or_else(|| Failure::new("cookies_disabled"))?
                    .clear();
                Ok(Execution::Complete)
            }
            Command::NewUpload { client, length } => {
                let owner = state
                    .clients
                    .get(&client)
                    .ok_or_else(|| Failure::new("client_closed"))?;
                if owner.closing {
                    return Err(Failure::new("client_closed"));
                }
                if state.streams.len() >= MAX_HANDLES {
                    return Err(Failure::new("capacity"));
                }
                let id = state.id()?;
                state.streams.insert(
                    id,
                    Upload::with_multipart(client, length, multipart, multipart_buffer),
                );
                Ok(Execution::Json(json!({"id": id})))
            }
            Command::WriteUpload { upload, end } => {
                if (end.is_some() && !bytes.is_empty())
                    || (end.is_none() && (bytes.is_empty() || bytes.len() > MAX_CHUNK))
                {
                    return Err(Failure::new("chunk_size"));
                }
                let owner = state
                    .streams
                    .get(&upload)
                    .cloned()
                    .ok_or_else(|| Failure::new("upload_closed"))?;
                let (id, cancel) = state.reserve(Target::UploadWrite(upload))?;
                let bytes = Bytes::copy_from_slice(bytes);
                drop(state);
                global.spawn(id, cancel, async move {
                    owner.write(bytes, end).await.map(|()| Outcome::Complete)
                });
                Ok(Execution::Operation(id))
            }
            Command::WaitUpload { upload } => {
                let owner = state
                    .streams
                    .get(&upload)
                    .cloned()
                    .ok_or_else(|| Failure::new("upload_closed"))?;
                let (id, cancel) = state.reserve(Target::UploadWait(upload))?;
                drop(state);
                global.spawn(id, cancel, async move {
                    owner.closed().await;
                    Ok(Outcome::Complete)
                });
                Ok(Execution::Operation(id))
            }
            Command::WaitUploadPart { upload } => {
                let owner = state
                    .streams
                    .get(&upload)
                    .cloned()
                    .ok_or_else(|| Failure::new("upload_closed"))?;
                let (id, cancel) = state.reserve(Target::UploadPart(upload))?;
                drop(state);
                global.spawn(id, cancel, async move {
                    owner.next_part().await.map(Outcome::Part)
                });
                Ok(Execution::Operation(id))
            }
            Command::CloseUpload { upload } => {
                if let Some(owner) = state.streams.remove(&upload) {
                    owner.close();
                }
                Ok(Execution::Complete)
            }
            Command::ClearState { client, category } => {
                let client = &state
                    .clients
                    .get(&client)
                    .ok_or_else(|| Failure::new("invalid_handle"))?
                    .client;
                match category {
                    Cache::Dns => client.clear_dns_cache(),
                    Cache::ClientHints => client.clear_client_hints(),
                    Cache::AltSvc => client.clear_alt_svc(),
                    Cache::AltSvcRacingHistory => client.clear_alt_svc_racing_history(),
                    Cache::SessionTickets => {
                        let removed = client
                            .clear_session_tickets()
                            .map_err(|_| Failure::new("session_tickets"))?;
                        return Ok(Execution::Json(json!({"removed":removed})));
                    }
                }
                Ok(Execution::Complete)
            }
            Command::Cancel { operation } => {
                state.cancel(operation, &mut closed_sources);
                Ok(Execution::Complete)
            }
            Command::Ack { operation } => {
                let op = state
                    .operations
                    .get(&operation)
                    .ok_or_else(|| Failure::new("invalid_handle"))?;
                if !op.finished
                    || op
                        .callback_call
                        .as_ref()
                        .is_some_and(|call| call.host_owned)
                {
                    return Err(Failure::new("operation_pending"));
                }
                state.operations.remove(&operation);
                Ok(Execution::Complete)
            }
            Command::CloseBody { body } => {
                state.close_body(body);
                Ok(Execution::Complete)
            }
            Command::Request {
                client,
                method,
                url,
                context,
                headers,
                trailers,
                expect_continue_nanoseconds,
                budget,
                transfer,
                diagnostics,
                timeouts,
                content_decoding,
                mut redirect_policy,
                redirect_history_limit,
                retry_policy,
                events,
                has_body,
                prepared_body: _,
                upload,
            } => {
                let redirect_settings = if redirects {
                    let (maximum, names) = redirect_policy
                        .take()
                        .ok_or_else(|| Failure::new("invalid_redirect_policy"))?
                        .into_parts()?;
                    Some((
                        maximum.ok_or_else(|| Failure::new("invalid_redirect_policy"))?,
                        names,
                    ))
                } else {
                    None
                };
                if trailers.len() > 256 || headers.len() > 256 - trailers.len() {
                    return Err(Failure::new("input_limit"));
                }
                let budget = budget
                    .map(|id| {
                        state
                            .budgets
                            .get(&id)
                            .cloned()
                            .ok_or_else(|| Failure::new("invalid_handle"))
                    })
                    .transpose()?;
                let defaults = state
                    .clients
                    .get(&client)
                    .ok_or_else(|| Failure::new("invalid_handle"))?
                    .client
                    .request_timeouts();
                let total = timeouts.overrides().resolve(defaults).total_duration();
                // Reject an already exhausted deadline before a ready send can
                // win the race against asynchronously polled timeout futures.
                if total.is_some_and(|duration| duration.is_zero()) {
                    return Err(Failure {
                        kind: "timeout",
                        protocol: None,
                        timeout_phase: Some("total"),
                        dns_cause: None,
                        tcp_cause: None,
                    });
                }
                if let Some(limits) = events {
                    limits.core()?;
                }
                let mut request = state
                    .clients
                    .get(&client)
                    .ok_or_else(|| Failure::new("invalid_handle"))?
                    .request(
                        &method,
                        &url,
                        headers,
                        budget,
                        RequestPolicy {
                            context,
                            timeouts,
                            content_decoding,
                            redirects: redirect_policy,
                            history: redirect_history_limit,
                            retries: retry_policy,
                        },
                        selection,
                    )?;
                if !trailers.is_empty() {
                    request =
                        request.trailers(trailers.into_iter().map(Header::into_request).collect());
                }
                if let Some(wait) = expect_continue_nanoseconds {
                    request = request.expect_continue(std::time::Duration::from_nanos(wait));
                }
                if let Some(id) = transfer {
                    let control = state
                        .transfers
                        .get(&id)
                        .ok_or_else(|| Failure::new("invalid_handle"))?;
                    request = request.transfer_control(control.clone());
                }
                if let Some(id) = diagnostics {
                    state
                        .diagnostics
                        .get(&id)
                        .ok_or_else(|| Failure::new("invalid_handle"))?
                        .attach(&mut request)?;
                }
                let permit = global.upload(bytes.len())?;
                let (id, cancel) = state.reserve(Target::Request(client))?;
                if phases != 0 {
                    request = request.async_request_hooks(logical_hooks::Hooks {
                        operation: id,
                        phases,
                    });
                }
                for index in 0..hooks {
                    request = request.async_header_hook(move |context| {
                        Box::pin(global.header_hook(id, index, context))
                    });
                }
                if let Some((maximum, names)) = redirect_settings {
                    request = request.redirect_policy(
                        phantom::RedirectPolicy::custom_async(maximum, move |attempt| {
                            Box::pin(global.redirect_hook(id, attempt))
                        })
                        .credential_headers(names),
                    );
                }
                let mut stream_upload = None;
                if let Some(upload) = upload {
                    enum Streaming {
                        Single(crate::upload::UploadBody),
                        Multipart(phantom::StreamingMultipartBody),
                    }
                    let body = (|| {
                        if has_body || !bytes.is_empty() {
                            return Err(Failure::new("invalid_upload"));
                        }
                        let owner = state
                            .streams
                            .get(&upload)
                            .ok_or_else(|| Failure::new("upload_closed"))?;
                        if owner.client != client {
                            return Err(Failure::new("invalid_upload"));
                        }
                        owner.deadline(global.runtime.handle(), total)?;
                        stream_upload = Some(std::sync::Arc::clone(owner));
                        if let Some(multipart) = &owner.multipart {
                            Ok(Streaming::Multipart(multipart.take_body(owner)?))
                        } else {
                            Ok(Streaming::Single(owner.body()?))
                        }
                    })();
                    match body {
                        Ok(Streaming::Multipart(body)) => request = request.multipart_body(body),
                        Ok(Streaming::Single(body)) => request = request.streaming_body(body),
                        Err(error) => {
                            state.operations.remove(&id);
                            global.settled.notify_waiters();
                            return Err(error);
                        }
                    }
                } else if let Some(body) = prepared {
                    request = request.prepared_body(body);
                } else if has_body {
                    request = request.body(bytes.to_vec());
                }
                drop(state);
                global.spawn(id, cancel, async move {
                    let response = request.send().await.map_err(|error| {
                        let failure = crate::multipart::request_failure(&error)
                            .unwrap_or_else(|| Failure::from(error));
                        match &stream_upload {
                            Some(upload) => {
                                upload.close();
                                upload.failure(failure)
                            }
                            None => failure,
                        }
                    })?;
                    response_head(response, client, permit, stream_upload, events)
                        .map(Outcome::Head)
                });
                Ok(Execution::Operation(id))
            }
            Command::Read { body, maximum } => {
                if maximum == 0 || maximum > MAX_CHUNK {
                    return Err(Failure::new("chunk_size"));
                }
                let owner = state
                    .bodies
                    .get(&body)
                    .cloned()
                    .ok_or_else(|| Failure::new("body_closed"))?;
                let (id, cancel) = state.reserve(Target::Read(body))?;
                if owner
                    .busy
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    state.operations.remove(&id);
                    return Err(Failure::new("concurrent_body_read"));
                }
                let lease = ReadLease {
                    owner,
                    stream: None,
                    restored: false,
                };
                drop(state);
                global.spawn(id, cancel, async move {
                    lease.read(maximum).await.map(Outcome::Read)
                });
                Ok(Execution::Operation(id))
            }
            Command::NextEvent { body } => {
                let owner = state
                    .bodies
                    .get(&body)
                    .cloned()
                    .ok_or_else(|| Failure::new("sse_closed"))?;
                if state
                    .operations
                    .values()
                    .any(|operation| matches!(operation.target, Target::Read(id) if id == body))
                {
                    return Err(Failure::new("concurrent_body_read"));
                }
                let (id, cancel) = state.reserve(Target::Read(body))?;
                if owner
                    .busy
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    state.operations.remove(&id);
                    return Err(Failure::new("concurrent_body_read"));
                }
                let lease = ReadLease {
                    owner,
                    stream: None,
                    restored: false,
                };
                drop(state);
                global.spawn(id, cancel, async move {
                    lease.next_event().await.map(Outcome::Event)
                });
                Ok(Execution::Operation(id))
            }
            Command::Shutdown { client } => {
                let entry = state
                    .clients
                    .get_mut(&client)
                    .ok_or_else(|| Failure::new("invalid_handle"))?;
                entry.closing = true;
                let native = entry.client.clone();
                let (id, cancel) = state.reserve(Target::Shutdown(client))?;
                drop(state);
                global.spawn(id, cancel, async move {
                    global.shutdown(client, native).await?;
                    Ok(Outcome::Complete)
                });
                Ok(Execution::Operation(id))
            }
            Command::Maintain { client, action } => {
                let entry = state
                    .clients
                    .get(&client)
                    .ok_or_else(|| Failure::new("invalid_handle"))?;
                if entry.closing {
                    return Err(Failure::new("client_closed"));
                }
                let native = entry.client.clone();
                let (id, cancel) = state.reserve(Target::Maintenance(client))?;
                drop(state);
                global.spawn(id, cancel, async move {
                    match action {
                        Maintenance::CloseIdleConnections => native.close_idle_connections().await,
                        Maintenance::RefreshConnections => native.refresh_connections().await,
                    }
                    Ok(Outcome::Complete)
                });
                Ok(Execution::Operation(id))
            }
        }
    })()
}

pub(crate) fn discard_response(id: u64) -> Result<(), Failure> {
    let mut closed_sources = Vec::new();
    let mut state = global()?.lock();
    let body = state
        .operations
        .get_mut(&id)
        .and_then(|operation| operation.response.take());
    if let Some(body) = body {
        state.close_body(body);
    }
    let socket = state
        .operations
        .get_mut(&id)
        .and_then(|operation| operation.socket.take());
    if let Some(socket) = socket {
        state.close_socket(socket);
    }
    let source = state
        .operations
        .get_mut(&id)
        .and_then(|operation| operation.source.take());
    if let Some(source) = source {
        state.close_source(source, &mut closed_sources);
    }
    Ok(())
}

struct CallbackWait {
    global: &'static Global,
    operation: u64,
    ticket: u64,
}

impl Drop for CallbackWait {
    fn drop(&mut self) {
        if let Some(call) = self
            .global
            .lock()
            .operations
            .get_mut(&self.operation)
            .and_then(|operation| operation.callback_call.as_mut())
            .filter(|call| call.ticket == self.ticket)
        {
            call.reply.take();
        }
    }
}

impl Global {
    async fn header_hook(
        &'static self,
        operation: u64,
        index: usize,
        context: &mut phantom::HeaderHookContext<'_>,
    ) -> Result<(), phantom::HeaderHookError> {
        let failure = || phantom::HeaderHookError::new(header_hook::HostFailure);
        let method = context.method().to_string();
        let uri = context.uri().to_string();
        let headers: Vec<_> = context
            .headers()
            .iter()
            .map(|header| Header {
                name: header.name().to_owned(),
                value: header.value().to_vec(),
                sensitive: header.is_sensitive(),
            })
            .collect();
        let size = headers
            .iter()
            .fold(method.len().saturating_add(uri.len()), |size, header| {
                size.saturating_add(40)
                    .saturating_add(header.name.len())
                    .saturating_add(header.value.len())
            });
        if size > MAX_METADATA || headers.len() > MAX_METADATA / 40 {
            return Err(failure());
        }
        let (sender, receiver) = oneshot::channel();
        let ticket = {
            let mut state = self.lock();
            if state.failed
                || !state
                    .operations
                    .get(&operation)
                    .is_some_and(|op| !op.abandoned && !op.finished)
            {
                return Err(failure());
            }
            let ticket = state.id().map_err(|_| failure())?;
            let invocation = std::sync::Arc::new(header_hook::Invocation {
                index,
                method,
                uri,
                headers,
            });
            state
                .operations
                .get_mut(&operation)
                .ok_or_else(failure)?
                .callback_call = Some(CallbackCall {
                ticket,
                invocation: CallbackInvocation::Header(invocation),
                reply: Some(sender),
                host_owned: false,
            });
            state.ready.push_back(Queued {
                operation,
                completion: Completion {
                    operation,
                    result: Ok(Completed::HeaderHook(ticket)),
                    data: Bytes::new(),
                },
            });
            ticket
        };
        self.ready.notify_one();
        let wait = CallbackWait {
            global: self,
            operation,
            ticket,
        };
        let reply = receiver
            .await
            .map_err(|_| failure())?
            .map_err(phantom::HeaderHookError::new)?;
        drop(wait);
        let CallbackReply::Header(edits) = reply else {
            return Err(failure());
        };
        for edit in edits {
            edit.apply(context)?;
        }
        Ok(())
    }
}

pub(crate) fn header_invocation(
    operation: u64,
    ticket: u64,
) -> Result<std::sync::Arc<header_hook::Invocation>, Failure> {
    global()?
        .lock()
        .operations
        .get(&operation)
        .and_then(|operation| operation.callback_call.as_ref())
        .filter(|call| call.ticket == ticket)
        .and_then(|call| match &call.invocation {
            CallbackInvocation::Header(invocation) => Some(std::sync::Arc::clone(invocation)),
            CallbackInvocation::Redirect(_) | CallbackInvocation::Logical(_) => None,
        })
        .ok_or_else(|| Failure::new("header_hook_closed"))
}

pub(crate) fn reply_header_hook(
    operation: u64,
    ticket: u64,
    outcome: u64,
    edits: Vec<header_hook::Edit>,
) -> Result<(), Failure> {
    global()?.reply_header_hook(operation, ticket, outcome, edits)
}

impl Global {
    async fn redirect_hook(
        &'static self,
        operation: u64,
        attempt: &phantom::RedirectAttempt<'_>,
    ) -> Result<phantom::RedirectDecision, phantom::RedirectCallbackError> {
        let failure = || phantom::RedirectCallbackError::new(header_hook::HostFailure);
        let size = [
            attempt.from_url().as_str(),
            attempt.to_url().as_str(),
            attempt.method().as_str(),
            attempt.next_method().as_str(),
        ]
        .iter()
        .try_fold(0_usize, |size, value| size.checked_add(value.len()));
        if size.is_none_or(|size| size > MAX_METADATA) {
            return Err(failure());
        }
        let invocation = std::sync::Arc::new(crate::redirect_hook::Invocation {
            from: attempt.from_url().to_string(),
            to: attempt.to_url().to_string(),
            method: attempt.method().to_string(),
            next_method: attempt.next_method().to_string(),
            status: attempt.status().as_u16(),
            hop: attempt.hop(),
        });
        let (sender, receiver) = oneshot::channel();
        let ticket = {
            let mut state = self.lock();
            if state.failed
                || !state
                    .operations
                    .get(&operation)
                    .is_some_and(|op| !op.abandoned && !op.finished)
            {
                return Err(failure());
            }
            let ticket = state.id().map_err(|_| failure())?;
            state
                .operations
                .get_mut(&operation)
                .ok_or_else(failure)?
                .callback_call = Some(CallbackCall {
                ticket,
                invocation: CallbackInvocation::Redirect(invocation),
                reply: Some(sender),
                host_owned: false,
            });
            state.ready.push_back(Queued {
                operation,
                completion: Completion {
                    operation,
                    result: Ok(Completed::RedirectHook(ticket)),
                    data: Bytes::new(),
                },
            });
            ticket
        };
        self.ready.notify_one();
        let wait = CallbackWait {
            global: self,
            operation,
            ticket,
        };
        let reply = receiver
            .await
            .map_err(|_| failure())?
            .map_err(phantom::RedirectCallbackError::new)?;
        drop(wait);
        let CallbackReply::Redirect(decision) = reply else {
            return Err(failure());
        };
        Ok(decision)
    }

    fn reply_header_hook(
        &self,
        operation: u64,
        ticket: u64,
        outcome: u64,
        edits: Vec<header_hook::Edit>,
    ) -> Result<(), Failure> {
        self.reply_callback(operation, ticket, outcome, CallbackReply::Header(edits))
    }

    fn reply_callback(
        &self,
        operation: u64,
        ticket: u64,
        outcome: u64,
        reply: CallbackReply,
    ) -> Result<(), Failure> {
        let mut state = self.lock();
        let op = state
            .operations
            .get_mut(&operation)
            .ok_or_else(|| Failure::new("header_hook_closed"))?;
        let call = op
            .callback_call
            .as_mut()
            .filter(|call| call.ticket == ticket && call.host_owned)
            .ok_or_else(|| Failure::new("header_hook_closed"))?;
        if !matches!(
            (&call.invocation, &reply),
            (CallbackInvocation::Header(_), CallbackReply::Header(_))
                | (CallbackInvocation::Redirect(_), CallbackReply::Redirect(_))
                | (CallbackInvocation::Logical(_), CallbackReply::Logical)
        ) {
            return Err(Failure::new("header_hook_closed"));
        }
        call.host_owned = false;
        let sender = call.reply.take();
        let closed = sender.is_none() || op.finished || op.abandoned;
        if let Some(sender) = sender {
            // The request can expire between taking this sender and delivering edits.
            let _ = sender.send(if outcome == 0 {
                Ok(reply)
            } else {
                Err(header_hook::HostFailure)
            });
        }
        if op.abandoned && op.finished {
            state.operations.remove(&operation);
            state.ready.retain(|entry| entry.operation != operation);
        }
        self.settled.notify_waiters();
        if closed && outcome != 2 {
            Err(Failure::new("header_hook_closed"))
        } else {
            Ok(())
        }
    }
}

pub(crate) fn redirect_invocation(
    operation: u64,
    ticket: u64,
) -> Result<std::sync::Arc<crate::redirect_hook::Invocation>, Failure> {
    global()?
        .lock()
        .operations
        .get(&operation)
        .and_then(|operation| operation.callback_call.as_ref())
        .filter(|call| call.ticket == ticket)
        .and_then(|call| match &call.invocation {
            CallbackInvocation::Redirect(invocation) => Some(std::sync::Arc::clone(invocation)),
            CallbackInvocation::Header(_) | CallbackInvocation::Logical(_) => None,
        })
        .ok_or_else(|| Failure::new("header_hook_closed"))
}

pub(crate) fn reply_redirect_hook(
    operation: u64,
    ticket: u64,
    outcome: u64,
    decision: phantom::RedirectDecision,
) -> Result<(), Failure> {
    global()?.reply_callback(
        operation,
        ticket,
        outcome,
        CallbackReply::Redirect(decision),
    )
}

pub(crate) fn cancel_header_request(operation: u64) -> Result<(), Failure> {
    global()?.cancel_header_request(operation)
}

impl Global {
    fn cancel_header_request(&self, operation: u64) -> Result<(), Failure> {
        let mut state = self.lock();
        let op = state
            .operations
            .get_mut(&operation)
            .ok_or_else(|| Failure::new("invalid_handle"))?;
        if !matches!(
            op.target,
            Target::Request(_) | Target::EventSourceHeader { .. }
        ) {
            return Err(Failure::new("invalid_handle"));
        }
        if let Some(cancel) = op.cancel.take() {
            // Cancellation keeps the registered completion until host handback.
            let _ = cancel.send(());
        }
        Ok(())
    }
}

pub(super) fn wait() -> Result<Completion, Failure> {
    global()?.wait()
}

impl Global {
    fn wait(&self) -> Result<Completion, Failure> {
        let mut state = self.lock();
        loop {
            if let Some(queued) = state.ready.pop_front() {
                if matches!(
                    &queued.completion.result,
                    Ok(Completed::DnsWake | Completed::TcpWake)
                ) {
                    return Ok(queued.completion);
                }
                if let Some(operation) = state.operations.get_mut(&queued.operation) {
                    if let Ok(
                        Completed::HeaderHook(ticket)
                        | Completed::RedirectHook(ticket)
                        | Completed::LogicalHook(ticket),
                    ) = &queued.completion.result
                    {
                        if operation.finished || operation.abandoned {
                            continue;
                        }
                        let Some(call) = operation
                            .callback_call
                            .as_mut()
                            .filter(|call| call.ticket == *ticket)
                        else {
                            continue;
                        };
                        call.host_owned = true;
                    } else {
                        operation.delivered = true;
                    }
                } else if matches!(
                    queued.completion.result,
                    Ok(Completed::HeaderHook(_)
                        | Completed::RedirectHook(_)
                        | Completed::LogicalHook(_))
                ) {
                    continue;
                }
                return Ok(queued.completion);
            }
            state = match self.ready.wait(state) {
                Ok(state) => state,
                Err(poisoned) => self.recover(poisoned.into_inner()),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::sync::Notify;

    mod admission;
    mod event_source;
    mod header_hooks;
    mod logical_hooks;
    mod redirect_hooks;
    mod response_info;
    mod session_sharing;
    mod sse;
    mod state_transfer;
    mod uploads;
    mod websocket;

    #[test]
    fn identity_reports_native_package_without_allocating_a_handle()
    -> Result<(), Box<dyn std::error::Error>> {
        let result: Value = serde_json::from_slice(&dispatch(br#"{"kind":"identity"}"#, &[]))?;
        assert_eq!(
            result["value"],
            json!({"abi": 2, "version": env!("CARGO_PKG_VERSION")})
        );
        assert!(result["error"].is_null());
        Ok(())
    }

    pub(super) fn test_global() -> Result<&'static Global, Failure> {
        Ok(Box::leak(Box::new(Global {
            state: Mutex::new(State::default()),
            ready: Condvar::new(),
            settled: Notify::new(),
            uploads: AtomicUsize::new(0),
            websocket_bytes: AtomicUsize::new(0),
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| Failure::new("runtime_unavailable"))?,
        })))
    }

    fn empty_owner() -> std::sync::Arc<BodyOwner> {
        std::sync::Arc::new(BodyOwner {
            client: 1,
            stream: Mutex::new(None),
            closed: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            changed: Notify::new(),
            _upload: None,
            stream_upload: None,
        })
    }

    #[test]
    fn releasing_client_reclaims_its_bodies_and_reads_without_other_clients() -> Result<(), Failure>
    {
        let mut closed_sources = Vec::new();
        let mut state = State::default();
        let first = empty_owner();
        let second = std::sync::Arc::new(BodyOwner {
            client: 2,
            stream: Mutex::new(None),
            closed: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            changed: Notify::new(),
            _upload: None,
            stream_upload: None,
        });
        state.bodies.insert(20, std::sync::Arc::clone(&first));
        state.bodies.insert(21, std::sync::Arc::clone(&second));
        let (_first_read, mut first_cancel) = state.reserve(Target::Read(20))?;
        let (_second_read, mut second_cancel) = state.reserve(Target::Read(21))?;
        drop(state.release_client(1, &mut closed_sources));
        assert!(first.closed.load(Ordering::SeqCst));
        assert!(!second.closed.load(Ordering::SeqCst));
        assert!(!state.bodies.contains_key(&20));
        assert!(state.bodies.contains_key(&21));
        assert!(first_cancel.try_recv().is_ok());
        assert!(matches!(
            second_cancel.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        Ok(())
    }

    #[test]
    fn maintenance_shares_ordinary_capacity_and_is_cancelled_with_its_client() -> Result<(), Failure>
    {
        let mut closed_sources = Vec::new();
        let mut state = State::default();
        let (_, mut cancelled) = state.reserve(Target::Maintenance(1))?;
        for _ in 1..MAX_HANDLES {
            state.reserve(Target::Request(2))?;
        }
        assert_eq!(
            state
                .reserve(Target::Maintenance(2))
                .err()
                .map(|error| error.kind),
            Some("capacity")
        );
        drop(state.release_client(1, &mut closed_sources));
        assert!(cancelled.try_recv().is_ok());
        // Cancellation keeps the reservation until native work has settled.
        assert_eq!(state.operations.len(), MAX_HANDLES);
        assert!(state.reserve(Target::Shutdown(2)).is_ok());
        Ok(())
    }

    #[test]
    fn oversized_metadata_returns_typed_correlated_error_and_releases_head() -> Result<(), Failure>
    {
        let reply = encode(Ok(json!({"cookie":"x".repeat(MAX_METADATA)})));
        assert!(reply.len() < MAX_METADATA);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply)
                .ok()
                .and_then(|value| value["error"]["kind"].as_str().map(str::to_owned)),
            Some("metadata_limit".to_owned())
        );
        let global = test_global()?;
        let owner = empty_owner();
        let id = global.lock().reserve(Target::Request(1))?.0;
        global.finish(
            id,
            Ok(Outcome::Head(Head {
                status: 200,
                protocol: "h1",
                effective_url: "http://localhost/".to_owned(),
                redirects_followed: 0,
                connection_setup_retries: 0,
                decoded_content_codings: Vec::new(),
                redirect_history: None,
                headers: vec![Header {
                    name: "x".to_owned(),
                    value: vec![255; MAX_METADATA],
                    sensitive: false,
                }],
                body: owner,
            })),
        );
        let mut state = global.lock();
        assert!(state.bodies.is_empty());
        let completion = state
            .ready
            .pop_front()
            .ok_or_else(|| Failure::new("internal"))?
            .completion;
        let value: Value =
            serde_json::from_slice(&completion.metadata()).map_err(|_| Failure::new("internal"))?;
        assert_eq!(value["operation"], id);
        assert_eq!(value["error"]["kind"], "metadata_limit");
        assert!(completion.data.is_empty());
        Ok(())
    }

    #[test]
    fn poisoned_state_terminates_pending_operations_with_their_ids() -> Result<(), Failure> {
        let global = test_global()?;
        let (id, mut receiver) = global.lock().reserve(Target::Request(1))?;
        let _panic = std::panic::catch_unwind(|| {
            let _state = global
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            panic!("test poison");
        });
        let state = global.lock();
        assert!(state.failed);
        assert!(receiver.try_recv().is_ok());
        let queued = state
            .ready
            .front()
            .ok_or_else(|| Failure::new("internal"))?;
        let metadata: Value = serde_json::from_slice(&queued.completion.metadata())
            .map_err(|_| Failure::new("internal"))?;
        assert_eq!(metadata["operation"], id);
        assert_eq!(metadata["error"]["kind"], "internal");
        Ok(())
    }

    #[test]
    fn shutdown_has_reserved_capacity_and_cancelled_work_keeps_its_slot() -> Result<(), Failure> {
        let mut closed_sources = Vec::new();
        let mut state = State::default();
        let mut receivers = Vec::new();
        for _ in 0..MAX_HANDLES {
            receivers.push(state.reserve(Target::Request(1))?);
        }
        assert_eq!(
            state
                .reserve(Target::Request(1))
                .err()
                .map(|error| error.kind),
            Some("capacity")
        );
        let (shutdown, _receiver) = state.reserve(Target::Shutdown(1))?;
        assert!(state.operations.contains_key(&shutdown));
        assert_eq!(
            state
                .reserve(Target::Shutdown(1))
                .err()
                .map(|error| error.kind),
            Some("shutdown_in_progress")
        );
        let (cancelled, mut receiver) = receivers.remove(0);
        state.cancel(cancelled, &mut closed_sources);
        assert!(receiver.try_recv().is_ok());
        assert_eq!(state.operations.len(), MAX_HANDLES + 1);
        assert!(
            state
                .operations
                .get(&cancelled)
                .is_some_and(|operation| operation.abandoned)
        );
        let mut shutdowns = State::default();
        for client in 0..MAX_HANDLES as u64 {
            let (id, _receiver) = shutdowns.reserve(Target::Shutdown(client))?;
            shutdowns.cancel(id, &mut closed_sources);
        }
        assert_eq!(
            shutdowns
                .reserve(Target::Shutdown(MAX_HANDLES as u64))
                .err()
                .map(|error| error.kind),
            Some("capacity")
        );
        Ok(())
    }

    #[test]
    fn abandoned_delivered_heads_release_body_and_upload_custody() -> Result<(), Failure> {
        let mut closed_sources = Vec::new();
        let global = test_global()?;
        let first = global.upload(MAX_UPLOAD)?;
        let second = global.upload(MAX_UPLOAD)?;
        assert_eq!(
            global.upload(1).err().map(|error| error.kind),
            Some("capacity")
        );
        assert_eq!(
            global.upload(MAX_UPLOAD + 1).err().map(|error| error.kind),
            Some("upload_limit")
        );
        drop(second);
        let owner = std::sync::Arc::new(BodyOwner {
            client: 1,
            stream: Mutex::new(None),
            closed: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            changed: Notify::new(),
            _upload: Some(first),
            stream_upload: None,
        });
        let id = {
            let mut state = global.state.lock().map_err(|_| Failure::new("internal"))?;
            state.reserve(Target::Request(1))?.0
        };
        global.finish(
            id,
            Ok(Outcome::Head(Head {
                status: 200,
                protocol: "h1",
                effective_url: "http://localhost/".to_owned(),
                redirects_followed: 0,
                connection_setup_retries: 0,
                decoded_content_codings: Vec::new(),
                redirect_history: None,
                headers: Vec::new(),
                body: std::sync::Arc::clone(&owner),
            })),
        );
        // Taking a completion does not transfer its body: only host Ack does.
        let completion = global
            .lock()
            .ready
            .pop_front()
            .ok_or_else(|| Failure::new("internal"))?
            .completion;
        assert!(completion.metadata().len() <= MAX_METADATA);
        {
            let mut state = global.state.lock().map_err(|_| Failure::new("internal"))?;
            assert_eq!(state.bodies.len(), 1);
            state.cancel(id, &mut closed_sources);
            assert!(state.bodies.is_empty());
            assert!(state.operations.is_empty());
        }
        assert!(owner.closed.load(Ordering::SeqCst));
        assert_eq!(global.uploads.load(Ordering::SeqCst), MAX_UPLOAD);
        drop(owner);
        assert_eq!(global.uploads.load(Ordering::SeqCst), 0);
        Ok(())
    }
}
