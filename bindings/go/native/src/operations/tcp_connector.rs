//! Client-owned plaintext streams with bounded host I/O credits.

use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    fmt, io,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

use phantom::{ConnectTarget, ConnectedStream, TcpConnector};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot};

use super::{Completed, Completion, Queued, Target, global};
use crate::error::Failure;

use stream::{BridgeStream, Connection};

mod stream;

pub(crate) const CREDIT: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct Notice {
    pub(crate) kind: u64,
    pub(crate) connection: u64,
    pub(crate) ticket: u64,
    pub(crate) maximum: usize,
    pub(crate) observed: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) bytes: phantom::Bytes,
}
struct Dial {
    reply: Option<oneshot::Sender<io::Result<ConnectedStream>>>,
    _permit: OwnedSemaphorePermit,
}
struct State {
    closed: bool,
    aborted: bool,
    published: bool,
    idle_sent: bool,
    next: u64,
    dials: HashMap<u64, Dial>,
    connections: HashMap<u64, Arc<Connection>>,
    notices: VecDeque<Notice>,
    leases: usize,
}
pub(crate) struct Provider {
    state: Mutex<State>,
    changed: Notify,
    admission: Arc<Semaphore>,
    pub(crate) id: u64,
}

pub(crate) struct Cause {
    owner: Arc<Provider>,
    pub(crate) connection: u64,
    pub(crate) ticket: u64,
    pub(crate) kind: u64,
    observed: AtomicBool,
}
impl fmt::Debug for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallerTcpFailure { .. }")
    }
}
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("caller TCP operation failed")
    }
}
impl Error for Cause {}
impl Drop for Cause {
    fn drop(&mut self) {
        let mut state = self
            .owner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.leases -= 1;
        if !state.aborted {
            state.notices.push_back(Notice {
                kind: 7,
                connection: self.connection,
                ticket: self.ticket,
                maximum: self.kind as usize,
                observed: self.observed.load(Ordering::Acquire),
                ..Notice::default()
            });
        }
        drop(state);
        self.owner.changed.notify_one();
    }
}
#[derive(Debug)]
struct SharedCause(Arc<Cause>);
impl fmt::Display for SharedCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}
impl Error for SharedCause {}
pub(crate) fn find(error: &(dyn Error + 'static)) -> Option<Arc<Cause>> {
    if let Some(error) = error.downcast_ref::<SharedCause>() {
        return Some(Arc::clone(&error.0));
    }
    if let Some(error) = error.downcast_ref::<io::Error>()
        && let Some(inner) = error.get_ref()
        && let Some(cause) = find(inner)
    {
        return Some(cause);
    }
    error.source().and_then(find)
}
fn error(cause: Arc<Cause>, kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, SharedCause(cause))
}

impl Provider {
    pub(crate) fn connector(self: &Arc<Self>) -> TcpConnector {
        let owner = Arc::clone(self);
        TcpConnector::from_fn(move |target| Arc::clone(&owner).dial(target))
    }

    fn notice(&self, notice: Notice) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .notices
            .push_back(notice);
        self.changed.notify_one();
    }

    fn marker(
        self: &Arc<Self>,
        connection: u64,
        ticket: u64,
        kind: u64,
    ) -> Result<Arc<Cause>, Failure> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.leases = state
            .leases
            .checked_add(1)
            .ok_or_else(|| Failure::new("capacity"))?;
        Ok(Arc::new(Cause {
            owner: Arc::clone(self),
            connection,
            ticket,
            kind,
            observed: AtomicBool::new(false),
        }))
    }

    async fn dial(self: Arc<Self>, target: ConnectTarget) -> io::Result<ConnectedStream> {
        if target.host.len() > 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "caller TCP host exceeds limit",
            ));
        }
        let permit = Arc::clone(&self.admission)
            .acquire_owned()
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::Interrupted, "caller TCP connector closed")
            })?;
        let (sender, received) = oneshot::channel();
        let ticket = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "caller TCP connector closed",
                ));
            }
            let ticket = state.next;
            state.next = ticket
                .checked_add(1)
                .ok_or_else(|| io::Error::other("caller TCP tickets exhausted"))?;
            state.dials.insert(
                ticket,
                Dial {
                    reply: Some(sender),
                    _permit: permit,
                },
            );
            state.notices.push_back(Notice {
                kind: 1,
                connection: ticket,
                ticket,
                host: target.host,
                port: target.port,
                ..Notice::default()
            });
            ticket
        };
        self.changed.notify_one();
        let pending = Pending {
            owner: Arc::downgrade(&self),
            ticket,
        };
        let result = received
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::Interrupted, "caller TCP dial cancelled"))?;
        drop(pending);
        result
    }

    fn cancel_dial(&self, ticket: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(dial) = state.dials.get_mut(&ticket)
            && dial.reply.take().is_some()
        {
            state.notices.push_back(Notice {
                kind: 2,
                connection: ticket,
                ticket,
                ..Notice::default()
            });
        }
        drop(state);
        self.changed.notify_one();
    }

    pub(crate) fn stop(&self, abort: bool) {
        self.admission.close();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.aborted |= abort;
        if state.closed {
            drop(state);
            self.changed.notify_one();
            return;
        }
        state.closed = true;
        let tickets: Vec<_> = state
            .dials
            .iter_mut()
            .filter_map(|(id, dial)| dial.reply.take().map(|_| *id))
            .collect();
        for ticket in tickets {
            state.notices.push_back(Notice {
                kind: 2,
                connection: ticket,
                ticket,
                ..Notice::default()
            });
        }
        let connections: Vec<_> = state.connections.values().cloned().collect();
        drop(state);
        for connection in connections {
            connection.close();
        }
        self.changed.notify_one();
    }

    pub(crate) fn active(&self, ticket: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state.closed
            && state
                .dials
                .get(&ticket)
                .is_some_and(|dial| dial.reply.is_some())
    }

    pub(crate) fn dial_reply(self: &Arc<Self>, ticket: u64, outcome: u64) -> Result<bool, Failure> {
        if outcome > 2 {
            return Err(Failure::new("invalid_tcp_reply"));
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let active = !state.closed
            && state
                .dials
                .get(&ticket)
                .is_some_and(|dial| dial.reply.is_some());
        if outcome == 1 && !active {
            // The host must close a late returned connection before final discard.
            if !state.dials.contains_key(&ticket) {
                return Err(Failure::new("tcp_dial_closed"));
            }
            return Ok(false);
        }
        let dial = state
            .dials
            .remove(&ticket)
            .ok_or_else(|| Failure::new("tcp_dial_closed"))?;
        let send = dial.reply.filter(|_| active);
        let mut permit = Some(dial._permit);
        let connection = if outcome == 1 && send.is_some() {
            let connection = Connection::new(Arc::downgrade(self), ticket);
            if let Some(permit) = permit.take() {
                connection.hold_admission(permit);
            }
            state.connections.insert(ticket, Arc::clone(&connection));
            Some(connection)
        } else {
            None
        };
        drop(state);
        let accepted = if let Some(send) = send {
            let result = match outcome {
                0 => Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "caller TCP dial cancelled",
                )),
                1 => connection
                    .as_ref()
                    .cloned()
                    .map(|connection| ConnectedStream::new(BridgeStream(connection)))
                    .ok_or_else(|| io::Error::other("caller TCP connection unavailable")),
                2 => Err(error(self.marker(ticket, ticket, 1)?, io::ErrorKind::Other)),
                _ => return Err(Failure::new("invalid_tcp_reply")),
            };
            let sent = send.send(result);
            let accepted = sent.is_ok();
            drop(sent);
            if accepted && let Some(connection) = &connection {
                connection.release_admission();
            }
            // Once registered, even a racing receiver drop is a native-owned
            // stream: its close notice retains opening custody through host exit.
            accepted || connection.is_some()
        } else {
            false
        };
        drop(permit);
        self.changed.notify_one();
        Ok(accepted)
    }

    pub(crate) fn io_reply(
        self: &Arc<Self>,
        connection: u64,
        ticket: u64,
        kind: u64,
        outcome: u64,
        count: usize,
        bytes: phantom::Bytes,
    ) -> Result<bool, Failure> {
        let owner = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connections
            .get(&connection)
            .cloned()
            .ok_or_else(|| Failure::new("tcp_connection_closed"))?;
        owner.reply(self, ticket, kind, outcome, count, bytes)
    }

    pub(crate) fn closed(&self, connection: u64) -> Result<(), Failure> {
        let owner = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connections
            .get(&connection)
            .cloned()
            .ok_or_else(|| Failure::new("tcp_connection_closed"))?;
        if !owner.is_closed() {
            return Err(Failure::new("tcp_connection_open"));
        }
        let removed = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connections
            .remove(&connection)
            .ok_or_else(|| Failure::new("tcp_connection_closed"))?;
        drop(removed);
        self.changed.notify_one();
        Ok(())
    }

    pub(crate) fn poll(&self) -> Notice {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let result = state.notices.pop_front().unwrap_or_default();
        if result.kind == 0 {
            state.published = false;
        }
        drop(state);
        self.changed.notify_one();
        result
    }

    async fn watch(self: Arc<Self>) {
        loop {
            self.changed.notified().await;
            let (wake, finished) = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.closed
                    && state.dials.is_empty()
                    && state.connections.is_empty()
                    && !state.idle_sent
                {
                    state.idle_sent = true;
                    state.notices.push_back(Notice {
                        kind: 8,
                        ..Notice::default()
                    });
                }
                let finished = state.closed
                    && state.dials.is_empty()
                    && state.connections.is_empty()
                    && (state.leases == 0 || state.aborted)
                    // The host still owes the empty poll that ends this wake.
                    && !state.published
                    && state.notices.is_empty();
                let wake = !state.published && !state.notices.is_empty();
                if wake {
                    state.published = true;
                }
                (wake, finished)
            };
            let Ok(global) = global() else {
                return;
            };
            if finished {
                let mut state = global.lock();
                state.tcp_connectors.remove(&self.id);
                state.operations.remove(&self.id);
                state.ready.push_back(Queued {
                    operation: self.id,
                    completion: Completion {
                        operation: self.id,
                        result: Ok(Completed::Complete),
                        data: phantom::Bytes::new(),
                    },
                });
                global.ready.notify_one();
                return;
            }
            if wake {
                global.lock().ready.push_back(Queued {
                    operation: self.id,
                    completion: Completion {
                        operation: self.id,
                        result: Ok(Completed::TcpWake),
                        data: phantom::Bytes::new(),
                    },
                });
                global.ready.notify_one();
            }
        }
    }
}
struct Pending {
    owner: Weak<Provider>,
    ticket: u64,
}
impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.cancel_dial(self.ticket);
        }
    }
}
pub(crate) fn create(maximum: usize) -> Result<u64, Failure> {
    if maximum == 0 || maximum > Semaphore::MAX_PERMITS {
        return Err(Failure::new("invalid_tcp_concurrency"));
    }
    let global = global()?;
    let mut state = global.lock();
    if state.failed {
        return Err(Failure::new("internal"));
    }
    if state.tcp_connectors.len() >= super::MAX_HANDLES {
        return Err(Failure::new("capacity"));
    }
    let (id, _) = state.reserve(Target::TcpProvider)?;
    let owner = Arc::new(Provider {
        state: Mutex::new(State {
            closed: false,
            aborted: false,
            published: false,
            idle_sent: false,
            next: 1,
            dials: HashMap::new(),
            connections: HashMap::new(),
            notices: VecDeque::new(),
            leases: 0,
        }),
        changed: Notify::new(),
        admission: Arc::new(Semaphore::new(maximum)),
        id,
    });
    state.tcp_connectors.insert(id, Arc::clone(&owner));
    drop(state);
    global.runtime.spawn(owner.watch());
    Ok(id)
}
pub(crate) fn provider(id: u64) -> Result<Arc<Provider>, Failure> {
    global()?
        .lock()
        .tcp_connectors
        .get(&id)
        .cloned()
        .ok_or_else(|| Failure::new("tcp_connector_closed"))
}
pub(crate) fn cause(operation: u64, report: bool) -> Result<Option<Arc<Cause>>, Failure> {
    let state = global()?.lock();
    let operation = state
        .operations
        .get(&operation)
        .ok_or_else(|| Failure::new("invalid_handle"))?;
    let cause = operation
        .tcp_cause
        .clone()
        .or_else(|| {
            operation.callback_call.as_ref().and_then(|call| {
                if let super::CallbackInvocation::Logical(invocation) = &call.invocation {
                    invocation.error.as_ref().and_then(|e| e.tcp_cause.clone())
                } else {
                    None
                }
            })
        })
        .or_else(|| {
            operation
                .source_result
                .as_ref()
                .and_then(|r| r.read.error.as_ref())
                .and_then(|e| e.tcp_cause.clone())
        })
        .or_else(|| {
            operation
                .source_result
                .as_ref()
                .and_then(|r| r.read.cause.as_ref())
                .and_then(|e| e.tcp_cause.clone())
        })
        .or_else(|| {
            operation
                .event
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .and_then(|e| e.tcp_cause.clone())
        });
    if let Some(cause) = &cause
        && report
    {
        cause.observed.store(true, Ordering::Release);
    }
    Ok(cause)
}
pub(crate) fn identity(cause: &Cause) -> (u64, u64, u64, u64) {
    (cause.owner.id, cause.connection, cause.ticket, cause.kind)
}

#[cfg(test)]
mod tests;
