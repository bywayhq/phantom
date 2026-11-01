//! Shared caller resolver work and cause leases, independent of request pools.

use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    fmt, io,
    sync::{
        Arc, Mutex, OnceLock, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use phantom::{AddressAnswer, AddressNegativeKind, AddressResolver};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot};

use super::{Completed, Completion, Queued, Target, global};
use crate::error::Failure;

pub(crate) struct Notice {
    pub(crate) kind: u64,
    pub(crate) ticket: u64,
    pub(crate) host: String,
    pub(crate) observed: bool,
}
struct Lookup {
    reply: Option<oneshot::Sender<io::Result<AddressAnswer>>>,
    permit: OwnedSemaphorePermit,
    deadline: tokio::time::Instant,
}
struct State {
    closed: bool,
    aborted: bool,
    published: bool,
    idle_sent: bool,
    next: u64,
    lookups: HashMap<u64, Lookup>,
    notices: VecDeque<Notice>,
    leases: usize,
}
pub(crate) struct Provider {
    state: Mutex<State>,
    changed: Notify,
    admission: Arc<Semaphore>,
    timeout: Duration,
    id: u64,
}
impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallerDnsProvider { .. }")
    }
}

/// The same lease is retained by the core's coalesced resolver error holders.
pub(crate) struct Cause {
    owner: Arc<Provider>,
    pub(crate) ticket: u64,
    observed: AtomicBool,
}
impl fmt::Debug for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallerDnsFailure { .. }")
    }
}
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("caller DNS callback failed")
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
                kind: 3,
                ticket: self.ticket,
                host: String::new(),
                observed: self.observed.load(Ordering::Acquire),
            });
        }
        drop(state);
        // Never re-enter the operation registry from a cause destructor.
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
    if let Some(cause) = error.downcast_ref::<SharedCause>() {
        return Some(Arc::clone(&cause.0));
    }
    if let Some(error) = error.downcast_ref::<io::Error>()
        && let Some(inner) = error.get_ref()
        && let Some(cause) = find(inner)
    {
        return Some(cause);
    }
    error.source().and_then(find)
}

impl Provider {
    pub(crate) fn resolver(self: &Arc<Self>) -> Result<AddressResolver, Failure> {
        if self.admission.is_closed() {
            return Err(Failure::new("dns_resolver_closed"));
        }
        let owner = Arc::clone(self);
        Ok(AddressResolver::from_answer_fn(move |host| {
            Arc::clone(&owner).lookup(host)
        }))
    }
    async fn lookup(self: Arc<Self>, host: String) -> io::Result<AddressAnswer> {
        if host.len() > 253 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "caller DNS hostname exceeds 253 bytes",
            ));
        }
        let permit = Arc::clone(&self.admission)
            .try_acquire_owned()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "caller DNS admission unavailable",
                )
            })?;
        let deadline = tokio::time::Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "caller DNS deadline out of range",
                )
            })?;
        let (send, receive) = oneshot::channel();
        let ticket = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "caller DNS provider closed",
                ));
            }
            let ticket = state.next;
            state.next = ticket
                .checked_add(1)
                .ok_or_else(|| io::Error::other("caller DNS tickets exhausted"))?;
            state.lookups.insert(
                ticket,
                Lookup {
                    reply: Some(send),
                    permit,
                    deadline,
                },
            );
            state.notices.push_back(Notice {
                kind: 1,
                ticket,
                host,
                observed: false,
            });
            ticket
        };
        self.changed.notify_one();
        let guard = Pending {
            owner: Arc::downgrade(&self),
            ticket,
        };
        let result = tokio::time::timeout_at(deadline, receive).await;
        drop(guard);
        match result {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "caller DNS provider closed",
            )),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "caller DNS deadline expired",
            )),
        }
    }
    fn cancel(&self, ticket: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lookup) = state.lookups.get_mut(&ticket)
            && lookup.reply.take().is_some()
        {
            state.notices.push_back(Notice {
                kind: 2,
                ticket,
                host: String::new(),
                observed: false,
            });
        }
        drop(state);
        self.changed.notify_one();
    }
    pub(crate) fn stop(&self) {
        self.admission.close();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return;
        }
        state.closed = true;
        let tickets: Vec<_> = state
            .lookups
            .iter_mut()
            .filter_map(|(ticket, lookup)| {
                lookup.reply.take();
                Some(*ticket)
            })
            .collect();
        for ticket in tickets {
            state.notices.push_back(Notice {
                kind: 2,
                ticket,
                host: String::new(),
                observed: false,
            });
        }
        Self::idle(&mut state);
        drop(state);
        self.changed.notify_one();
    }
    pub(crate) fn abort(&self) {
        self.stop();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.aborted = true;
        state.notices.retain(|notice| notice.kind != 3);
        drop(state);
        self.changed.notify_one();
    }
    fn idle(state: &mut State) {
        if state.closed && state.lookups.is_empty() && !state.idle_sent {
            state.idle_sent = true;
            state.notices.push_back(Notice {
                kind: 4,
                ticket: 0,
                host: String::new(),
                observed: false,
            });
        }
    }
    pub(crate) fn poll(&self) -> Option<Notice> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(notice) = state.notices.pop_front() {
            return Some(notice);
        }
        state.published = false;
        drop(state);
        self.changed.notify_one();
        None
    }
    pub(crate) fn active(&self, ticket: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state.closed
            && state.lookups.get(&ticket).is_some_and(|lookup| {
                lookup.reply.is_some() && tokio::time::Instant::now() < lookup.deadline
            })
    }
    pub(crate) fn remaining(&self, ticket: u64) -> Duration {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.lookups.get(&ticket).map_or(Duration::ZERO, |lookup| {
            lookup
                .deadline
                .saturating_duration_since(tokio::time::Instant::now())
        })
    }
    pub(crate) fn reply(
        self: &Arc<Self>,
        ticket: u64,
        result: Result<Option<AddressAnswer>, ()>,
    ) -> Result<bool, Failure> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let lookup = state
            .lookups
            .remove(&ticket)
            .ok_or_else(|| Failure::new("dns_lookup_closed"))?;
        let send = lookup
            .reply
            .filter(|_| !state.closed && tokio::time::Instant::now() < lookup.deadline);
        let accepted = if let Some(send) = send {
            let result = match result {
                Ok(Some(answer)) => Ok(answer),
                Ok(None) => Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "caller DNS callback cancelled",
                )),
                Err(()) => {
                    state.leases = state
                        .leases
                        .checked_add(1)
                        .ok_or_else(|| Failure::new("capacity"))?;
                    let cause = Arc::new(Cause {
                        owner: Arc::clone(self),
                        ticket,
                        observed: AtomicBool::new(false),
                    });
                    Err(io::Error::other(SharedCause(cause)))
                }
            };
            // Dropping a rejected error re-enters only this provider mutex.
            drop(state);
            let sent = send.send(result);
            let accepted = sent.is_ok();
            drop(sent);
            state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            accepted
        } else {
            false
        };
        drop(lookup.permit);
        Self::idle(&mut state);
        drop(state);
        self.changed.notify_one();
        Ok(accepted)
    }
    async fn watch(self: Arc<Self>) {
        loop {
            self.changed.notified().await;
            let (wake, finished) = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                let finished = state.closed
                    && state.lookups.is_empty()
                    && (state.leases == 0 || state.aborted)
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
                state.dns_providers.remove(&self.id);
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
                let mut state = global.lock();
                state.ready.push_back(Queued {
                    operation: self.id,
                    completion: Completion {
                        operation: self.id,
                        result: Ok(Completed::DnsWake),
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
            owner.cancel(self.ticket);
        }
    }
}

pub(crate) fn create(timeout: Duration, maximum: usize) -> Result<u64, Failure> {
    if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
        return Err(Failure::new("invalid_dns_timeout"));
    }
    if maximum == 0 || maximum > Semaphore::MAX_PERMITS {
        return Err(Failure::new("invalid_dns_limits"));
    }
    let global = global()?;
    let mut state = global.lock();
    if state.failed {
        return Err(Failure::new("internal"));
    }
    if state.dns_providers.len() >= super::MAX_HANDLES {
        return Err(Failure::new("capacity"));
    }
    let (id, _) = state.reserve(Target::DnsProvider)?;
    let owner = Arc::new(Provider {
        state: Mutex::new(State {
            closed: false,
            aborted: false,
            published: false,
            idle_sent: false,
            next: 1,
            lookups: HashMap::new(),
            notices: VecDeque::new(),
            leases: 0,
        }),
        changed: Notify::new(),
        admission: Arc::new(Semaphore::new(maximum)),
        timeout,
        id,
    });
    state.dns_providers.insert(id, Arc::clone(&owner));
    drop(state);
    global.runtime.spawn(owner.watch());
    Ok(id)
}
pub(crate) fn provider(id: u64) -> Result<Arc<Provider>, Failure> {
    global()?
        .lock()
        .dns_providers
        .get(&id)
        .cloned()
        .ok_or_else(|| Failure::new("dns_resolver_closed"))
}
pub(crate) fn cause(operation: u64, report: bool) -> Result<Option<Arc<Cause>>, Failure> {
    let state = global()?.lock();
    let operation = state
        .operations
        .get(&operation)
        .ok_or_else(|| Failure::new("invalid_handle"))?;
    let cause = operation
        .dns_cause
        .clone()
        .or_else(|| {
            operation.callback_call.as_ref().and_then(|call| {
                if let super::CallbackInvocation::Logical(invocation) = &call.invocation {
                    invocation
                        .error
                        .as_ref()
                        .and_then(|error| error.dns_cause.clone())
                } else {
                    None
                }
            })
        })
        .or_else(|| {
            operation
                .source_result
                .as_ref()
                .and_then(|result| result.read.cause.as_ref())
                .and_then(|error| error.dns_cause.clone())
        });
    if let Some(cause) = &cause
        && report
    {
        cause.observed.store(true, Ordering::Release);
    }
    Ok(cause)
}
pub(crate) fn identity(cause: &Cause) -> (u64, u64) {
    (cause.owner.id, cause.ticket)
}

pub(crate) fn answer(
    kind: u64,
    addresses: Vec<std::net::IpAddr>,
    ttl: Option<Duration>,
    stamp: u64,
) -> Result<AddressAnswer, Failure> {
    let deadline = deadline(stamp, ttl)?;
    let answer = match kind {
        1 => AddressAnswer::positive(
            addresses,
            ttl.ok_or_else(|| Failure::new("invalid_dns_answer"))?,
        )
        .map_err(|_| Failure::new("invalid_dns_answer"))?,
        2 | 3 if addresses.is_empty() => AddressAnswer::negative(
            if kind == 2 {
                AddressNegativeKind::NxDomain
            } else {
                AddressNegativeKind::NoData
            },
            ttl,
        ),
        _ => return Err(Failure::new("invalid_dns_answer")),
    };
    Ok(if let Some(deadline) = deadline {
        answer.with_cache_deadline(deadline)
    } else {
        answer
    })
}

static ORIGIN: OnceLock<Instant> = OnceLock::new();
pub(crate) fn stamp() -> Result<u64, Failure> {
    let origin = ORIGIN.get_or_init(Instant::now);
    u64::try_from(origin.elapsed().as_nanos()).map_err(|_| Failure::new("invalid_dns_lifetime"))
}
fn deadline(stamp: u64, ttl: Option<Duration>) -> Result<Option<Instant>, Failure> {
    let origin = ORIGIN
        .get()
        .ok_or_else(|| Failure::new("invalid_dns_lifetime"))?;
    let created = origin
        .checked_add(Duration::from_nanos(stamp))
        .filter(|created| *created <= Instant::now())
        .ok_or_else(|| Failure::new("invalid_dns_lifetime"))?;
    ttl.map(|ttl| {
        created
            .checked_add(ttl)
            .ok_or_else(|| Failure::new("invalid_dns_lifetime"))
    })
    .transpose()
}

#[cfg(test)]
mod tests;
