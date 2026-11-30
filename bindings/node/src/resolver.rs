//! Caller-owned DNS work, independent of any request or client lifetime.

use std::{
    collections::{BTreeMap, VecDeque},
    error::Error as StdError,
    fmt, io,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use phantom::{AddressAnswer, AddressResolver};
use tokio::sync::{Notify, oneshot, watch};

use crate::{client::Environment, error::failure};

pub(crate) struct HostFailure {
    original: napi::Error,
    reported: Arc<AtomicBool>,
}
impl fmt::Debug for HostFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HostFailure{[redacted]}")
    }
}
impl fmt::Display for HostFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("caller DNS callback failed")
    }
}
impl StdError for HostFailure {}

struct Lookup {
    host: String,
    sender: Option<oneshot::Sender<io::Result<AddressAnswer>>>,
    cancelled: watch::Sender<bool>,
    claimed: bool,
}
#[derive(Default)]
struct State {
    closed: bool,
    next: u64,
    active: BTreeMap<u64, Lookup>,
    queued: VecDeque<u64>,
    cleanup: Option<(u64, Arc<AtomicBool>)>,
}
pub(crate) struct Owner {
    environment: Weak<Environment>,
    timeout: Duration,
    maximum: usize,
    state: Mutex<State>,
    changed: Notify,
}
impl fmt::Debug for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsResolver").finish_non_exhaustive()
    }
}
pub(crate) struct Invocation {
    pub(crate) ticket: u64,
    pub(crate) host: String,
}
struct Cancellation {
    owner: Arc<Owner>,
    ticket: u64,
}
impl Drop for Cancellation {
    fn drop(&mut self) {
        self.owner.cancel(self.ticket);
    }
}

impl Owner {
    pub(crate) fn new(
        environment: &Arc<Environment>,
        timeout: Duration,
        maximum: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            environment: Arc::downgrade(environment),
            timeout,
            maximum,
            state: Mutex::new(State::default()),
            changed: Notify::new(),
        })
    }
    pub(crate) fn check_environment(&self, environment: &Environment) -> napi::Result<()> {
        if !self
            .environment
            .upgrade()
            .is_some_and(|owner| std::ptr::eq(owner.as_ref(), environment))
        {
            return Err(failure(
                "InvalidConfiguration",
                "DNS resolver belongs to another environment",
            ));
        }
        Ok(())
    }
    pub(crate) fn resolver(self: &Arc<Self>) -> AddressResolver {
        let owner = Arc::clone(self);
        AddressResolver::from_answer_fn(move |host| {
            let owner = Arc::clone(&owner);
            async move { owner.resolve(host).await }
        })
    }
    async fn resolve(self: Arc<Self>, host: String) -> io::Result<AddressAnswer> {
        let (ticket, received, deadline) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "caller DNS resolver is closed",
                ));
            }
            if state.active.len() >= self.maximum {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "caller DNS resolver capacity reached",
                ));
            }
            let deadline = Instant::now().checked_add(self.timeout).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS timeout")
            })?;
            let ticket = state
                .next
                .checked_add(1)
                .ok_or_else(|| io::Error::other("caller DNS lookup identity exhausted"))?;
            state.next = ticket;
            let (sender, received) = oneshot::channel();
            state.active.insert(
                ticket,
                Lookup {
                    host,
                    sender: Some(sender),
                    cancelled: watch::channel(false).0,
                    claimed: false,
                },
            );
            state.queued.push_back(ticket);
            (ticket, received, deadline)
        };
        self.changed.notify_waiters();
        let _cancellation = Cancellation {
            owner: Arc::clone(&self),
            ticket,
        };
        match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), received).await {
            Ok(Ok(result)) if Instant::now() <= deadline => result,
            Ok(Ok(_)) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "caller DNS lookup deadline expired",
            )),
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "caller DNS lookup cancelled",
            )),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "caller DNS lookup deadline expired",
            )),
        }
    }
    fn cancel(&self, ticket: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lookup) = state.active.get_mut(&ticket) {
            lookup.cancelled.send_replace(true);
            lookup.sender.take();
            if !lookup.claimed {
                state.active.remove(&ticket);
                state.queued.retain(|queued| *queued != ticket);
            }
        }
        drop(state);
        self.changed.notify_waiters();
    }
    pub(crate) async fn next(&self) -> Option<Invocation> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.closed {
                    return None;
                }
                while let Some(ticket) = state.queued.pop_front() {
                    if let Some(lookup) = state.active.get_mut(&ticket) {
                        lookup.claimed = true;
                        return Some(Invocation {
                            ticket,
                            host: lookup.host.clone(),
                        });
                    }
                }
            }
            changed.await;
        }
    }
    pub(crate) fn active(&self, ticket: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state.closed
            && state
                .active
                .get(&ticket)
                .is_some_and(|lookup| !*lookup.cancelled.borrow())
    }
    pub(crate) async fn cancelled(&self, ticket: u64) {
        let cancelled = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active
            .get(&ticket)
            .map(|lookup| lookup.cancelled.subscribe());
        if let Some(mut cancelled) = cancelled
            && !*cancelled.borrow_and_update()
        {
            let _ = cancelled.wait_for(|value| *value).await;
        }
    }
    pub(crate) fn complete(&self, ticket: u64, answer: AddressAnswer) -> napi::Result<()> {
        self.finish(ticket, Ok(answer), None).map(|_| ())
    }
    pub(crate) fn fail(&self, ticket: u64, original: napi::Error) -> napi::Result<bool> {
        let reported = Arc::new(AtomicBool::new(false));
        let cause = Arc::new(HostFailure {
            original,
            reported: Arc::clone(&reported),
        });
        self.finish(ticket, Err(io::Error::other(cause)), Some(reported))
    }
    fn finish(
        &self,
        ticket: u64,
        result: io::Result<AddressAnswer>,
        cause: Option<Arc<AtomicBool>>,
    ) -> napi::Result<bool> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let lookup = state
            .active
            .remove(&ticket)
            .ok_or_else(|| failure("InvalidOperation", "DNS lookup is no longer owned"))?;
        state.queued.retain(|queued| *queued != ticket);
        if state
            .cleanup
            .as_ref()
            .is_some_and(|(_, reported)| reported.load(Ordering::Acquire))
        {
            state.cleanup = None;
        }
        let retained = state.cleanup.is_none() && cause.is_some();
        if retained {
            state.cleanup = cause.map(|reported| (ticket, reported));
        }
        drop(state);
        if let Some(sender) = lookup.sender {
            let _ = sender.send(result);
        }
        self.changed.notify_waiters();
        Ok(retained)
    }
    pub(crate) fn reported(&self, ticket: u64) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cleanup
            .as_ref()
            .is_none_or(|(current, reported)| {
                *current != ticket || reported.load(Ordering::Acquire)
            })
    }
    pub(crate) fn acknowledge(&self, ticket: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state
            .cleanup
            .as_ref()
            .is_some_and(|(current, _)| *current == ticket)
        {
            state.cleanup = None;
        }
    }
    pub(crate) fn discard(&self, ticket: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active.remove(&ticket);
        state.queued.retain(|queued| *queued != ticket);
        drop(state);
        self.changed.notify_waiters();
    }
    pub(crate) fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        state.queued.clear();
        state.active.retain(|_, lookup| {
            lookup.cancelled.send_replace(true);
            lookup.sender.take();
            lookup.claimed
        });
        drop(state);
        self.changed.notify_waiters();
    }
    pub(crate) fn abandon(&self) {
        self.stop();
        // The finalized JS wrapper cannot receive or reply to further work.
        // Active facade callbacks retain that wrapper until actual return.
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active
            .clear();
        self.changed.notify_waiters();
    }
    pub(crate) async fn close(&self, deadline: Instant) -> napi::Result<()> {
        self.stop();
        let wait = async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .active
                    .is_empty()
                {
                    break;
                }
                changed.await;
            }
        };
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), wait)
            .await
            .map_err(|_| failure("Timeout", "DNS callback cleanup deadline expired"))?;
        Ok(())
    }
}

pub(crate) fn cause(error: &(dyn StdError + 'static), report: bool) -> Option<napi::Error> {
    let mut current = Some(error);
    for _ in 0..24 {
        let error = current?;
        if let Some(cause) = error.downcast_ref::<Arc<HostFailure>>() {
            let original = cause.original.try_clone().ok()?;
            if report {
                cause.reported.store(true, Ordering::Release);
            }
            return Some(original);
        }
        current = if let Some(error) = error.downcast_ref::<io::Error>() {
            error
                .get_ref()
                .map(|error| error as &(dyn StdError + 'static))
                .or_else(|| error.source())
        } else {
            error.source()
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(maximum: usize) -> Arc<Owner> {
        let environment = Arc::new(Environment::default());
        Owner::new(&environment, Duration::from_secs(10), maximum)
    }

    #[tokio::test]
    async fn dropped_lookup_retains_claimed_host_capacity_until_actual_handback() -> io::Result<()>
    {
        let owner = owner(1);
        let request = tokio::spawn(Arc::clone(&owner).resolve("example.test".into()));
        let call = owner
            .next()
            .await
            .ok_or_else(|| io::Error::other("no lookup"))?;
        request.abort();
        let _ = request.await;
        assert!(!owner.active(call.ticket));
        let blocked = Arc::clone(&owner).resolve("another.test".into()).await;
        assert_eq!(
            blocked.err().map(|error| error.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        assert!(owner.close(Instant::now()).await.is_err());
        assert_eq!(
            owner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .active
                .len(),
            1
        );
        let answer =
            AddressAnswer::positive(vec![std::net::Ipv4Addr::LOCALHOST.into()], Duration::ZERO)?;
        owner
            .complete(call.ticket, answer)
            .map_err(io::Error::other)?;
        owner
            .close(Instant::now() + Duration::from_secs(1))
            .await
            .map_err(io::Error::other)?;
        Ok(())
    }

    #[tokio::test]
    async fn unclaimed_dropped_lookup_does_not_leave_queued_custody() {
        let owner = owner(1);
        let mut lookup = Box::pin(Arc::clone(&owner).resolve("example.test".into()));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(lookup.as_mut(), &mut context).is_pending());
        drop(lookup);
        let state = owner.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(state.active.is_empty());
        assert!(state.queued.is_empty());
    }

    #[tokio::test]
    async fn timeout_keeps_host_lease_and_cancel_signal_until_handback()
    -> Result<(), Box<dyn std::error::Error>> {
        let environment = Arc::new(Environment::default());
        let owner = Owner::new(&environment, Duration::from_millis(10), 1);
        let request = tokio::spawn(Arc::clone(&owner).resolve("example.test".into()));
        let call = owner.next().await.ok_or("missing lookup")?;
        let result = request.await?;
        assert_eq!(
            result.err().map(|error| error.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        owner.cancelled(call.ticket).await;
        assert_eq!(
            owner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .active
                .len(),
            1
        );
        owner.discard(call.ticket);
        assert!(
            owner
                .close(Instant::now() + Duration::from_secs(1))
                .await
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn provider_environment_identity_does_not_change_when_admission_closes() {
        let first = Arc::new(Environment::default());
        let second = Arc::new(Environment::default());
        let owner = Owner::new(&first, Duration::from_secs(1), 1);
        assert!(owner.check_environment(&first).is_ok());
        assert!(owner.check_environment(&second).is_err());
        owner.stop();
        assert!(owner.check_environment(&first).is_ok());
        assert!(
            owner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .closed
        );
    }
}
