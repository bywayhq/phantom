//! Caller DNS answers and shared callback admission, independent of client pools.

use std::{
    fmt, io,
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use phantom::{AddressAnswer, AddressNegativeKind, AddressResolver};
use pyo3::{
    prelude::*,
    types::{PyString, PyTuple},
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::{error, runtime};

pub(super) use failure::{CallbackFailure, NativeDnsFailure};

use failure::RetainedFailure;

mod failure;

const MAXIMUM_ADDRESSES: usize = 1024;
const MAXIMUM_BYTES: usize = 65536;

#[pyclass(frozen)]
pub(super) struct NativeDnsAnswer {
    answer: AddressAnswer,
}

impl fmt::Debug for NativeDnsAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsAnswer").finish_non_exhaustive()
    }
}

fn duration(seconds: f64) -> PyResult<Duration> {
    let value =
        Duration::try_from_secs_f64(seconds).map_err(|_| error::input("invalid_dns_timeout"))?;
    Ok(value)
}

#[pymethods]
impl NativeDnsAnswer {
    #[staticmethod]
    fn positive(addresses: &Bound<'_, PyTuple>, ttl: f64) -> PyResult<Self> {
        if addresses.is_empty() || addresses.len() > MAXIMUM_ADDRESSES {
            return Err(error::input("dns_limit"));
        }
        let mut remaining = MAXIMUM_BYTES;
        let mut owned = Vec::with_capacity(addresses.len());
        for address in addresses {
            let address = address
                .cast_exact::<PyString>()
                .map_err(|_| error::input("invalid_dns_address"))?;
            let address = address
                .to_str()
                .map_err(|_| error::input("invalid_dns_address"))?;
            remaining = remaining
                .checked_sub(address.len())
                .ok_or_else(|| error::input("dns_limit"))?;
            owned.push(
                address
                    .parse::<IpAddr>()
                    .map_err(|_| error::input("invalid_dns_address"))?,
            );
        }
        Ok(Self {
            answer: AddressAnswer::positive(owned, duration(ttl)?)
                .map_err(|_| error::input("invalid_dns_answer"))?,
        })
    }

    #[staticmethod]
    fn negative(kind: &str, ttl: Option<f64>) -> PyResult<Self> {
        let kind = match kind {
            "nxdomain" => AddressNegativeKind::NxDomain,
            "no_data" => AddressNegativeKind::NoData,
            _ => return Err(error::input("invalid_dns_answer")),
        };
        Ok(Self {
            answer: AddressAnswer::negative(kind, ttl.map(duration).transpose()?),
        })
    }
}

struct Provider {
    callback: Mutex<Option<Py<PyAny>>>,
    invoke: Py<PyAny>,
    admission: Arc<Semaphore>,
    maximum: usize,
    timeout: Duration,
    changed: Notify,
    cleanup_error: Mutex<Option<RetainedFailure>>,
    pending_failures: AtomicUsize,
    asynchronous: Option<AsyncOwner>,
}

struct AsyncOwner {
    locals: pyo3_async_runtimes::TaskLocals,
    host: Py<PyAny>,
}

impl Provider {
    fn retain_error(&self, error: PyErr) {
        self.retain_failure(RetainedFailure::new(error));
    }

    fn retain_failure(&self, error: RetainedFailure) {
        let previous = {
            let mut failure = self
                .cleanup_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if failure.as_ref().is_none_or(RetainedFailure::reported) {
                failure.replace(error)
            } else {
                Some(error)
            }
        };
        drop(previous);
    }

    fn callback(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        self.callback
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|callback| callback.clone_ref(py))
            .ok_or_else(|| pyo3::exceptions::PyRuntimeError::new_err("DNS resolver is closed"))
    }

    async fn lookup(self: Arc<Self>, host: String) -> io::Result<AddressAnswer> {
        let token = Arc::clone(&self.admission)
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
                    "caller DNS timeout is out of range",
                )
            })?;
        let state = Arc::clone(&self);
        let admission = Arc::new(Admission {
            token: Some(token),
            state: Arc::clone(&state),
        });
        let worker = if self.asynchronous.is_some() {
            tokio::spawn(async move { state.invoke_async(admission, host, deadline).await })
        } else {
            tokio::task::spawn_blocking(move || {
                let result = Python::attach(|py| {
                    if state.admission.is_closed() || tokio::time::Instant::now() >= deadline {
                        return Ok(None);
                    }
                    let lease = Py::new(
                        py,
                        NativeDnsLease {
                            admission: Arc::downgrade(&admission),
                        },
                    )?;
                    let callback = state.callback(py)?;
                    let answer = state.invoke.call1(py, (callback, lease, host))?;
                    Ok(Some(
                        answer
                            .extract::<PyRef<'_, NativeDnsAnswer>>(py)?
                            .answer
                            .clone(),
                    ))
                });
                Completed {
                    state,
                    result: Some(result),
                    _admission: admission,
                }
            })
        };
        match tokio::time::timeout_at(deadline, worker).await {
            Ok(Ok(mut completed)) => completed
                .result
                .take()
                .ok_or_else(|| io::Error::other("caller DNS result unavailable"))?
                .map_err(|original| {
                    io::Error::other(CallbackFailure::new(Arc::clone(&self), original))
                })?
                .ok_or_else(|| {
                    if tokio::time::Instant::now() >= deadline {
                        io::Error::new(io::ErrorKind::TimedOut, "caller DNS deadline expired")
                    } else {
                        io::Error::new(io::ErrorKind::Interrupted, "caller DNS provider closed")
                    }
                }),
            Ok(Err(source)) => Err(io::Error::other(source)),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "caller DNS deadline expired",
            )),
        }
    }

    async fn invoke_async(
        self: Arc<Self>,
        admission: Arc<Admission>,
        host: String,
        deadline: tokio::time::Instant,
    ) -> Completed {
        if self.admission.is_closed() || tokio::time::Instant::now() >= deadline {
            return Completed {
                state: self,
                result: Some(Ok(None)),
                _admission: admission,
            };
        }
        let future = Python::attach(|py| {
            let owner = self
                .asynchronous
                .as_ref()
                .ok_or_else(|| error::input("invalid_dns_owner"))?;
            let event_loop = owner.locals.event_loop(py);
            if !event_loop.call_method0("is_running")?.extract::<bool>()? {
                return Err(pyo3::exceptions::PyRuntimeError::new_err(
                    "DNS resolver event loop is not running",
                ));
            }
            let lease = Py::new(
                py,
                NativeDnsLease {
                    admission: Arc::downgrade(&admission),
                },
            )?;
            let remaining = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_secs_f64();
            let callback = self.callback(py)?;
            let coroutine = self
                .invoke
                .call1(py, (&owner.host, callback, lease, host, remaining))?;
            let coroutine = coroutine.into_bound(py);
            match pyo3_async_runtimes::into_future_with_locals(&owner.locals, coroutine.clone()) {
                Ok(future) => Ok(future),
                Err(original) => {
                    // A conversion failure must not leave our coroutine unawaited.
                    if let Err(cleanup) = coroutine.call_method0("close") {
                        self.retain_error(cleanup);
                    }
                    Err(original)
                }
            }
        });
        let result = match future {
            Ok(future) => future.await.and_then(|answer| {
                Python::attach(|py| {
                    if answer.is_none(py) {
                        Ok(None)
                    } else {
                        Ok(Some(
                            answer
                                .extract::<PyRef<'_, NativeDnsAnswer>>(py)?
                                .answer
                                .clone(),
                        ))
                    }
                })
            }),
            Err(error) => Err(error),
        };
        Completed {
            state: self,
            result: Some(result),
            _admission: admission,
        }
    }

    async fn drained(&self) {
        loop {
            let changed = self.changed.notified();
            if self.admission.available_permits() == self.maximum
                && self.pending_failures.load(Ordering::Acquire) == 0
            {
                return;
            }
            changed.await;
        }
    }
}

// A timed-out waiter drops its JoinHandle, while the blocking call keeps its
// admission. Preserve a late Python failure without retaining completed work.
struct Completed {
    state: Arc<Provider>,
    result: Option<PyResult<Option<AddressAnswer>>>,
    // Drop stores an unconsumed error before publishing provider completion.
    _admission: Arc<Admission>,
}

impl Drop for Completed {
    fn drop(&mut self) {
        if let Some(Err(error)) = self.result.take() {
            self.state.retain_error(error);
        }
    }
}

#[pyclass(frozen)]
pub(super) struct NativeDnsLease {
    // A copied Python context may retain this marker after callback exit.
    // Admission belongs exclusively to the native worker and its result.
    admission: Weak<Admission>,
}

struct Admission {
    token: Option<OwnedSemaphorePermit>,
    state: Arc<Provider>,
}

impl Drop for Admission {
    fn drop(&mut self) {
        let token = self.token.take();
        drop(token);
        self.state.changed.notify_waiters();
    }
}

#[pyclass(frozen)]
pub(super) struct NativeDnsResolver {
    state: Arc<Provider>,
}

impl NativeDnsResolver {
    pub(super) fn resolver(&self) -> PyResult<AddressResolver> {
        if self.state.admission.is_closed() {
            return Err(error::input("dns_resolver_closed"));
        }
        let state = Arc::clone(&self.state);
        Ok(AddressResolver::from_answer_fn(move |host| {
            Arc::clone(&state).lookup(host)
        }))
    }
}

#[pymethods]
impl NativeDnsResolver {
    #[new]
    #[pyo3(signature = (callback, invoke, timeout, maximum, host=None))]
    fn new(
        py: Python<'_>,
        callback: Py<PyAny>,
        invoke: Py<PyAny>,
        timeout: f64,
        maximum: usize,
        host: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        if maximum == 0 || maximum > Semaphore::MAX_PERMITS {
            return Err(error::input("invalid_dns_limits"));
        }
        runtime::initialize()?;
        let timeout = duration(timeout)?;
        if timeout.is_zero() || std::time::Instant::now().checked_add(timeout).is_none() {
            return Err(error::input("invalid_dns_timeout"));
        }
        Ok(Self {
            state: Arc::new(Provider {
                callback: Mutex::new(Some(callback)),
                invoke,
                admission: Arc::new(Semaphore::new(maximum)),
                maximum,
                timeout,
                changed: Notify::new(),
                cleanup_error: Mutex::new(None),
                pending_failures: AtomicUsize::new(0),
                asynchronous: host
                    .map(|host| {
                        pyo3_async_runtimes::TaskLocals::with_running_loop(py)?
                            .copy_context(py)
                            .map(|locals| AsyncOwner { locals, host })
                    })
                    .transpose()?,
            }),
        })
    }

    #[getter]
    fn is_closed(&self) -> bool {
        self.state.admission.is_closed()
    }

    fn owns(&self, value: &Bound<'_, PyAny>) -> bool {
        value
            .extract::<PyRef<'_, NativeDnsLease>>()
            .is_ok_and(|lease| {
                lease
                    .admission
                    .upgrade()
                    .is_some_and(|admission| Arc::ptr_eq(&self.state, &admission.state))
            })
    }

    fn stop(&self) {
        self.state.admission.close();
    }

    fn wait_closed(&self, py: Python<'_>, timeout_ms: u64) -> PyResult<()> {
        let state = Arc::clone(&self.state);
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_millis(timeout_ms))
            .ok_or_else(|| error::input("invalid_dns_close_timeout"))?;
        py.detach(|| {
            pyo3_async_runtimes::tokio::get_runtime().block_on(async move {
                tokio::time::timeout_at(deadline, state.drained())
                    .await
                    .map_err(|_| {
                        error::NativeError::new_err((
                            "request",
                            "shutdown_timeout",
                            None::<String>,
                            None::<String>,
                        ))
                    })
            })
        })
    }

    fn wait_closed_async<'py>(
        &self,
        py: Python<'py>,
        timeout_ms: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = Arc::clone(&self.state);
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_millis(timeout_ms))
            .ok_or_else(|| error::input("invalid_dns_close_timeout"))?;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            tokio::time::timeout_at(deadline, state.drained())
                .await
                .map_err(|_| {
                    error::NativeError::new_err((
                        "request",
                        "shutdown_timeout",
                        None::<String>,
                        None::<String>,
                    ))
                })
        })
    }

    fn take_error(&self, py: Python<'_>) -> PyResult<()> {
        if self.state.admission.is_closed()
            && self.state.admission.available_permits() == self.state.maximum
        {
            // A callback may close over its provider; release it after handback.
            let callback = self
                .state
                .callback
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            drop(callback);
        }
        let original = self
            .state
            .cleanup_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(original) = original.filter(|failure| !failure.reported()) {
            let error = error::NativeError::new_err((
                "request",
                "dns_callback_cleanup",
                None::<String>,
                None::<String>,
            ));
            error
                .value(py)
                .setattr("original", original.original.value(py))?;
            return Err(error);
        }
        Ok(())
    }
}
