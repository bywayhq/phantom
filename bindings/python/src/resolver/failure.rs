//! Callback causes stay owned until public delivery or the last native holder.

use std::{
    error::Error,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use pyo3::prelude::*;

use super::Provider;

pub(super) struct RetainedFailure {
    pub(super) original: PyErr,
    observed: Option<Arc<AtomicBool>>,
}

impl RetainedFailure {
    pub(super) fn new(original: PyErr) -> Self {
        Self {
            original,
            observed: None,
        }
    }

    pub(super) fn reported(&self) -> bool {
        self.observed
            .as_ref()
            .is_some_and(|observed| observed.load(Ordering::Acquire))
    }
}

struct Publication {
    state: Arc<Provider>,
    original: PyErr,
    observed: Arc<AtomicBool>,
    settled: AtomicBool,
}

impl Publication {
    fn report(&self) {
        self.observed.store(true, Ordering::Release);
        self.finish(false);
    }

    fn finish(&self, retain: bool) {
        if self.settled.swap(true, Ordering::AcqRel) {
            return;
        }
        if retain && !self.observed.load(Ordering::Acquire) {
            self.state.retain_failure(RetainedFailure {
                original: Python::attach(|py| self.original.clone_ref(py)),
                observed: Some(Arc::clone(&self.observed)),
            });
        }
        self.state.pending_failures.fetch_sub(1, Ordering::AcqRel);
        self.state.changed.notify_waiters();
    }
}

pub(crate) struct CallbackFailure {
    publication: Arc<Publication>,
}

impl CallbackFailure {
    pub(super) fn new(state: Arc<Provider>, original: PyErr) -> Self {
        state.pending_failures.fetch_add(1, Ordering::AcqRel);
        Self {
            publication: Arc::new(Publication {
                state,
                original,
                observed: Arc::new(AtomicBool::new(false)),
                settled: AtomicBool::new(false),
            }),
        }
    }

    pub(crate) fn marker(&self) -> NativeDnsFailure {
        NativeDnsFailure {
            publication: Arc::clone(&self.publication),
        }
    }

    pub(crate) fn original(&self) -> &PyErr {
        &self.publication.original
    }
}

impl Drop for CallbackFailure {
    fn drop(&mut self) {
        self.publication.finish(true);
    }
}

impl fmt::Debug for CallbackFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DnsCallbackFailure { .. }")
    }
}

impl fmt::Display for CallbackFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("caller DNS callback failed")
    }
}

impl Error for CallbackFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.original())
    }
}

#[pyclass(frozen)]
pub(crate) struct NativeDnsFailure {
    // Python metadata does not extend native publication custody or admission.
    publication: Arc<Publication>,
}

#[pymethods]
impl NativeDnsFailure {
    fn report(&self) {
        self.publication.report();
    }
}

#[cfg(test)]
mod tests {
    use std::{future::Future, sync::Mutex, task::Context};

    use pyo3::exceptions::PyValueError;
    use tokio::sync::{Notify, Semaphore};

    use super::*;
    use crate::resolver::NativeDnsResolver;

    fn provider(py: Python<'_>) -> Arc<Provider> {
        Arc::new(Provider {
            callback: Mutex::new(Some(py.None())),
            invoke: py.None(),
            admission: Arc::new(Semaphore::new(1)),
            maximum: 1,
            timeout: std::time::Duration::from_secs(1),
            changed: Notify::new(),
            cleanup_error: Mutex::new(None),
            pending_failures: std::sync::atomic::AtomicUsize::new(0),
            asynchronous: None,
        })
    }

    #[test]
    fn last_native_holder_retains_original_even_while_python_metadata_survives() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let state = provider(py);
            let original = PyValueError::new_err("private failure");
            let failure = CallbackFailure::new(Arc::clone(&state), original.clone_ref(py));
            let _metadata = failure.marker();
            assert_eq!(state.pending_failures.load(Ordering::Acquire), 1);
            assert_eq!(state.admission.available_permits(), 1);
            {
                let mut drained = std::pin::pin!(state.drained());
                let mut context = Context::from_waker(std::task::Waker::noop());
                assert!(drained.as_mut().poll(&mut context).is_pending());
                drop(failure);
                assert!(drained.as_mut().poll(&mut context).is_ready());
            }
            assert_eq!(state.pending_failures.load(Ordering::Acquire), 0);
            let owner = NativeDnsResolver { state };
            let cleanup = owner
                .take_error(py)
                .err()
                .ok_or_else(|| PyValueError::new_err("missing unreported failure"))?;
            assert!(
                cleanup
                    .value(py)
                    .getattr("original")?
                    .is(original.value(py))
            );
            assert!(owner.take_error(py).is_ok());
            Ok(())
        })
    }

    #[test]
    fn public_report_releases_publication_without_waiting_for_retained_metadata() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let state = provider(py);
            let failure =
                CallbackFailure::new(Arc::clone(&state), PyValueError::new_err("public failure"));
            let metadata = failure.marker();
            {
                let mut drained = std::pin::pin!(state.drained());
                let mut context = Context::from_waker(std::task::Waker::noop());
                assert!(drained.as_mut().poll(&mut context).is_pending());
                metadata.report();
                metadata.report();
                assert!(drained.as_mut().poll(&mut context).is_ready());
            }
            assert_eq!(state.pending_failures.load(Ordering::Acquire), 0);
            drop(failure);
            assert!(NativeDnsResolver { state }.take_error(py).is_ok());
            Ok(())
        })
    }

    #[test]
    fn later_public_delivery_clears_the_same_retained_cleanup_cause() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let state = provider(py);
            let failure = CallbackFailure::new(
                Arc::clone(&state),
                PyValueError::new_err("delayed public failure"),
            );
            let metadata = failure.marker();
            drop(failure);
            metadata.report();
            assert!(NativeDnsResolver { state }.take_error(py).is_ok());
            Ok(())
        })
    }

    #[test]
    fn public_projection_through_io_wrappers_acknowledges_the_same_dns_failure() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let state = provider(py);
            let original = PyValueError::new_err("private DNS failure");
            let failure = CallbackFailure::new(Arc::clone(&state), original.clone_ref(py));
            let wrapped = std::io::Error::other(std::io::Error::other(failure));
            let projected = crate::error::input("projection_test");
            let value = projected.value(py);
            crate::error::attach_original(value.as_any(), &wrapped)?;
            assert!(value.getattr("original")?.is(original.value(py)));
            let marker = value.getattr("dns_failure")?;
            let marker = marker.extract::<PyRef<'_, NativeDnsFailure>>()?;
            // Publication can settle before the Python facade exposes this error.
            drop(wrapped);
            assert_eq!(state.pending_failures.load(Ordering::Acquire), 0);
            marker.report();
            assert!(NativeDnsResolver { state }.take_error(py).is_ok());
            Ok(())
        })
    }
}
