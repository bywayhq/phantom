//! Bind a direct TCP connector to an asyncio loop for the lifetime of a client.

use std::{
    error::Error,
    fmt, io,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use phantom::{ConnectTarget, ConnectedStream, TcpConnector};
use pyo3::{exceptions::PyRuntimeError, prelude::*};
use tokio::sync::{Notify, Semaphore};

use crate::{error, runtime};

use self::{
    operation::{Call, Reply},
    stream::{Backend, IoFuture, Stream},
};

mod operation;
mod stream;
pub(super) use operation::NativeTcpOperation;

const MAXIMUM_CONNECTS: usize = 1024;

#[pyclass(frozen)]
pub(super) struct NativeTcpConnector {
    dispatch: Arc<Py<PyAny>>,
    maximum: usize,
}

impl NativeTcpConnector {
    pub(super) fn owner(&self) -> Arc<Connector> {
        Connector::new(Arc::clone(&self.dispatch), self.maximum)
    }
}

#[pymethods]
impl NativeTcpConnector {
    #[new]
    fn new(dispatch: Py<PyAny>, maximum: usize, py: Python<'_>) -> PyResult<Self> {
        if maximum == 0 || maximum > MAXIMUM_CONNECTS || !dispatch.bind(py).is_callable() {
            return Err(error::input("invalid_tcp_connector"));
        }
        runtime::initialize()?;
        Ok(Self {
            dispatch: Arc::new(dispatch),
            maximum,
        })
    }
}

pub(super) struct Connector {
    dispatch: Arc<Py<PyAny>>,
    maximum: usize,
    event_loop: OnceLock<Py<PyAny>>,
    opening: Arc<Semaphore>,
    active: AtomicUsize,
    changed: Notify,
    cleanup_error: Mutex<Option<PyErr>>,
}

impl Connector {
    fn new(dispatch: Arc<Py<PyAny>>, maximum: usize) -> Arc<Self> {
        Arc::new(Self {
            dispatch,
            maximum,
            event_loop: OnceLock::new(),
            opening: Arc::new(Semaphore::new(maximum)),
            active: AtomicUsize::new(0),
            changed: Notify::new(),
            cleanup_error: Mutex::new(None),
        })
    }

    pub(super) fn fork(&self) -> Arc<Self> {
        Self::new(Arc::clone(&self.dispatch), self.maximum)
    }

    pub(super) fn bind(&self, py: Python<'_>) -> PyResult<()> {
        let running = pyo3_async_runtimes::get_running_loop(py)?;
        let owner = self.event_loop.get_or_init(|| running.clone().unbind());
        if owner.bind(py).is(&running) {
            Ok(())
        } else {
            Err(error::input("tcp_connector_wrong_loop"))
        }
    }

    pub(super) fn check_loop(&self, py: Python<'_>) -> PyResult<()> {
        if self.event_loop.get().is_some() {
            self.bind(py)?;
        }
        Ok(())
    }

    pub(super) fn connector(self: &Arc<Self>) -> TcpConnector {
        let owner = Arc::clone(self);
        TcpConnector::from_fn(move |target| Arc::clone(&owner).open(target))
    }

    pub(super) async fn drained(&self) -> PyResult<()> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                break;
            }
            changed.await;
        }
        let original = self
            .cleanup_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(original) = original {
            let failure = error::input("tcp_connector_cleanup");
            Python::attach(|py| failure.value(py).setattr("original", original.value(py)))?;
            return Err(failure);
        }
        Ok(())
    }

    async fn open(self: Arc<Self>, target: ConnectTarget) -> io::Result<ConnectedStream> {
        let permit = Arc::clone(&self.opening)
            .acquire_owned()
            .await
            .map_err(|_| interrupted())?;
        match operation::invoke(self, Call::Open(target), Some(permit)).await? {
            Reply::Open(stream) => Ok(ConnectedStream::new(Stream::new(stream))),
            _ => Err(io::Error::other("invalid caller TCP open reply")),
        }
    }

    fn retain_cleanup_error(&self, original: PyErr) {
        let mut retained = self
            .cleanup_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if retained.is_none() {
            *retained = Some(original);
        }
    }

    fn event_loop<'py>(&self, py: Python<'py>) -> PyResult<&Bound<'py, PyAny>> {
        self.event_loop
            .get()
            .map(|event_loop| event_loop.bind(py))
            .ok_or_else(|| PyRuntimeError::new_err("caller TCP connector has no event loop"))
    }
}

struct Activity(Arc<Connector>);

impl Activity {
    fn new(owner: Arc<Connector>) -> Self {
        owner.active.fetch_add(1, Ordering::AcqRel);
        Self(owner)
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_waiters();
    }
}

struct PythonStream {
    owner: Arc<Connector>,
    object: Option<Arc<Py<PyAny>>>,
    _activity: Activity,
}

impl PythonStream {
    fn new(owner: Arc<Connector>, stream: Py<PyAny>) -> Self {
        Self {
            owner: Arc::clone(&owner),
            object: Some(Arc::new(stream)),
            _activity: Activity::new(owner),
        }
    }

    fn object(&self) -> io::Result<Arc<Py<PyAny>>> {
        self.object.as_ref().map(Arc::clone).ok_or_else(interrupted)
    }

    fn unit(&self, operation: io::Result<Call>) -> IoFuture<()> {
        let owner = Arc::clone(&self.owner);
        Box::pin(async move {
            match operation::invoke(owner, operation?, None).await? {
                Reply::Unit => Ok(()),
                _ => Err(io::Error::other("invalid caller TCP write reply")),
            }
        })
    }
}

impl Backend for PythonStream {
    fn read(&self, maximum: usize) -> IoFuture<Vec<u8>> {
        let stream = self.object();
        let owner = Arc::clone(&self.owner);
        Box::pin(async move {
            match operation::invoke(owner, Call::Read(stream?, maximum), None).await? {
                Reply::Read(bytes) => Ok(bytes),
                _ => Err(io::Error::other("invalid caller TCP read reply")),
            }
        })
    }

    fn write(&self, data: Vec<u8>) -> IoFuture<()> {
        self.unit(self.object().map(|stream| Call::Write(stream, data)))
    }

    fn shutdown_write(&self) -> IoFuture<()> {
        self.unit(self.object().map(Call::ShutdownWrite))
    }

    fn close(&mut self) {
        if let Some(stream) = self.object.take() {
            operation::close(Arc::clone(&self.owner), stream);
        }
    }
}

impl Drop for PythonStream {
    fn drop(&mut self) {
        self.close();
    }
}

fn interrupted() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "caller TCP operation cancelled")
}

struct CallbackError(PyErr);

impl fmt::Debug for CallbackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for CallbackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("caller TCP operation failed")
    }
}

impl Error for CallbackError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}
