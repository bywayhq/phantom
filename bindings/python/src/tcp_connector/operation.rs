//! Transfer callback results between the owning loop and Tokio.

use std::{
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use phantom::ConnectTarget;
use pyo3::{
    exceptions::{PyBaseException, PyRuntimeError, PyTypeError},
    prelude::*,
    types::PyBytes,
};
use tokio::sync::{OwnedSemaphorePermit, oneshot};

use super::{Activity, CallbackError, Connector, PythonStream, interrupted};

pub(super) enum Call {
    Open(ConnectTarget),
    Read(Arc<Py<PyAny>>, usize),
    Write(Arc<Py<PyAny>>, Vec<u8>),
    ShutdownWrite(Arc<Py<PyAny>>),
    Close(Arc<Py<PyAny>>),
}

impl Call {
    fn kind(&self) -> Kind {
        match self {
            Self::Open(_) => Kind::Open,
            Self::Read(_, maximum) => Kind::Read(*maximum),
            Self::Write(..) | Self::ShutdownWrite(_) => Kind::Unit,
            Self::Close(_) => Kind::Close,
        }
    }

    fn dispatch(
        self,
        callback: &Bound<'_, PyAny>,
        operation: &Bound<'_, NativeTcpOperation>,
    ) -> PyResult<()> {
        let py = callback.py();
        match self {
            Self::Open(target) => callback.call1((operation, "open", target.host, target.port)),
            Self::Read(stream, maximum) => {
                callback.call1((operation, "read", stream.bind(py), maximum))
            }
            Self::Write(stream, data) => {
                callback.call1((operation, "write", stream.bind(py), PyBytes::new(py, &data)))
            }
            Self::ShutdownWrite(stream) => {
                callback.call1((operation, "write_eof", stream.bind(py)))
            }
            Self::Close(stream) => callback.call1((operation, "close", stream.bind(py))),
        }?;
        Ok(())
    }
}

enum Kind {
    Open,
    Read(usize),
    Unit,
    Close,
}

pub(super) enum Reply {
    Open(PythonStream),
    Read(Vec<u8>),
    Unit,
}

#[derive(Default)]
struct Pending {
    cancelled: bool,
    cancel: Option<Py<PyAny>>,
    work: Option<Work>,
    reply: Option<oneshot::Sender<PyResult<Reply>>>,
}

struct Work {
    _activity: Activity,
    _permit: Option<OwnedSemaphorePermit>,
}

struct Operation {
    owner: Arc<Connector>,
    kind: Kind,
    pending: Mutex<Pending>,
}

impl Operation {
    fn start(
        owner: Arc<Connector>,
        call: Call,
        permit: Option<OwnedSemaphorePermit>,
        reply: Option<oneshot::Sender<PyResult<Reply>>>,
    ) -> Arc<Self> {
        let work = Work {
            _activity: Activity::new(Arc::clone(&owner)),
            _permit: permit,
        };
        let operation = Arc::new(Self {
            owner,
            kind: call.kind(),
            pending: Mutex::new(Pending {
                work: Some(work),
                reply,
                ..Pending::default()
            }),
        });
        let scheduled = Arc::clone(&operation);
        pyo3_async_runtimes::tokio::get_runtime().spawn_blocking(move || {
            let result = Python::try_attach(|py| {
                let event_loop = scheduled.owner.event_loop(py)?;
                if !event_loop.call_method0("is_running")?.extract::<bool>()? {
                    return Err(PyRuntimeError::new_err(
                        "caller TCP connector event loop is not running",
                    ));
                }
                let token = Py::new(
                    py,
                    NativeTcpOperation {
                        operation: Arc::clone(&scheduled),
                        call: Mutex::new(Some(call)),
                    },
                )?;
                let start = token.bind(py).getattr("_begin")?;
                event_loop.call_method1("call_soon_threadsafe", (start,))?;
                Ok(())
            });
            match result {
                Some(Ok(())) => {}
                Some(Err(error)) => scheduled.finish(|_| Err(error), false),
                None => scheduled.abandon(),
            }
        });
        operation
    }

    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cancel(self: &Arc<Self>) {
        let cancel = {
            let mut pending = self.pending();
            if pending.work.is_none() || pending.cancelled {
                return;
            }
            pending.cancelled = true;
            pending.cancel.take()
        };
        if let Some(cancel) = cancel {
            let operation = Arc::clone(self);
            pyo3_async_runtimes::tokio::get_runtime().spawn_blocking(move || {
                let result = Python::try_attach(|py| {
                    operation
                        .owner
                        .event_loop(py)?
                        .call_method1("call_soon_threadsafe", (&cancel,))?;
                    Ok(())
                });
                match result {
                    Some(Ok(())) => {}
                    Some(Err(error)) => operation.finish(|_| Err(error), false),
                    None => operation.abandon(),
                }
            });
        }
    }

    fn take_pending(&self) -> Pending {
        std::mem::take(&mut *self.pending())
    }

    fn abandon(&self) {
        drop(self.take_pending());
    }

    fn finish(&self, result: impl FnOnce(&Kind) -> PyResult<Reply>, expected_cancel: bool) {
        let Pending {
            work,
            reply,
            cancelled,
            ..
        } = self.take_pending();
        let Some(_work) = work else {
            return;
        };
        let result = result(&self.kind);
        let undelivered = match reply {
            Some(reply) => reply.send(result).err(),
            None => Some(result),
        };
        if let Some(Err(original)) = undelivered
            && !(cancelled && expected_cancel)
        {
            self.owner.retain_cleanup_error(original);
        }
    }
}

struct Waiter(Arc<Operation>);

impl Drop for Waiter {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub(super) async fn invoke(
    owner: Arc<Connector>,
    call: Call,
    permit: Option<OwnedSemaphorePermit>,
) -> io::Result<Reply> {
    let (reply, result) = oneshot::channel();
    let _waiter = Waiter(Operation::start(owner, call, permit, Some(reply)));
    result
        .await
        .map_err(|_| interrupted())?
        .map_err(|error| io::Error::other(CallbackError(error)))
}

pub(super) fn close(owner: Arc<Connector>, stream: Arc<Py<PyAny>>) {
    Operation::start(owner, Call::Close(stream), None, None);
}

#[pyclass(frozen)]
pub(crate) struct NativeTcpOperation {
    operation: Arc<Operation>,
    call: Mutex<Option<Call>>,
}

#[pymethods]
impl NativeTcpOperation {
    fn _begin(slf: Bound<'_, Self>) {
        let owner = slf.get();
        let call = owner
            .call
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(call) = call else {
            return;
        };
        if owner.operation.pending().cancelled {
            owner.operation.abandon();
        } else if let Err(error) =
            call.dispatch(owner.operation.owner.dispatch.bind(slf.py()), &slf)
        {
            owner.operation.finish(|_| Err(error), false);
        }
    }

    #[getter]
    fn cancelled(&self) -> bool {
        self.operation.pending().cancelled
    }

    fn set_cancel(&self, py: Python<'_>, cancel: Py<PyAny>) -> PyResult<()> {
        {
            let mut pending = self.operation.pending();
            if pending.work.is_none() {
                return Ok(());
            }
            if !pending.cancelled {
                if pending.cancel.is_some() {
                    return Err(PyRuntimeError::new_err(
                        "caller TCP operation already started",
                    ));
                }
                pending.cancel = Some(cancel);
                return Ok(());
            }
        }
        cancel.call0(py)?;
        Ok(())
    }

    fn complete(&self, value: Bound<'_, PyAny>) {
        self.operation.finish(
            |kind| match kind {
                Kind::Open if !value.is_none() => Ok(Reply::Open(PythonStream::new(
                    Arc::clone(&self.operation.owner),
                    value.unbind(),
                ))),
                Kind::Read(maximum) => {
                    let data = value.cast_exact::<PyBytes>()?.as_bytes();
                    if data.len() > *maximum {
                        return Err(PyTypeError::new_err("caller TCP read exceeded its limit"));
                    }
                    Ok(Reply::Read(data.to_vec()))
                }
                Kind::Unit | Kind::Close if value.is_none() => Ok(Reply::Unit),
                _ => Err(PyTypeError::new_err("invalid caller TCP operation result")),
            },
            false,
        );
    }

    fn fail(&self, error: Bound<'_, PyBaseException>) {
        let py = error.py();
        let expected_cancel = self.cancelled()
            && py
                .import("asyncio")
                .and_then(|asyncio| asyncio.getattr("CancelledError"))
                .and_then(|cancelled| error.is_instance(&cancelled))
                .unwrap_or(false);
        self.operation.finish(
            |_| Err(PyErr::from_value(error.into_any())),
            expected_cancel,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use pyo3::types::PyModule;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type OpenAttempt = (Arc<Operation>, oneshot::Receiver<PyResult<Reply>>);

    fn fixture(py: Python<'_>) -> PyResult<(Arc<Connector>, Bound<'_, PyAny>)> {
        let fixture = PyModule::from_code(
            py,
            c"from queue import Queue
class Fixture:
    def __init__(self):
        self.queue = Queue()
        self.opens = 0
        self.cancels = 0
        self.closed = []
    def is_running(self):
        return True
    def call_soon_threadsafe(self, callback, *args):
        self.queue.put((callback, args))
    def run_next(self):
        callback, args = self.queue.get(timeout=5)
        callback(*args)
    def cancel(self):
        self.cancels += 1
    def dispatch(self, operation, kind, *args):
        if kind == 'open':
            self.opens += 1
            self.operation = operation
            operation.set_cancel(self.cancel)
        elif kind == 'close':
            self.closed.append(args[0])
            operation.complete(None)
        else:
            raise AssertionError(kind)
",
            c"connector_fixture.py",
            c"connector_fixture",
        )?
        .getattr("Fixture")?
        .call0()?;
        let owner = Connector::new(Arc::new(fixture.getattr("dispatch")?.unbind()), 1);
        owner.event_loop.get_or_init(|| fixture.clone().unbind());
        Ok((owner, fixture))
    }

    fn opening(owner: &Arc<Connector>) -> io::Result<OpenAttempt> {
        let permit = Arc::clone(&owner.opening)
            .try_acquire_owned()
            .map_err(io::Error::other)?;
        let (reply, response) = oneshot::channel();
        let operation = Operation::start(
            Arc::clone(owner),
            Call::Open(ConnectTarget {
                host: "localhost".into(),
                port: 80,
            }),
            Some(permit),
            Some(reply),
        );
        Ok((operation, response))
    }

    #[test]
    fn queued_cancellation_never_dispatches_and_returns_connect_credit() -> TestResult {
        Python::initialize();
        crate::runtime::initialize()?;
        Python::attach(|py| -> TestResult {
            let (owner, fixture) = fixture(py)?;
            let (operation, response) = opening(&owner)?;
            drop(response);
            operation.cancel();
            assert_eq!(owner.opening.available_permits(), 0);
            fixture.call_method0("run_next")?;
            assert_eq!(fixture.getattr("opens")?.extract::<usize>()?, 0);
            assert_eq!(owner.opening.available_permits(), 1);
            assert_eq!(owner.active.load(Ordering::Acquire), 0);
            Ok(())
        })
    }

    #[test]
    fn a_late_dial_result_is_closed_once_before_connector_drain() -> TestResult {
        Python::initialize();
        crate::runtime::initialize()?;
        Python::attach(|py| -> TestResult {
            let (owner, fixture) = fixture(py)?;
            let (operation, response) = opening(&owner)?;
            fixture.call_method0("run_next")?;
            drop(response);
            operation.cancel();
            fixture.call_method0("run_next")?;
            assert_eq!(fixture.getattr("cancels")?.extract::<usize>()?, 1);
            assert_eq!(owner.opening.available_permits(), 0);

            let token = fixture.getattr("operation")?;
            let stream = py.import("builtins")?.getattr("object")?.call0()?;
            token.call_method1("complete", (&stream,))?;
            token.call_method1("complete", (&stream,))?;
            fixture.delattr("operation")?;
            assert_eq!(owner.opening.available_permits(), 1);
            assert_eq!(owner.active.load(Ordering::Acquire), 1);
            fixture.call_method0("run_next")?;
            let closed = fixture.getattr("closed")?;
            assert_eq!(closed.len()?, 1);
            assert!(closed.get_item(0)?.is(&stream));
            assert_eq!(owner.active.load(Ordering::Acquire), 0);
            Ok(())
        })
    }
}
