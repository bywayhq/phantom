use std::{
    pin::Pin,
    sync::{
        Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use pyo3::{exceptions::PyRuntimeError, prelude::*};
use pyo3_async_runtimes::{TaskLocals, generic};
use tokio::{
    runtime::{Builder, Handle, Runtime},
    task,
};

struct Owner {
    runtime: Mutex<Option<Runtime>>,
    handle: Handle,
}

static OWNER: OnceLock<Result<Owner, String>> = OnceLock::new();
static EXITING: AtomicBool = AtomicBool::new(false);

pub(super) fn initialize() -> PyResult<&'static Handle> {
    if EXITING.load(Ordering::Acquire) {
        return Err(PyRuntimeError::new_err("HTTP runtime is shutting down"));
    }
    let owner = OWNER.get_or_init(|| {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| "could not start the HTTP runtime".to_owned())?;
        Ok(Owner {
            handle: runtime.handle().clone(),
            runtime: Mutex::new(Some(runtime)),
        })
    });
    owner
        .as_ref()
        .map(|owner| &owner.handle)
        .map_err(|message| PyRuntimeError::new_err(message.clone()))
}

pub(super) fn register_shutdown(py: Python<'_>) -> PyResult<()> {
    py.import("atexit")?
        .call_method1("register", (wrap_pyfunction!(shutdown, py)?,))?;
    Ok(())
}

#[pyfunction]
fn shutdown(py: Python<'_>) {
    EXITING.store(true, Ordering::Release);
    let Some(Ok(owner)) = OWNER.get() else { return };
    let runtime = owner
        .runtime
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(runtime) = runtime {
        // A completion can still need the GIL after waking asyncio. Cancel pending
        // work and join workers before CPython starts tearing down its objects.
        py.detach(move || runtime.shutdown_timeout(Duration::from_secs(5)));
    }
}

pub(super) fn spawn_blocking(f: impl FnOnce() + Send + 'static) {
    if let Some(Ok(owner)) = OWNER.get() {
        owner.handle.spawn_blocking(f);
    }
}

// The standard adapter borrows a static runtime and cannot shut it down at exit.
struct PythonRuntime;

impl generic::Runtime for PythonRuntime {
    type JoinError = task::JoinError;
    type JoinHandle = task::JoinHandle<()>;

    fn spawn<F: Future<Output = ()> + Send + 'static>(fut: F) -> Self::JoinHandle {
        tokio::spawn(fut)
    }

    fn spawn_blocking<F: FnOnce() + Send + 'static>(f: F) -> Self::JoinHandle {
        task::spawn_blocking(f)
    }
}

tokio::task_local! {
    static LOCALS: TaskLocals;
}

impl generic::ContextExt for PythonRuntime {
    fn scope<F, R>(locals: TaskLocals, fut: F) -> Pin<Box<dyn Future<Output = R> + Send>>
    where
        F: Future<Output = R> + Send + 'static,
    {
        Box::pin(LOCALS.scope(locals, fut))
    }

    fn get_task_locals() -> Option<TaskLocals> {
        LOCALS.try_with(Clone::clone).ok()
    }
}

const SIGNAL_INTERVAL: Duration = Duration::from_millis(50);

pub(super) fn wait_for_response<F, T>(py: Python<'_>, future: F) -> PyResult<T>
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: Send + 'static,
{
    let runtime = initialize()?;
    // A callback already running inside Tokio cannot nest block_on.
    if Handle::try_current().is_ok() {
        return wait_on_worker(py, runtime, future);
    }

    let mut request = Box::pin(future);
    loop {
        let pending = request.as_mut();
        let result = py.detach(move || {
            runtime.block_on(async move { tokio::time::timeout(SIGNAL_INTERVAL, pending).await })
        });
        if let Ok(response) = result {
            return response;
        }
        // Keep the same request and deadlines across signal checks.
        if let Err(error) = py.check_signals() {
            py.detach(move || {
                let _entered = runtime.enter();
                drop(request);
            });
            return Err(error);
        }
    }
}

fn wait_on_worker<F, T>(py: Python<'_>, runtime: &Handle, future: F) -> PyResult<T>
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: Send + 'static,
{
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};

    let (sender, mut receiver) = sync_channel(1);
    let task = runtime.spawn(async move {
        let _ = sender.send(future.await);
    });
    // Reacquire the GIL periodically so a stalled server cannot suppress Ctrl-C.
    loop {
        let pending = &mut receiver;
        match py.detach(move || pending.recv_timeout(SIGNAL_INTERVAL)) {
            Ok(result) => return result,
            Err(RecvTimeoutError::Timeout) => {
                if let Err(error) = py.check_signals() {
                    task.abort();
                    return Err(error);
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(PyRuntimeError::new_err(
                    "HTTP runtime stopped before completion",
                ));
            }
        }
    }
}

pub(super) fn future_into_py<F, T>(py: Python<'_>, fut: F) -> PyResult<Bound<'_, PyAny>>
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: for<'py> IntoPyObject<'py> + Send + 'static,
{
    let _entered = initialize()?.enter();
    generic::future_into_py::<PythonRuntime, _, _>(py, fut)
}
