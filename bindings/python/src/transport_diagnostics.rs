use std::{fs::OpenOptions, num::NonZeroUsize, path::PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use phantom::{Client, ClientBuilder, KeyLog};
use pyo3::{
    prelude::*,
    types::{PyInt, PyString},
};

use crate::error;

const MAXIMUM_QUEUE_LINES: usize = 65_536;
const MAXIMUM_PATH_BYTES: usize = 65_536;

#[derive(Default)]
pub(super) struct Settings {
    key_log_capacity: Option<NonZeroUsize>,
    qlog_dir: Option<PathBuf>,
}

#[derive(FromPyObject)]
struct Fields<'py> {
    key_log_capacity: Bound<'py, PyAny>,
    qlog_dir: Bound<'py, PyAny>,
}

fn key_log_capacity(value: &Bound<'_, PyAny>) -> PyResult<NonZeroUsize> {
    value
        .cast_exact::<PyInt>()
        .ok()
        .and_then(|integer| integer.extract::<usize>().ok())
        .and_then(NonZeroUsize::new)
        .filter(|capacity| capacity.get() <= MAXIMUM_QUEUE_LINES)
        .ok_or_else(|| error::input("invalid_key_log_capacity"))
}

fn file_path(value: &Bound<'_, PyAny>, kind: &'static str) -> PyResult<PathBuf> {
    let value = value
        .cast_exact::<PyString>()
        .map_err(|_| error::input(kind))?;
    if !(1..=MAXIMUM_PATH_BYTES).contains(&value.len()?) {
        return Err(error::input(kind));
    }
    let value = value.to_str().map_err(|_| error::input(kind))?;
    if value.len() > MAXIMUM_PATH_BYTES || value.contains('\0') {
        return Err(error::input(kind));
    }
    Ok(PathBuf::from(value))
}

pub(super) fn parse(value: Option<&Bound<'_, PyAny>>) -> PyResult<Settings> {
    let Some(value) = value else {
        return Ok(Settings::default());
    };
    let fields = value
        .extract::<Fields<'_>>()
        .map_err(|_| error::input("invalid_transport_diagnostics"))?;
    let key_log_capacity = (!fields.key_log_capacity.is_none())
        .then(|| key_log_capacity(&fields.key_log_capacity))
        .transpose()?;
    let qlog_dir = (!fields.qlog_dir.is_none())
        .then(|| file_path(&fields.qlog_dir, "invalid_qlog_dir"))
        .transpose()?;
    Ok(Settings {
        key_log_capacity,
        qlog_dir,
    })
}

impl Settings {
    pub(super) fn apply(self, mut builder: ClientBuilder) -> ClientBuilder {
        if let Some(capacity) = self.key_log_capacity {
            builder = builder.key_log(capacity);
        }
        if let Some(dir) = self.qlog_dir {
            builder = builder.qlog_dir(dir);
        }
        builder
    }
}

#[pyclass(frozen)]
pub(super) struct NativeTlsKeyLog {
    client: Client,
}

impl NativeTlsKeyLog {
    pub(super) fn from_client(client: &Client) -> Option<Self> {
        client.key_log()?;
        Some(Self {
            client: client.clone(),
        })
    }

    fn log(&self) -> PyResult<&KeyLog> {
        self.client
            .key_log()
            .ok_or_else(|| error::input("key_log_disabled"))
    }
}

#[pymethods]
impl NativeTlsKeyLog {
    #[getter]
    fn dropped_line_count(&self, py: Python<'_>) -> PyResult<usize> {
        py.detach(|| self.log().map(KeyLog::dropped_line_count))
    }

    fn write_pending(&self, py: Python<'_>, path: &Bound<'_, PyAny>) -> PyResult<usize> {
        let path = file_path(path, "invalid_key_log_path")?;
        py.detach(|| {
            let log = self.log()?;
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options.open(path).map_err(error::io)?;
            log.write_pending(&mut file).map_err(error::io)
        })
    }
}
