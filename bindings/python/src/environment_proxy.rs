//! Explicit proxy snapshots backed by the shared environment parser.

use std::sync::LazyLock;

use phantom::{EnvironmentProxies, EnvironmentProxyError, EnvironmentProxyErrorKind};
use pyo3::{
    create_exception,
    exceptions::{PyException, PyTypeError},
    prelude::*,
    types::PyString,
};

const MAX_VARIABLE_BYTES: usize = 32 * 1024;
const VARIABLES: [&str; 9] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
    "REQUEST_METHOD",
];
static OVERSIZE_VALUE: LazyLock<String> = LazyLock::new(|| "x".repeat(MAX_VARIABLE_BYTES + 1));

create_exception!(_native, NativeEnvironmentProxyError, PyException);

#[pyclass(frozen)]
pub(super) struct NativeEnvironmentProxies {
    pub(super) inner: EnvironmentProxies,
}

#[pymethods]
impl NativeEnvironmentProxies {
    #[staticmethod]
    fn from_env(py: Python<'_>) -> PyResult<Self> {
        let inner = py
            .detach(EnvironmentProxies::from_env)
            .map_err(|error| proxy_error(&error, false))?;
        Ok(Self { inner })
    }

    #[staticmethod]
    fn from_values(values: &Bound<'_, PyAny>) -> PyResult<Self> {
        let inputs = known_values(values)?;
        let mut invalid_unicode = [false; VARIABLES.len()];
        let mut parsed = Vec::with_capacity(VARIABLES.len());
        for (index, (name, value)) in VARIABLES.iter().zip(inputs.iter()).enumerate() {
            let Some(value) = value else { continue };
            // Invalid input can be shadowed. Supply bounded invalid values so
            // the core still decides which variable to validate.
            let value = if *name == "REQUEST_METHOD" {
                ""
            } else if value.len()? > MAX_VARIABLE_BYTES {
                OVERSIZE_VALUE.as_str()
            } else {
                match value.to_str() {
                    Ok(value) if value.len() <= MAX_VARIABLE_BYTES => value,
                    Ok(_) => OVERSIZE_VALUE.as_str(),
                    Err(_) => {
                        invalid_unicode[index] = true;
                        "\0"
                    }
                }
            };
            parsed.push((*name, value));
        }
        let inner = values
            .py()
            .detach(|| EnvironmentProxies::from_values(parsed))
            .map_err(|error| {
                let non_unicode = VARIABLES
                    .iter()
                    .zip(invalid_unicode)
                    .any(|(name, invalid)| invalid && *name == error.variable());
                proxy_error(&error, non_unicode)
            })?;
        Ok(Self { inner })
    }
}

fn known_values<'py>(
    values: &Bound<'py, PyAny>,
) -> PyResult<[Option<Bound<'py, PyString>>; VARIABLES.len()]> {
    let mut selected = [const { None }; VARIABLES.len()];
    for key in values.try_iter()? {
        let key = key?;
        let key = key
            .cast::<PyString>()
            .map_err(|_| PyTypeError::new_err("environment variable names must be str"))?;
        if key.len()? > "REQUEST_METHOD".len() {
            continue;
        }
        let Ok(name) = key.to_str() else { continue };
        let Some(index) = VARIABLES.iter().position(|variable| *variable == name) else {
            continue;
        };
        let input = values.get_item(key)?;
        let value = input
            .cast::<PyString>()
            .map_err(|_| PyTypeError::new_err("environment proxy values must be str"))?;
        selected[index] = Some(value.clone());
    }
    Ok(selected)
}

fn proxy_error(error: &EnvironmentProxyError, non_unicode: bool) -> PyErr {
    let kind = if non_unicode {
        "non_unicode_value"
    } else {
        match error.kind() {
            EnvironmentProxyErrorKind::NonUnicodeValue => "non_unicode_value",
            EnvironmentProxyErrorKind::TooLarge => "too_large",
            EnvironmentProxyErrorKind::InvalidProxy => "invalid_proxy",
            EnvironmentProxyErrorKind::UnsupportedProxyScheme => "unsupported_proxy_scheme",
            EnvironmentProxyErrorKind::InvalidCredentials => "invalid_credentials",
            EnvironmentProxyErrorKind::InvalidBypassRule => "invalid_bypass_rule",
            _ => "unknown",
        }
    };
    NativeEnvironmentProxyError::new_err((kind, error.variable()))
}
