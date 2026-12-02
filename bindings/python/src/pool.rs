//! Explicit pool overrides owned before client construction.

use std::{num::NonZeroUsize, time::Duration};

use phantom::ClientBuilder;
use pyo3::{
    exceptions::PyKeyError,
    prelude::*,
    types::{PyFloat, PyInt},
};

use crate::error;

struct CountField {
    name: &'static str,
    apply: fn(ClientBuilder, NonZeroUsize) -> ClientBuilder,
}

macro_rules! count_fields {
    ($($field:ident),+ $(,)?) => {
        &[$(CountField { name: stringify!($field), apply: ClientBuilder::$field }),+]
    };
}

const REQUIRED_COUNTS: &[CountField] = count_fields![
    max_retained_http1_connections,
    max_concurrent_http1_requests_per_origin,
    max_pending_http1_requests_per_origin,
    max_retained_http2_connections,
    max_concurrent_http2_requests_per_origin,
    max_pending_http2_requests_per_origin,
    max_http2_connections_per_origin,
    max_retained_http3_connections,
    max_concurrent_http3_requests_per_origin,
    max_pending_http3_requests_per_origin,
    max_http3_connections_per_origin,
];
const OPTIONAL_COUNTS: &[CountField] = count_fields![
    max_http2_proxy_connections_per_route,
    max_client_hint_origins
];

#[derive(Default)]
pub(super) struct Pool {
    counts: Vec<(&'static CountField, NonZeroUsize)>,
    setup_wait: Option<Duration>,
}

pub(super) fn parse(value: Option<&Bound<'_, PyAny>>) -> PyResult<Pool> {
    let Some(value) = value else {
        return Ok(Pool::default());
    };
    let mut pool = Pool::default();
    for (fields, required) in [(REQUIRED_COUNTS, true), (OPTIONAL_COUNTS, false)] {
        for field in fields {
            let setting = match value.getattr_opt(field.name) {
                Ok(Some(setting)) => setting,
                Ok(None) if !required => continue,
                // Legacy private objects may implement attribute lookup with a dict.
                Err(error) if !required && error.is_instance_of::<PyKeyError>(value.py()) => {
                    continue;
                }
                _ => return Err(error::input("invalid_pool")),
            };
            if setting.is_none() {
                continue;
            }
            let invalid = || error::input(field.name);
            let count = setting
                .cast_exact::<PyInt>()
                .map_err(|_| invalid())?
                .extract::<usize>()
                .map_err(|_| invalid())?;
            pool.counts
                .push((field, NonZeroUsize::new(count).ok_or_else(invalid)?));
        }
    }
    let value = value
        .getattr("negotiated_setup_wait_limit")
        .map_err(|_| error::input("invalid_pool"))?;
    if !value.is_none() {
        let name = "negotiated_setup_wait_limit";
        if value.cast_exact::<PyInt>().is_err() && value.cast_exact::<PyFloat>().is_err() {
            return Err(error::input(name));
        }
        let seconds = value.extract::<f64>().map_err(|_| error::input(name))?;
        pool.setup_wait =
            Some(Duration::try_from_secs_f64(seconds).map_err(|_| error::input(name))?);
    }
    Ok(pool)
}

impl Pool {
    pub(super) fn apply(self, mut builder: ClientBuilder) -> ClientBuilder {
        for (field, maximum) in self.counts {
            builder = (field.apply)(builder, maximum);
        }
        if let Some(limit) = self.setup_wait {
            builder = builder.negotiated_setup_wait_limit(limit);
        }
        builder
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_counts_and_duration_reject_coercion_and_keep_omission() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let scope = pyo3::types::PyDict::new(py);
            py.run(
                c"from types import SimpleNamespace
def pool(**changes):
    values = dict(max_retained_http1_connections=None,
        max_concurrent_http1_requests_per_origin=None,
        max_pending_http1_requests_per_origin=None,
        max_retained_http2_connections=None,
        max_concurrent_http2_requests_per_origin=None,
        max_pending_http2_requests_per_origin=None,
        max_http2_connections_per_origin=None,
        max_retained_http3_connections=None,
        max_concurrent_http3_requests_per_origin=None,
        max_pending_http3_requests_per_origin=None,
        max_http3_connections_per_origin=None,
        negotiated_setup_wait_limit=None)
    values.update(changes)
    return SimpleNamespace(**values)
class Coerce:
    def __index__(self): raise ValueError('private')
    def __float__(self): raise ValueError('private')
class Subclass(int): pass
class FloatSubclass(float): pass
class Raising:
    @property
    def max_retained_http1_connections(self): raise ValueError('private')
",
                Some(&scope),
                None,
            )?;
            for source in [
                c"pool()",
                c"pool(max_retained_http1_connections=1, negotiated_setup_wait_limit=0)",
                c"pool(max_retained_http1_connections=1, negotiated_setup_wait_limit=0.000000001)",
            ] {
                let value = py.eval(source, Some(&scope), None)?;
                let pool = parse(Some(&value))?;
                if !value.getattr("max_retained_http1_connections")?.is_none() {
                    assert_eq!(
                        pool.counts
                            .first()
                            .map(|(field, count)| (field.name, count.get())),
                        Some(("max_retained_http1_connections", 1))
                    );
                    assert!(pool.setup_wait.is_some());
                } else {
                    assert!(pool.counts.is_empty());
                    assert!(pool.setup_wait.is_none());
                }
            }
            for source in [
                c"object()",
                c"SimpleNamespace()",
                c"Raising()",
                c"pool(max_retained_http1_connections=True)",
                c"pool(max_retained_http1_connections=0)",
                c"pool(max_retained_http1_connections=-1)",
                c"pool(max_retained_http1_connections=1 << 128)",
                c"pool(max_retained_http1_connections=1.0)",
                c"pool(max_retained_http1_connections=Coerce())",
                c"pool(max_retained_http1_connections=Subclass(1))",
                c"pool(negotiated_setup_wait_limit=True)",
                c"pool(negotiated_setup_wait_limit=FloatSubclass(1))",
                c"pool(negotiated_setup_wait_limit=float('nan'))",
                c"pool(negotiated_setup_wait_limit=float('inf'))",
                c"pool(negotiated_setup_wait_limit=-1)",
                c"pool(negotiated_setup_wait_limit=1 << 128)",
                c"pool(negotiated_setup_wait_limit=Coerce())",
            ] {
                let value = py.eval(source, Some(&scope), None)?;
                let failure = parse(Some(&value))
                    .err()
                    .ok_or_else(|| error::input("test_expected_pool_error"))?;
                let args: (String, String, Option<String>, Option<String>) =
                    failure.value(py).getattr("args")?.extract()?;
                assert_eq!(args.0, "input");
                assert!(!args.1.contains("private"));
            }
            Ok(())
        })
    }

    #[test]
    fn named_pool_fields_are_read_once_and_apply_to_their_own_count() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let scope = pyo3::types::PyDict::new(py);
            py.run(
                c"class Settings:
    def __init__(self):
        self.reads = {}
        self.values = dict(max_retained_http1_connections=1,
            max_concurrent_http1_requests_per_origin=2,
            max_pending_http1_requests_per_origin=3,
            max_retained_http2_connections=4,
            max_concurrent_http2_requests_per_origin=5,
            max_pending_http2_requests_per_origin=6,
            max_http2_connections_per_origin=7,
            max_retained_http3_connections=8,
            max_concurrent_http3_requests_per_origin=9,
            max_pending_http3_requests_per_origin=10,
            max_http3_connections_per_origin=11,
            max_http2_proxy_connections_per_route=12,
            max_client_hint_origins=13,
            negotiated_setup_wait_limit=0)
    def __getattr__(self, name):
        self.reads[name] = self.reads.get(name, 0) + 1
        if self.reads[name] != 1: raise ValueError('private')
        return self.values[name]
settings = Settings()
",
                Some(&scope),
                None,
            )?;
            let value = scope
                .get_item("settings")?
                .ok_or_else(|| error::input("test_settings"))?;
            let pool = parse(Some(&value))?;
            assert_eq!(
                pool.counts
                    .iter()
                    .map(|(_, count)| count.get())
                    .collect::<Vec<_>>(),
                (1..=13).collect::<Vec<_>>()
            );
            assert_eq!(pool.setup_wait, Some(Duration::ZERO));
            assert!(
                py.eval(
                    c"settings.reads == dict.fromkeys(settings.values, 1)",
                    Some(&scope),
                    None
                )?
                .is_truthy()?
            );
            py.run(
                c"
del settings.values['max_http2_proxy_connections_per_route']
del settings.values['max_client_hint_origins']
settings.reads.clear()
",
                Some(&scope),
                None,
            )?;
            let legacy = parse(Some(&value))?;
            assert_eq!(legacy.counts.len(), 11);
            assert_eq!(legacy.setup_wait, Some(Duration::ZERO));
            Ok(())
        })
    }
}
