use std::num::NonZeroUsize;

use phantom::CookieLimits;
use pyo3::{prelude::*, types::PyInt};

use crate::error;

#[derive(FromPyObject)]
struct Fields<'py> {
    max_cookie_bytes: Bound<'py, PyAny>,
    max_cookies_per_domain: Bound<'py, PyAny>,
    max_cookies: Bound<'py, PyAny>,
}

pub(super) fn parse(value: Option<&Bound<'_, PyAny>>) -> PyResult<Option<CookieLimits>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let fields = value
        .extract::<Fields<'_>>()
        .map_err(|_| error::input("invalid_cookie_limits"))?;
    Ok(Some(CookieLimits::new(
        limit(&fields.max_cookie_bytes, "invalid_max_cookie_bytes")?,
        limit(
            &fields.max_cookies_per_domain,
            "invalid_max_cookies_per_domain",
        )?,
        limit(&fields.max_cookies, "invalid_max_cookies")?,
    )))
}

fn limit(value: &Bound<'_, PyAny>, kind: &'static str) -> PyResult<NonZeroUsize> {
    value
        .cast_exact::<PyInt>()
        .ok()
        .and_then(|number| number.extract::<usize>().ok())
        .and_then(NonZeroUsize::new)
        .ok_or_else(|| error::input(kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_limits_are_optional_and_all_values_keep_their_native_range() -> PyResult<()> {
        assert!(parse(None)?.is_none());
        Python::initialize();
        let limits = Python::attach(|py| {
            let settings = py.import("types")?.getattr("SimpleNamespace")?;
            let fields = pyo3::types::PyDict::new(py);
            fields.set_item("max_cookie_bytes", 7)?;
            fields.set_item("max_cookies_per_domain", 11)?;
            fields.set_item("max_cookies", usize::MAX)?;
            let source = settings.call((), Some(&fields))?;
            parse(Some(&source))
        })?
        .ok_or_else(|| error::input("expected_cookie_limits"))?;
        assert_eq!(limits.max_cookie_bytes().get(), 7);
        assert_eq!(limits.max_cookies_per_domain().get(), 11);
        assert_eq!(limits.max_cookies().get(), usize::MAX);
        Ok(())
    }
}
