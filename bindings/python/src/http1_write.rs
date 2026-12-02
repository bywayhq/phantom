//! Decode the explicit HTTP/1 write strategy.

use phantom::Http1WriteStrategy;
use pyo3::{prelude::*, types::PyString};

use crate::error;

pub(super) fn parse(value: &Bound<'_, PyAny>) -> PyResult<Http1WriteStrategy> {
    let invalid = || error::input("invalid_http1_write_strategy");
    let token = value.cast_exact::<PyString>().map_err(|_| invalid())?;
    if token.len()? > "automatic".len() {
        return Err(invalid());
    }
    match token.to_str().map_err(|_| invalid())? {
        "automatic" => Ok(Http1WriteStrategy::Automatic),
        "queued" => Ok(Http1WriteStrategy::Queued),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_tokens_select_the_corresponding_core_strategy() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            for (token, strategy) in [
                ("automatic", Http1WriteStrategy::Automatic),
                ("queued", Http1WriteStrategy::Queued),
            ] {
                let value = PyString::new(py, token);
                assert_eq!(parse(value.as_any())?, strategy);
            }
            Ok(())
        })
    }
}
