//! Converts a bounded Python offer into the core WebSocket compression policy.

use phantom::{PerMessageDeflate, PerMessageDeflateOfferParameter as Parameter};
use pyo3::{
    prelude::*,
    types::{PyBool, PyInt, PyString, PyTuple},
};

use super::websocket_error;
use crate::error;

pub(super) fn policy(
    default: bool,
    fields: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<PerMessageDeflate>> {
    let Some(fields) = fields else {
        return Ok(default.then(PerMessageDeflate::new));
    };
    if default {
        return Err(invalid());
    }
    let fields = fields.cast_exact::<PyTuple>().map_err(|_| invalid())?;
    if fields.len() != 4 {
        return Err(invalid());
    }
    let parameters = fields.get_item(0)?;
    let parameters = parameters.cast_exact::<PyTuple>().map_err(|_| invalid())?;
    if parameters.len() > 4 {
        return Err(invalid());
    }
    let parameters = parameters
        .iter()
        .map(parameter)
        .collect::<PyResult<Vec<_>>>()?;
    let window = byte(&fields.get_item(1)?)?;
    let level = byte(&fields.get_item(2)?)?;
    let compress_empty = fields.get_item(3)?;
    let compress_empty = compress_empty
        .cast_exact::<PyBool>()
        .map_err(|_| invalid())?;
    Ok(Some(
        PerMessageDeflate::new()
            .offer_parameters(parameters)
            .and_then(|policy| policy.client_max_window_bits(window))
            .and_then(|policy| policy.compression_level(level))
            .map_err(websocket_error)?
            .compress_empty_messages(compress_empty.is_true()),
    ))
}

fn parameter(field: Bound<'_, PyAny>) -> PyResult<Parameter> {
    let field = field.cast_exact::<PyTuple>().map_err(|_| invalid())?;
    if field.len() != 2 {
        return Err(invalid());
    }
    let name = field.get_item(0)?;
    let name = name.cast_exact::<PyString>().map_err(|_| invalid())?;
    if name.len()? > "server_no_context_takeover".len() {
        return Err(invalid());
    }
    let value = field.get_item(1)?;
    let value = (!value.is_none()).then(|| byte(&value)).transpose()?;
    match (name.to_str().map_err(|_| invalid())?, value) {
        ("server_no_context_takeover", None) => Ok(Parameter::ServerNoContextTakeover),
        ("client_no_context_takeover", None) => Ok(Parameter::ClientNoContextTakeover),
        ("server_max_window_bits", Some(bits)) => Ok(Parameter::ServerMaxWindowBits(bits)),
        ("client_max_window_bits", bits) => Ok(Parameter::ClientMaxWindowBits(bits)),
        _ => Err(invalid()),
    }
}

fn byte(value: &Bound<'_, PyAny>) -> PyResult<u8> {
    value
        .cast_exact::<PyInt>()
        .map_err(|_| invalid())?
        .extract()
        .map_err(|_| invalid())
}

fn invalid() -> PyErr {
    error::input("invalid_websocket_compression")
}
