//! Own one validated CONNECT-UDP route and its connection pools.

use std::num::NonZeroUsize;

use phantom::{ConnectUdpProxy, ConnectUdpProxyConfigError, ConnectUdpProxyConfigErrorKind, Route};
use pyo3::{
    prelude::*,
    types::{PyInt, PyList, PyString, PyTuple},
};

use crate::{
    error,
    proxy_route::{NativeRoute, bounded_text},
    request_fields,
};

fn config_error(error: ConnectUdpProxyConfigError) -> PyErr {
    use ConnectUdpProxyConfigErrorKind as Kind;

    error::input(match error.kind() {
        Kind::InvalidTemplate => "connect_udp_invalid_template",
        Kind::UnsupportedScheme => "connect_udp_unsupported_scheme",
        Kind::InvalidAuthority => "connect_udp_invalid_authority",
        Kind::Fragment => "connect_udp_fragment",
        Kind::UnsupportedExpression => "connect_udp_unsupported_expression",
        Kind::UnknownVariable => "connect_udp_unknown_variable",
        Kind::MissingVariable => "connect_udp_missing_variable",
        Kind::InvalidCredentials => "connect_udp_invalid_credentials",
        Kind::InvalidLimits => "connect_udp_invalid_limits",
        _ => "connect_udp_invalid_config",
    })
}

fn text<'a>(value: &'a Bound<'_, PyAny>, maximum: usize, kind: &'static str) -> PyResult<&'a str> {
    let value = value
        .cast_exact::<PyString>()
        .map_err(|_| error::input(kind))?;
    bounded_text(value, maximum, kind)
}

fn positive_limit(value: &Bound<'_, PyAny>) -> PyResult<NonZeroUsize> {
    let value = value
        .cast_exact::<PyInt>()
        .map_err(|_| error::input("connect_udp_invalid_limits"))?;
    value
        .extract::<usize>()
        .ok()
        .and_then(NonZeroUsize::new)
        .ok_or_else(|| error::input("connect_udp_invalid_limits"))
}

#[pyfunction]
#[pyo3(signature = (template, transport, username, password, headers, tunnel_limits))]
pub(super) fn connect_udp_route(
    template: &Bound<'_, PyAny>,
    transport: &Bound<'_, PyAny>,
    username: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    headers: &Bound<'_, PyList>,
    tunnel_limits: Option<&Bound<'_, PyAny>>,
) -> PyResult<NativeRoute> {
    let template = text(template, 65536, "connect_udp_invalid_template")?;
    let transport = text(transport, 2, "connect_udp_invalid_transport")?;
    let credentials = match (username, password) {
        (Some(username), Some(password)) => {
            let username = text(username, 32768, "connect_udp_invalid_credentials")?;
            let password = text(
                password,
                32768 - username.len(),
                "connect_udp_invalid_credentials",
            )?;
            Some((username, password))
        }
        (None, None) => None,
        _ => return Err(error::input("connect_udp_invalid_credentials")),
    };
    let limits = if let Some(value) = tunnel_limits {
        let pair = value
            .cast_exact::<PyTuple>()
            .map_err(|_| error::input("connect_udp_invalid_limits"))?;
        if pair.len() != 2 {
            return Err(error::input("connect_udp_invalid_limits"));
        }
        Some((
            positive_limit(&pair.get_item(0)?)?,
            positive_limit(&pair.get_item(1)?)?,
        ))
    } else {
        None
    };
    let mut proxy = ConnectUdpProxy::new(template).map_err(config_error)?;
    proxy = match transport {
        "h1" => proxy.with_http1_transport(),
        "h2" => proxy.with_http2_transport(),
        "h3" => proxy,
        _ => return Err(error::input("connect_udp_invalid_transport")),
    };
    if let Some((username, password)) = credentials {
        proxy = proxy
            .with_basic_auth(username, password)
            .map_err(config_error)?;
    }
    let (headers, _) = request_fields::headers(headers, None)?;
    for header in headers {
        proxy = proxy.header(header);
    }
    if let Some((active, pending)) = limits {
        proxy = proxy
            .with_tunnel_limits(active, pending)
            .map_err(config_error)?;
    }
    Ok(NativeRoute {
        inner: Route::connect_udp(proxy),
    })
}
