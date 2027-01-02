//! Reusable native proxy routes.

use phantom::{HttpProxy, Route, Socks4Proxy, Socks5Proxy};
use pyo3::{
    prelude::*,
    types::{PyList, PyString},
};

use crate::{error, request_fields};

const MAX_PROXY_URL_BYTES: usize = 65536;
const MAX_CREDENTIAL_BYTES: usize = 32 * 1024;

#[pyclass(frozen)]
pub(super) struct NativeRoute {
    pub(super) inner: Route,
}

#[pymethods]
impl NativeRoute {
    #[staticmethod]
    fn direct() -> Self {
        Self {
            inner: Route::direct(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (url, transport, auth, username, password, connect_headers, speculative_tls))]
    fn http<'py>(
        url: &Bound<'py, PyString>,
        transport: &str,
        auth: &str,
        username: Option<&Bound<'py, PyString>>,
        password: Option<&Bound<'py, PyString>>,
        connect_headers: Option<&Bound<'py, PyList>>,
        speculative_tls: bool,
    ) -> PyResult<Self> {
        let url = bounded_text(url, MAX_PROXY_URL_BYTES, "invalid_http_proxy")?;
        if crate::configuration::url_has_userinfo(url) {
            return Err(error::input("invalid_http_proxy"));
        }
        let mut proxy = HttpProxy::new(url).map_err(|_| error::input("invalid_http_proxy"))?;
        match transport {
            "h1" => {}
            "h2" => {
                proxy = proxy
                    .with_http2_transport()
                    .map_err(|_| error::input("invalid_http_proxy_transport"))?;
            }
            _ => return Err(error::input("invalid_http_proxy_transport")),
        }
        if !matches!(auth, "basic" | "digest") {
            return Err(error::input("invalid_http_proxy_auth"));
        }
        if speculative_tls && (transport != "h1" || auth == "digest") {
            return Err(error::input("invalid_speculative_proxy_tls"));
        }
        if let Some(headers) = connect_headers {
            proxy = proxy.headers(request_fields::headers(headers, None)?.0);
        }
        match (username, password) {
            (None, None) if auth == "basic" => {}
            (Some(username), Some(password)) => {
                let invalid = "invalid_proxy_credentials";
                let username = bounded_text(username, MAX_CREDENTIAL_BYTES, invalid)?;
                let password = bounded_text(password, MAX_CREDENTIAL_BYTES, invalid)?;
                proxy = if auth == "digest" {
                    proxy.with_digest_auth(username, password)
                } else {
                    proxy.with_basic_auth(username, password)
                }
                .map_err(|_| error::input(invalid))?;
            }
            _ => return Err(error::input("proxy_credentials_pair")),
        }
        Ok(Self {
            inner: Route::http_proxy(proxy.with_speculative_tls(speculative_tls)),
        })
    }

    #[staticmethod]
    #[pyo3(signature = (url, user_id=None))]
    fn socks4(url: &Bound<'_, PyAny>, user_id: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let url = socks_text(url, MAX_PROXY_URL_BYTES, "invalid_socks4_proxy")?;
        let mut proxy = Socks4Proxy::new(url).map_err(|_| error::input("invalid_socks4_proxy"))?;
        if let Some(user_id) = user_id {
            let invalid = "invalid_socks4_user_id";
            let user_id = socks_text(user_id, usize::from(u8::MAX), invalid)?;
            proxy = proxy
                .with_user_id(user_id)
                .map_err(|_| error::input(invalid))?;
        }
        Ok(Self {
            inner: Route::socks4(proxy),
        })
    }

    #[staticmethod]
    #[pyo3(signature = (url, username=None, password=None))]
    fn socks5(
        url: &Bound<'_, PyAny>,
        username: Option<&Bound<'_, PyAny>>,
        password: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let url = socks_text(url, MAX_PROXY_URL_BYTES, "invalid_socks5_proxy")?;
        if crate::configuration::url_has_userinfo(url) {
            return Err(error::input("invalid_socks5_proxy"));
        }
        let mut proxy = Socks5Proxy::new(url).map_err(|_| error::input("invalid_socks5_proxy"))?;
        match (username, password) {
            (None, None) => {}
            (Some(username), Some(password)) => {
                let invalid = "invalid_proxy_credentials";
                let limit = usize::from(u8::MAX);
                let username = socks_text(username, limit, invalid)?;
                let password = socks_text(password, limit, invalid)?;
                proxy = proxy
                    .with_username_password(username, password)
                    .map_err(|_| error::input(invalid))?;
            }
            _ => return Err(error::input("proxy_credentials_pair")),
        }
        Ok(Self {
            inner: Route::socks5(proxy),
        })
    }
}

fn socks_text<'a>(
    value: &'a Bound<'_, PyAny>,
    maximum: usize,
    failure: &'static str,
) -> PyResult<&'a str> {
    let value = value
        .cast_exact::<PyString>()
        .map_err(|_| error::input(failure))?;
    bounded_text(value, maximum, failure)
}

pub(super) fn bounded_text<'a>(
    text: &'a Bound<'_, PyString>,
    maximum: usize,
    failure: &'static str,
) -> PyResult<&'a str> {
    if text.len()? > maximum {
        return Err(error::input(failure));
    }
    let value = text.to_str().map_err(|_| error::input(failure))?;
    if value.len() > maximum {
        return Err(error::input(failure));
    }
    Ok(value)
}
