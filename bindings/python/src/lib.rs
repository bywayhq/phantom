//! Native Python adapter using the public asynchronous client.

use pyo3::prelude::*;

mod client;
mod client_certificate;
mod configuration;
mod connect_udp_route;
mod cookie_limits;
mod diagnostics;
mod dns;
mod environment_proxy;
mod error;
mod event_source;
mod header_hook;
mod http1_write;
mod lifecycle;
mod link;
mod network;
mod pool;
mod prepared_body;
mod profile;
mod proxy_route;
mod raw_request;
mod request_fields;
mod resolver;
mod response;
mod runtime;
mod session;
mod streaming_multipart;
mod tcp_connector;
mod transfer;
mod transport_diagnostics;
mod upload;
mod websocket;

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    runtime::register_shutdown(module.py())?;
    module.add_class::<client::NativeClient>()?;
    module.add_class::<tcp_connector::NativeTcpConnector>()?;
    module.add_class::<tcp_connector::NativeTcpOperation>()?;
    module.add_class::<client_certificate::NativeClientCertificate>()?;
    module.add_class::<diagnostics::NativeRequestDiagnostics>()?;
    module.add_class::<transport_diagnostics::NativeTlsKeyLog>()?;
    module.add_class::<client::AttemptBudget>()?;
    module.add_class::<transfer::NativeTransferControl>()?;
    module.add_class::<client::NativeCookies>()?;
    module.add_class::<response::NativeResponse>()?;
    module.add_class::<response::NativeTextStream>()?;
    module.add_class::<response::NativeEventStream>()?;
    module.add_class::<event_source::NativeEventSource>()?;
    module.add_class::<websocket::NativeWebSocket>()?;
    module.add_class::<upload::NativeUpload>()?;
    module.add_class::<header_hook::NativeHeaderHooks>()?;
    module.add_class::<resolver::NativeDnsAnswer>()?;
    module.add_class::<resolver::NativeDnsResolver>()?;
    module.add_class::<resolver::NativeDnsFailure>()?;
    module.add_class::<streaming_multipart::NativeStreamingMultipart>()?;
    module.add_class::<profile::NativeProfile>()?;
    module.add_class::<profile::NativeRequestTemplate>()?;
    module.add_class::<proxy_route::NativeRoute>()?;
    module.add_class::<environment_proxy::NativeEnvironmentProxies>()?;
    module.add_function(wrap_pyfunction!(
        connect_udp_route::connect_udp_route,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(profile::parse_profile_bundle, module)?)?;
    module.add_function(wrap_pyfunction!(link::parse_response_links, module)?)?;
    module.add_class::<prepared_body::NativePreparedBody>()?;
    module.add(
        "NativeProfileError",
        module.py().get_type::<profile::NativeProfileError>(),
    )?;
    module.add("NativeError", module.py().get_type::<error::NativeError>())?;
    module.add(
        "NativeEnvironmentProxyError",
        module
            .py()
            .get_type::<environment_proxy::NativeEnvironmentProxyError>(),
    )?;
    module.add(
        "NativeLinkParseError",
        module.py().get_type::<link::NativeLinkParseError>(),
    )?;
    Ok(())
}
