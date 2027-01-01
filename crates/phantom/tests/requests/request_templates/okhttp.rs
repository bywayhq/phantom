//! The `okhttp-5-android` profile against OkHttp's captured request fields.
//!
//! A plain GET through the catalog's browser constructor must carry the fields
//! of the Android 17 captures, in their order and spelling.

use phantom::profile::catalog::profile;

use super::*;

const HTTP1: &str = include_str!(concat!(
    "../../../../../fixtures/http1/okhttp-android/5.5.1/",
    "android-17-emulator/requests.txt"
));
const HTTP2: &str = include_str!(concat!(
    "../../../../../fixtures/http2/okhttp-android/5.5.1/",
    "android-17-emulator/requests.txt"
));

/// Sends one GET with the profile's default context to `url`.
async fn get(identity: &TestIdentity, protocol: HttpProtocol, url: &str) -> TestResult<Client> {
    let profile = profile("okhttp-5-android")?.instantiate_browser()?;
    let client = Client::builder(profile)
        .add_root_certificate_der(identity.root_der.clone())
        .build()?;
    let response = client.get_with_protocol(protocol, url)?.send().await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.into_body().collect().await?;
    Ok(client)
}

#[tokio::test]
async fn okhttp_get_sends_the_captured_http1_fields() -> TestResult<()> {
    // `Host` comes first in the capture; the observer drops it.
    let captured = (1..)
        .map_while(|index| {
            let key = format!("connection_0_request_0_field_{index}=");
            HTTP1.lines().find_map(|line| line.strip_prefix(&key))
        })
        .map(|field| {
            let (name, value) = field.split_once(": ").ok_or("malformed field")?;
            Ok((name.to_owned(), value.to_owned()))
        })
        .collect::<TestResult<Vec<_>>>()?;

    assert_eq!(captured.len(), 3);
    let identity = TestIdentity::generate()?;
    let (url, server) = serve_http1(&identity).await?;
    let client = get(&identity, HttpProtocol::Http1, &url).await?;
    let observed = server.await??;
    drop(client);
    assert_eq!(observed.fields, captured);
    Ok(())
}

#[tokio::test]
async fn okhttp_get_sends_the_captured_http2_fields_without_priority() -> TestResult<()> {
    let captured = (4..)
        .map_while(|index| {
            let key = format!("connection_0_stream_3_field_{index}=");
            HTTP2.lines().find_map(|line| line.strip_prefix(&key))
        })
        .map(|field| {
            let (field, _) = field.rsplit_once(" [").ok_or("malformed field")?;
            let (name, value) = field.split_once(": ").ok_or("malformed field")?;
            Ok((name.to_owned(), value.to_owned()))
        })
        .collect::<TestResult<Vec<_>>>()?;

    assert_eq!(captured.len(), 2);
    let identity = TestIdentity::generate()?;
    let (client_done, wait_for_client) = oneshot::channel();
    let (url, server) = serve_http2(&identity, wait_for_client).await?;
    let client = get(&identity, HttpProtocol::Http2, &url).await?;
    let _ = client_done.send(());
    let observed = server.await??;
    drop(client);
    assert_eq!(observed.fields, captured);
    assert_eq!(observed.priority, None);
    Ok(())
}
