use super::*;

#[test]
fn environment_proxy_validates_only_selected_snapshot_values() {
    let ignored = b"REQUEST_METHOD=\0HTTP_PROXY=\xff\0";
    assert!(parse_proxy_environment(ignored).is_ok());
    let selected = b"https_proxy=\xff\0HTTPS_PROXY=http://127.0.0.1:8080\0";
    assert_eq!(
        parse_proxy_environment(selected)
            .err()
            .map(|error| error.kind),
        Some("invalid_environment_proxy")
    );
}

const CONNECT_UDP_TEMPLATE: &str =
    "https://proxy.example:8443/.well-known/masque/udp/{target_host}/{target_port}/";

#[test]
fn cold_client_rejects_an_incompatible_or_unknown_connect_strategy() -> Result<(), serde_json::Error>
{
    use serde_json::json;

    for (extra, kind) in [
        (json!({}), "invalid_connect_strategy"),
        (json!({"proxy": ""}), "invalid_connect_strategy"),
        (
            json!({"proxy": "socks5://proxy.example"}),
            "invalid_connect_strategy",
        ),
        (
            json!({"proxy": "https://proxy.example", "proxy_protocol": "h2"}),
            "invalid_connect_strategy",
        ),
        (
            json!({"proxy": "http://proxy.example", "proxy_digest_credentials": {
                "username": "user", "password": "pass"
            }}),
            "invalid_connect_strategy",
        ),
        (
            json!({"connect_udp": {"template": CONNECT_UDP_TEMPLATE}}),
            "conflicting_proxy_route",
        ),
        (
            json!({"connect_udp": {"template": CONNECT_UDP_TEMPLATE}, "connect_strategy": "unknown"}),
            "conflicting_proxy_route",
        ),
        (
            json!({"proxy": "http://proxy.example", "connect_strategy": "sequential"}),
            "invalid_connect_strategy",
        ),
    ] {
        let mut config = json!({
            "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
            "protocol": "h1", "cookies": false, "connect_strategy": "speculative_tls",
        });
        for (key, value) in extra.as_object().into_iter().flatten() {
            config[key] = value.clone();
        }
        let error = NativeClient::new(serde_json::from_value(config)?).err();
        assert_eq!(error.map(|error| error.kind), Some(kind));
    }
    Ok(())
}

#[test]
fn cold_digest_credentials_require_an_explicit_ordinary_proxy() -> Result<(), serde_json::Error> {
    use serde_json::json;

    for (proxy, extra, kind) in [
        (None, json!({}), "invalid_proxy_credentials"),
        (Some(""), json!({}), "invalid_proxy_credentials"),
        (
            Some("socks5://proxy.example"),
            json!({}),
            "invalid_proxy_credentials",
        ),
        (Some("https://"), json!({}), "invalid_http_proxy"),
        (
            Some("https://proxy.example"),
            json!({"proxy_credentials": {"username": "user", "password": "pass"}}),
            "invalid_proxy_credentials",
        ),
        (
            None,
            json!({"connect_udp": {"template": CONNECT_UDP_TEMPLATE}}),
            "conflicting_proxy_route",
        ),
    ] {
        let mut command = extra;
        command["profile"] = json!("chrome/154.0.8037.97/windows-11-26200/r1");
        command["protocol"] = json!("h1");
        command["cookies"] = json!(false);
        command["proxy"] = json!(proxy);
        command["proxy_digest_credentials"] = json!({"username": "user", "password": "pass"});
        let config = serde_json::from_value(command)?;
        assert_eq!(
            NativeClient::new(config).err().map(|error| error.kind),
            Some(kind)
        );
    }
    Ok(())
}

#[test]
fn digest_policy_defaults_to_sha2_and_is_part_of_the_route_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let proxy = "https://proxy.example:8443";
    let digest_route = |digest| -> Result<Route, Box<dyn std::error::Error>> {
        configured_route(
            Some(proxy),
            Some("h2"),
            None,
            Some(digest),
            None,
            HttpProxyOptions::default(),
        )
        .map_err(|error| error.kind.into())
    };
    let default = digest_route(serde_json::from_str(
        r#"{"username":"user","password":"pass"}"#,
    )?)?;
    let sha2 = HttpDigestCredentials::new("user", "pass")?;
    assert_eq!(sha2.policy(), DigestPolicy::Sha2Only);
    let expected_proxy = phantom::HttpProxy::new(proxy)?.with_http2_transport()?;
    assert_eq!(
        default,
        Route::http_proxy(expected_proxy.with_digest_credentials(sha2))
    );
    let legacy = digest_route(serde_json::from_str(
        r#"{"username":"user","password":"pass","allow_legacy_md5":true}"#,
    )?)?;
    assert_ne!(legacy, default);
    let invalid: ProxyDigestCredentials =
        serde_json::from_str(r#"{"username":"bad:user","password":"pass"}"#)?;
    assert_eq!(
        configured_route(
            Some(proxy),
            Some("h2"),
            None,
            Some(invalid),
            None,
            HttpProxyOptions::default(),
        )
        .err()
        .map(|error| error.kind),
        Some("invalid_proxy_credentials"),
    );
    Ok(())
}

#[test]
fn cold_connect_udp_rejects_conflicting_routes_and_invalid_options() -> Result<(), serde_json::Error>
{
    use serde_json::json;

    for (connect_udp, ordinary, expected) in [
        (json!({}), json!({}), "invalid_connect_udp_proxy"),
        (
            json!({"template": "https://proxy.example/no-variables"}),
            json!({}),
            "invalid_connect_udp_proxy",
        ),
        (
            json!({"template": CONNECT_UDP_TEMPLATE, "transport": "h4"}),
            json!({}),
            "invalid_connect_udp_transport",
        ),
        (
            json!({"template": CONNECT_UDP_TEMPLATE, "credentials": {"username": "bad:user", "password": "secret"}}),
            json!({}),
            "invalid_proxy_credentials",
        ),
        (
            json!({"template": CONNECT_UDP_TEMPLATE}),
            json!({"proxy": "https://ordinary.example"}),
            "conflicting_proxy_route",
        ),
        (
            json!({"template": CONNECT_UDP_TEMPLATE}),
            json!({"proxy_protocol": "h2"}),
            "conflicting_proxy_route",
        ),
        (
            json!({"template": CONNECT_UDP_TEMPLATE}),
            json!({"proxy_credentials": {"username": "user", "password": "secret"}}),
            "conflicting_proxy_route",
        ),
    ] {
        let mut command = ordinary;
        command["profile"] = json!("chrome/154.0.8037.97/windows-11-26200/r1");
        command["protocol"] = json!("h3");
        command["cookies"] = json!(false);
        command["connect_udp"] = connect_udp;
        let config = serde_json::from_value(command)?;
        assert_eq!(
            NativeClient::new(config).err().map(|error| error.kind),
            Some(expected)
        );
    }
    Ok(())
}

#[tokio::test]
async fn cloned_native_client_keeps_the_configured_connect_udp_route()
-> Result<(), Box<dyn std::error::Error>> {
    let client = |transport: &str| -> Result<NativeClient, Box<dyn std::error::Error>> {
        let config = serde_json::from_value(serde_json::json!({
            "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
            "protocol": "h3",
            "cookies": false,
            "connect_udp": {"template": CONNECT_UDP_TEMPLATE, "transport": transport},
        }))?;
        NativeClient::new(config).map_err(|error| error.kind.into())
    };
    let source = client("h3")?;
    let clone = source.clone();
    let key = [11; 32];
    let snapshot = source.client.export_session(&key)?;
    let _ = clone.client.restore_session(&snapshot, &key, &[])?;
    let wrong_transport = client("h2")?;
    assert_eq!(
        wrong_transport
            .client
            .restore_session(&snapshot, &key, &[])
            .err()
            .map(|error| error.kind()),
        Some(phantom::SessionSnapshotErrorKind::Incompatible),
    );
    Ok(())
}

#[test]
fn proxy_protocol_selects_a_distinct_https_route_and_preserves_errors() -> Result<(), Failure> {
    let uri = Some("https://proxy.example:8443");
    let credentials = || {
        Some(RouteCredentials::Basic(ProxyCredentials::new(
            "user".into(),
            "pass".into(),
        )))
    };
    let default = route(
        uri,
        credentials(),
        ProxyProtocol::parse(None)?,
        HttpProxyOptions::default(),
    )?;
    assert_eq!(
        default,
        route(
            uri,
            credentials(),
            ProxyProtocol::parse(Some(""))?,
            HttpProxyOptions::default(),
        )?
    );
    let h2 = ProxyProtocol::parse(Some("h2"))?;
    let selected = route(uri, credentials(), h2, HttpProxyOptions::default())?;
    assert_ne!(selected, default);
    assert!(format!("{selected:?}").contains("proxy_protocol: \"h2\""));
    assert_eq!(
        ProxyProtocol::parse(Some("h1"))
            .err()
            .map(|error| error.kind),
        Some("invalid_proxy_protocol")
    );
    for (uri, kind) in [
        (None, "invalid_proxy_protocol"),
        (Some(""), "invalid_proxy_protocol"),
        (Some("http://proxy.example"), "invalid_proxy_protocol"),
        (
            Some("socks5://proxy.example:1080"),
            "invalid_proxy_protocol",
        ),
        (Some("https://"), "invalid_http_proxy"),
        (Some("https://proxy.example/path"), "invalid_http_proxy"),
    ] {
        assert_eq!(
            route(uri, None, h2, HttpProxyOptions::default())
                .err()
                .map(|error| error.kind),
            Some(kind)
        );
    }
    assert_eq!(
        route(
            uri,
            Some(RouteCredentials::Basic(ProxyCredentials::new(
                "bad:user".into(),
                "secret".into()
            ))),
            h2,
            HttpProxyOptions::default(),
        )
        .err()
        .map(|error| error.kind),
        Some("invalid_proxy_credentials")
    );
    Ok(())
}

#[test]
fn cold_client_rejects_invalid_proxy_protocol() -> Result<(), serde_json::Error> {
    for (proxy, protocol) in [(None, "h2"), (Some("https://proxy.example"), "unknown")] {
        let config = serde_json::from_value(serde_json::json!({
            "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
            "protocol": "h1",
            "cookies": false,
            "proxy": proxy,
            "proxy_protocol": protocol,
        }))?;
        assert_eq!(
            NativeClient::new(config).err().map(|error| error.kind),
            Some("invalid_proxy_protocol")
        );
    }
    Ok(())
}

#[test]
fn native_pin_policies_reject_empty_and_oversized_supplied_sets() -> Result<(), serde_json::Error> {
    for (field, kind) in [
        ("server_spki_pins", "invalid_server_spki_pins"),
        ("proxy_server_spki_pins", "invalid_proxy_server_spki_pins"),
    ] {
        for count in [0, 33] {
            let mut value = serde_json::json!({
                "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
                "protocol": "h1",
                "cookies": false,
            });
            value[field] = serde_json::json!(vec![[0_u8; 32]; count]);
            let config: Config = serde_json::from_value(value)?;
            assert_eq!(
                NativeClient::new(config).err().map(|error| error.kind),
                Some(kind)
            );
        }
        for length in [31, 33] {
            let mut value = serde_json::json!({
                "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
                "protocol": "h1",
                "cookies": false,
            });
            value[field] = serde_json::json!([vec![0_u8; length]]);
            assert!(serde_json::from_value::<Config>(value).is_err());
        }
    }
    Ok(())
}

#[test]
fn sharing_flags_match_core_and_reject_unknown_fields() -> Result<(), serde_json::Error> {
    assert_eq!(
        serde_json::from_str::<SessionSharing>("{}")?.core(),
        phantom::SessionSharing::none()
    );
    let sharing = serde_json::from_str::<SessionSharing>(
        r#"{"cookies":true,"dns":true,"client_hints":true,"discovery":true,"tickets":true}"#,
    )?;
    assert_eq!(
        sharing.core(),
        phantom::SessionSharing::none()
            .cookies(true)
            .dns(true)
            .client_hints(true)
            .discovery(true)
            .tickets(true)
    );
    assert!(serde_json::from_str::<SessionSharing>(r#"{"extra":false}"#).is_err());
    Ok(())
}
