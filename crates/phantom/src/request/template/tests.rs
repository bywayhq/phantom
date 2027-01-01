use phantom_net::request::RequestHeader;
use phantom_profile::{
    RequestField, RequestTemplate,
    browser::{chrome, edge, firefox},
};

use super::{PreparedRequestTemplate, ProtocolScope, check, expand};
use crate::{HttpProtocol, RequestErrorKind};

fn debug_canary_template() -> Result<(RequestTemplate, String), Box<dyn std::error::Error>> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let canary = format!("header-canary-{}-{nonce}", std::process::id());
    let mut template = firefox::v157_windows_navigation_template();
    let fields = vec![
        RequestField::literal("accept-encoding", canary.clone()),
        RequestField::literal("x-private", canary.clone()),
    ];
    template.http1_fields = fields.clone();
    template.http2_fields = fields;
    template.http3_fields = None;
    Ok((template, canary))
}

#[test]
fn direct_defaults_keep_protocol_and_trust_separate() -> Result<(), Box<dyn std::error::Error>> {
    let template = PreparedRequestTemplate::new(chrome::v154_windows_navigation_template())?;
    let hints = chrome::v154_windows_client_hints();
    for protocol in [
        HttpProtocol::Http1,
        HttpProtocol::Http2,
        HttpProtocol::Http3,
    ] {
        for trustworthy in [false, true] {
            let expected = template
                .fields_for(protocol)
                .map(|fields| expand(fields, &[], Some(&hints), trustworthy));
            let mut headers = template.direct_defaults(protocol, trustworthy);
            assert_eq!(headers, expected);
            if let Some(fields) = &mut headers {
                fields.push(RequestHeader::new("cookie", "private"));
            }
            assert_eq!(template.direct_defaults(protocol, trustworthy), expected);
        }
    }
    Ok(())
}

#[test]
fn prepared_template_debug_redacts_values_and_keeps_structure()
-> Result<(), Box<dyn std::error::Error>> {
    let (template, canary) = debug_canary_template()?;
    let prepared = PreparedRequestTemplate::new(template)?;
    for debug in [format!("{prepared:?}"), format!("{prepared:#?}")] {
        assert!(
            !debug.contains(&canary),
            "prepared template leaked a header value"
        );
        assert!(debug.contains("PreparedRequestTemplate"));
        assert!(debug.contains("http1_field_count: 2"));
        assert!(debug.contains("http2_field_count: 2"));
        assert!(debug.contains("http3_field_count: None"));
        assert!(debug.contains("client_hint_slot_count: 0"));
    }
    Ok(())
}

#[test]
fn request_builder_debug_hides_nested_prepared_template_values()
-> Result<(), Box<dyn std::error::Error>> {
    let (template, canary) = debug_canary_template()?;
    let prepared = PreparedRequestTemplate::new(template.clone())?;
    let profile =
        phantom_profile::ClientProfile::new(chrome::v154_tcp_tls()).with_request_template(template);
    let builder = crate::Client::builder(profile);
    let debug = format!("{builder:?}");
    assert!(debug.contains("ClientBuilder"));
    assert!(!debug.contains(&canary));
    let client = builder.build()?;
    for request in [
        client
            .get("https://example.test/")?
            .protocol(HttpProtocol::Http1),
        client
            .get("https://example.test/")?
            .protocol(HttpProtocol::Http1)
            .template(&prepared),
    ] {
        let debug = format!("{request:?}");
        assert!(!debug.contains(&canary));
        assert!(debug.contains("RequestBuilder"));
        assert!(debug.contains("template: true"));
        assert!(debug.contains("content_decoding: ContentDecoding"));
    }
    Ok(())
}

const CHROME_154: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
(KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36";
const EDGE_154: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
(KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36 Edg/154.0.0.0";

fn exact(protocol: HttpProtocol) -> ProtocolScope {
    ProtocolScope {
        exact: Some(protocol),
        alt_svc: false,
        content_decoding: false,
    }
}

fn names(headers: &[RequestHeader]) -> Vec<&str> {
    headers.iter().map(RequestHeader::name).collect()
}

fn kind(
    template: &RequestTemplate,
    scope: ProtocolScope,
    caller: &[RequestHeader],
    hints: Option<&phantom_profile::ClientHintSettings>,
) -> Option<RequestErrorKind> {
    let prepared = PreparedRequestTemplate::new(template.clone())
        .unwrap_or_else(|error| panic!("template is invalid: {error}"));
    check(&prepared, scope, false, caller, hints, false)
        .err()
        .map(|error| error.kind())
}

#[test]
fn caller_fields_take_template_positions_and_spelling() {
    let template = chrome::v154_windows_fetch_no_store_template();
    let caller = [
        RequestHeader::new("x-trace", "1"),
        RequestHeader::new("referer", "https://example.test/page"),
        RequestHeader::new("accept-language", "de-DE,de;q=0.9").sensitive(),
    ];
    let expanded = expand(&template.http1_fields, &caller, None, true);

    assert_eq!(
        names(&expanded),
        [
            "Connection",
            "Pragma",
            "Cache-Control",
            "User-Agent",
            "Accept",
            "Sec-Fetch-Site",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Dest",
            "Referer",
            "Accept-Encoding",
            "Accept-Language",
            "x-trace",
        ]
    );
    assert_eq!(expanded[3].value(), CHROME_154.as_bytes());
    assert_eq!(expanded[8].value(), b"https://example.test/page");
    assert_eq!(expanded[10].value(), b"de-DE,de;q=0.9");
    assert!(expanded[10].is_sensitive());
}

#[test]
fn unfilled_caller_slots_emit_nothing_and_hint_values_wait_for_the_connection() {
    let template = edge::v154_windows_fetch_no_store_template();
    let expanded = expand(
        &template.http2_fields,
        &[],
        Some(&edge::v154_windows_client_hints()),
        true,
    );
    assert_eq!(
        names(&expanded),
        [
            "pragma",
            "cache-control",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "accept-encoding",
            "accept-language",
            "priority",
        ]
    );
}

#[test]
fn caller_hints_fill_the_block_in_profile_order() {
    let template = chrome::v154_windows_navigation_template();
    let caller = [
        RequestHeader::new("Sec-CH-UA-Platform", "\"Windows\""),
        RequestHeader::new("sec-ch-ua", "\"Chromium\";v=\"154\""),
    ];
    let hints = chrome::v154_windows_client_hints();
    let expanded = expand(&template.http2_fields, &caller, Some(&hints), true);
    assert_eq!(
        names(&expanded)[..3],
        [
            "sec-ch-ua",
            "sec-ch-ua-platform",
            "upgrade-insecure-requests"
        ]
    );
}

#[test]
fn built_in_templates_validate_and_place_their_own_client_hints() {
    let edge_user_agent = [RequestHeader::new("User-Agent", EDGE_154)];
    let cases = [
        (
            chrome::v154_windows_navigation_template(),
            Some(chrome::v154_windows_client_hints()),
            &[][..],
        ),
        (
            chrome::v154_windows_fetch_no_store_template(),
            Some(chrome::v154_windows_client_hints()),
            &[][..],
        ),
        (
            edge::v154_windows_navigation_template(),
            Some(edge::v154_windows_client_hints()),
            &edge_user_agent[..],
        ),
        (
            edge::v154_windows_fetch_no_store_template(),
            Some(edge::v154_windows_client_hints()),
            &edge_user_agent[..],
        ),
        (firefox::v157_windows_navigation_template(), None, &[][..]),
        (
            firefox::v157_windows_fetch_no_store_template(),
            None,
            &[][..],
        ),
        (
            chrome::v154_windows_fetch_template(),
            Some(chrome::v154_windows_client_hints()),
            &[][..],
        ),
        (firefox::v157_windows_fetch_template(), None, &[][..]),
    ];
    for (template, hints, caller) in cases {
        assert_eq!(
            kind(
                &template,
                exact(HttpProtocol::Http2),
                caller,
                hints.as_ref()
            ),
            None
        );
    }
}

#[test]
fn required_fields_follow_exact_negotiated_and_fallback_protocols() {
    let prepared = PreparedRequestTemplate::new(RequestTemplate {
        http1_fields: vec![],
        http2_fields: vec![RequestField::required_caller("x-h2")],
        http3_fields: Some(vec![RequestField::required_caller("x-h3")]),
        http2_priority: None,
        requested_client_hint_placement: false,
        restarts_for_connection_accept_ch: false,
    })
    .unwrap_or_else(|error| panic!("invalid test template: {error}"));
    let h2 = RequestHeader::new("x-h2", "present");
    let h3 = RequestHeader::new("x-h3", "present");
    let negotiated = ProtocolScope {
        exact: None,
        alt_svc: false,
        content_decoding: false,
    };
    for (scope, fallback, caller, missing) in [
        (exact(HttpProtocol::Http1), false, vec![], false),
        (exact(HttpProtocol::Http2), false, vec![], true),
        (exact(HttpProtocol::Http2), false, vec![h2.clone()], false),
        (exact(HttpProtocol::Http3), false, vec![h3.clone()], false),
        (exact(HttpProtocol::Http3), true, vec![h3.clone()], true),
        (
            exact(HttpProtocol::Http3),
            true,
            vec![h2.clone(), h3.clone()],
            false,
        ),
        (negotiated, false, vec![], true),
        (negotiated, false, vec![h2.clone()], false),
        (
            ProtocolScope {
                alt_svc: true,
                ..negotiated
            },
            false,
            vec![h2],
            true,
        ),
    ] {
        assert_eq!(
            check(&prepared, scope, fallback, &caller, None, false)
                .err()
                .map(|error| error.kind()),
            missing.then_some(RequestErrorKind::RequestTemplate)
        );
    }
}

#[test]
fn a_required_caller_slot_left_empty_is_rejected() {
    let edge = edge::v154_windows_navigation_template();
    let edge_hints = edge::v154_windows_client_hints();
    let referer = [RequestHeader::new("referer", "https://example.test/")];
    for template in [&edge, &edge::v154_windows_fetch_no_store_template()] {
        for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
            assert_eq!(
                kind(template, exact(protocol), &referer, Some(&edge_hints)),
                Some(RequestErrorKind::RequestTemplate),
                "{protocol:?}"
            );
        }
    }
    // Any value fills the slot; the client does not parse it.
    let caller = [RequestHeader::new("user-agent", "anything")];
    assert_eq!(
        kind(
            &edge,
            exact(HttpProtocol::Http2),
            &caller,
            Some(&edge_hints)
        ),
        None
    );

    // An optional caller slot may stay empty.
    let mut template = chrome::v154_windows_navigation_template();
    let user_agent = template
        .http2_fields
        .iter()
        .position(|field| field.name() == Some("user-agent"))
        .unwrap_or_default();
    template.http2_fields[user_agent] = RequestField::caller("user-agent");
    assert_eq!(kind(&template, exact(HttpProtocol::Http2), &[], None), None);
    // A required slot applies only when the request can use that protocol.
    template.http2_fields[user_agent] = RequestField::required_caller("user-agent");
    assert_eq!(kind(&template, exact(HttpProtocol::Http1), &[], None), None);
    assert_eq!(
        kind(&template, exact(HttpProtocol::Http2), &[], None),
        Some(RequestErrorKind::RequestTemplate)
    );
}

#[test]
fn a_referer_on_a_navigation_template_goes_after_every_template_field() {
    let caller = [RequestHeader::new("referer", "https://example.test/")];
    for (fields, last) in [
        (
            chrome::v154_windows_navigation_template().http1_fields,
            "Accept-Language",
        ),
        (
            chrome::v154_windows_navigation_template().http2_fields,
            "priority",
        ),
        (
            firefox::v157_windows_navigation_template().http1_fields,
            "Priority",
        ),
        (
            firefox::v157_windows_navigation_template().http2_fields,
            "te",
        ),
    ] {
        let expanded = expand(&fields, &caller, None, true);
        assert_eq!(names(&expanded).last(), Some(&"referer"), "{last}");
        assert_eq!(names(&expanded)[expanded.len() - 2], last);
    }
}

#[test]
fn default_profile_hints_need_a_template_with_a_hint_slot() {
    use phantom_profile::{ClientHint, ClientHintDelivery, ClientHintSettings};

    let platform_only = ClientHintSettings::new(vec![ClientHint::new(
        "sec-ch-ua-platform",
        "\"Windows\"",
        ClientHintDelivery::Default,
    )]);
    let requested_only = ClientHintSettings::new(vec![ClientHint::new(
        "sec-ch-ua-arch",
        "\"x86\"",
        ClientHintDelivery::AcceptCh,
    )]);
    let firefox = firefox::v157_windows_navigation_template();
    assert_eq!(
        kind(
            &firefox,
            exact(HttpProtocol::Http2),
            &[],
            Some(&platform_only)
        ),
        Some(RequestErrorKind::RequestTemplate)
    );
    // `check` allows a requested-only hint, because `prepare` refuses it
    // when it would be sent.
    assert_eq!(
        kind(
            &firefox,
            exact(HttpProtocol::Http2),
            &[],
            Some(&requested_only)
        ),
        None
    );
    assert_eq!(kind(&firefox, exact(HttpProtocol::Http2), &[], None), None);
    // A Chromium template has slots for the same profile.
    assert_eq!(
        kind(
            &chrome::v154_windows_navigation_template(),
            exact(HttpProtocol::Http2),
            &[],
            Some(&platform_only)
        ),
        None
    );
}

#[test]
fn a_caller_requested_hint_needs_a_template_that_places_it() {
    let hints = chrome::v154_windows_client_hints();
    let caller = [
        RequestHeader::new("referer", "https://example.com/"),
        RequestHeader::new("Sec-CH-UA-Arch", "\"x86\""),
    ];
    // Refused before I/O whatever the scheme: `check` sees no origin.
    assert_eq!(
        kind(
            &chrome::v154_windows_fetch_no_store_template(),
            exact(HttpProtocol::Http1),
            &caller,
            Some(&hints)
        ),
        Some(RequestErrorKind::RequestTemplate)
    );
    // The navigation template captures the requested-hint position, and a
    // default hint from the caller is never a requested one.
    assert_eq!(
        kind(
            &chrome::v154_windows_navigation_template(),
            exact(HttpProtocol::Http1),
            &caller,
            Some(&hints)
        ),
        None
    );
    let default_hint = [RequestHeader::new("sec-ch-ua-mobile", "?0")];
    assert_eq!(
        kind(
            &chrome::v154_windows_fetch_no_store_template(),
            exact(HttpProtocol::Http1),
            &default_hint,
            Some(&hints)
        ),
        None
    );
}

#[test]
fn a_request_that_may_use_http3_needs_an_http3_list() {
    let fetch = chrome::v154_windows_fetch_no_store_template();
    let navigation = chrome::v154_windows_navigation_template();
    let negotiated = |alt_svc| ProtocolScope {
        exact: None,
        alt_svc,
        content_decoding: false,
    };

    assert_eq!(
        kind(&fetch, exact(HttpProtocol::Http3), &[], None),
        Some(RequestErrorKind::RequestTemplate)
    );
    assert_eq!(
        kind(&fetch, negotiated(true), &[], None),
        Some(RequestErrorKind::RequestTemplate)
    );
    assert_eq!(kind(&fetch, negotiated(false), &[], None), None);
    assert_eq!(
        kind(&navigation, exact(HttpProtocol::Http3), &[], None),
        None
    );
    assert_eq!(kind(&navigation, negotiated(true), &[], None), None);
}

#[test]
fn invalid_templates_fail_to_prepare_and_disagreeing_accept_encoding_is_rejected() {
    let mut template = firefox::v157_windows_navigation_template();
    template.http2_fields.push(RequestField::caller("cookie"));
    assert_eq!(
        PreparedRequestTemplate::new(template)
            .err()
            .map(|error| error.field()),
        Some("http2_fields")
    );

    let mut template = firefox::v157_windows_navigation_template();
    template.http2_fields[3] = RequestField::literal("accept-encoding", "gzip");
    let decoding = ProtocolScope {
        content_decoding: true,
        ..exact(HttpProtocol::Http2)
    };
    assert_eq!(
        kind(&template, decoding, &[], None),
        Some(RequestErrorKind::RequestTemplate)
    );
    assert_eq!(kind(&template, exact(HttpProtocol::Http2), &[], None), None);
}

#[test]
fn prepared_accept_encoding_matches_forwarding_for_both_url_trusts()
-> Result<(), Box<dyn std::error::Error>> {
    let mut template = firefox::v157_windows_navigation_template();
    let field = RequestField::ByForwarding {
        name: "accept-encoding".into(),
        unforwarded: Some("gzip".into()),
        forwarded: Some("deflate".into()),
    };
    template.http1_fields = vec![field.clone()];
    template.http2_fields = vec![field];
    template.http3_fields = None;
    let prepared = PreparedRequestTemplate::new(template)?;
    for trustworthy in [false, true] {
        assert_eq!(prepared.accept_encoding(trustworthy, false), Some("gzip"));
        assert_eq!(prepared.accept_encoding(trustworthy, true), Some("deflate"));
    }
    Ok(())
}

#[test]
fn forwarded_protocol_disagreement_is_rejected_only_on_a_forwarding_route()
-> Result<(), Box<dyn std::error::Error>> {
    let mut template = firefox::v157_windows_navigation_template();
    template.http1_fields = vec![RequestField::ByForwarding {
        name: "accept-encoding".into(),
        unforwarded: Some("gzip".into()),
        forwarded: Some("deflate".into()),
    }];
    template.http2_fields = vec![RequestField::ByForwarding {
        name: "accept-encoding".into(),
        unforwarded: Some("gzip".into()),
        forwarded: Some("br".into()),
    }];
    template.http3_fields = None;
    let prepared = PreparedRequestTemplate::new(template)?;
    let scope = ProtocolScope {
        content_decoding: true,
        ..exact(HttpProtocol::Http1)
    };
    assert!(check(&prepared, scope, false, &[], None, false).is_ok());
    assert_eq!(
        check(&prepared, scope, false, &[], None, true)
            .err()
            .map(|error| error.kind()),
        Some(RequestErrorKind::RequestTemplate)
    );
    Ok(())
}

#[test]
fn an_untrustworthy_url_drops_fetch_metadata_and_advanced_codings() {
    let template = firefox::v157_windows_navigation_template();
    let plaintext = expand(&template.http1_fields, &[], None, false);
    assert_eq!(
        names(&plaintext),
        [
            "User-Agent",
            "Accept",
            "Accept-Language",
            "Accept-Encoding",
            "Connection",
            "Upgrade-Insecure-Requests",
            "Priority",
        ]
    );
    assert_eq!(plaintext[3].value(), b"gzip, deflate");

    let loopback = expand(&template.http1_fields, &[], None, true);
    assert_eq!(
        names(&loopback)[5..],
        [
            "Upgrade-Insecure-Requests",
            "Sec-Fetch-Dest",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Site",
            "Sec-Fetch-User",
            "Priority",
        ]
    );
    assert_eq!(loopback[3].value(), b"gzip, deflate, br, zstd");
}

#[test]
fn caller_fields_keep_trust_dependent_positions_on_either_url() {
    let template = chrome::v154_windows_navigation_template();
    let caller = [
        RequestHeader::new("accept-encoding", "br"),
        RequestHeader::new("sec-fetch-site", "cross-site"),
    ];
    for trustworthy in [false, true] {
        let expanded = expand(&template.http1_fields, &caller, None, trustworthy);
        let site = names(&expanded)
            .iter()
            .position(|name| *name == "Sec-Fetch-Site");
        assert_eq!(site, Some(4), "{trustworthy}");
        let encoding = expanded
            .iter()
            .find(|field| field.name() == "Accept-Encoding")
            .map(RequestHeader::value);
        assert_eq!(encoding, Some(&b"br"[..]), "{trustworthy}");
    }
}

#[test]
fn prepared_templates_report_the_accept_encoding_for_each_trust() {
    for template in [
        chrome::v154_windows_navigation_template(),
        chrome::v154_windows_fetch_no_store_template(),
        edge::v154_windows_navigation_template(),
        edge::v154_windows_fetch_no_store_template(),
        firefox::v157_windows_navigation_template(),
        firefox::v157_windows_fetch_no_store_template(),
    ] {
        let prepared = PreparedRequestTemplate::new(template)
            .unwrap_or_else(|error| panic!("template is invalid: {error}"));
        assert_eq!(
            prepared.accept_encoding(false, false),
            Some("gzip, deflate")
        );
        assert_eq!(
            prepared.accept_encoding(true, false),
            Some("gzip, deflate, br, zstd")
        );
        let decoding = ProtocolScope {
            content_decoding: true,
            ..exact(HttpProtocol::Http2)
        };
        assert_eq!(
            // Edge templates leave `User-Agent` to the caller.
            check(
                &prepared,
                decoding,
                false,
                &[RequestHeader::new("user-agent", EDGE_154)],
                None,
                false,
            )
            .err()
            .map(|e| e.kind()),
            None
        );
    }

    // The lists must agree for each kind of URL, not only for one.
    let mut template = firefox::v157_windows_navigation_template();
    template.http2_fields[3] =
        RequestField::by_trust("accept-encoding", "gzip, deflate, br, zstd", "gzip");
    let decoding = ProtocolScope {
        content_decoding: true,
        ..exact(HttpProtocol::Http2)
    };
    assert_eq!(
        kind(&template, decoding, &[], None),
        Some(RequestErrorKind::RequestTemplate)
    );
}

#[test]
fn a_forwarded_caller_proxy_authorization_takes_the_preemptive_slot() {
    use super::{Forwarding, expand_on_route};

    let caller = [
        RequestHeader::new("x-trace", "1"),
        RequestHeader::new("proxy-authorization", "Basic caller").sensitive(),
    ];
    let forwarded = Forwarding {
        forwarded: true,
        credentials: None,
    };
    for (template, before) in [
        (
            chrome::v154_windows_navigation_template(),
            "Upgrade-Insecure-Requests",
        ),
        (firefox::v157_windows_navigation_template(), "Connection"),
    ] {
        let (expanded, placed) =
            expand_on_route(&template.http1_fields, &caller, None, false, forwarded);
        assert!(!placed);
        let fields = names(&expanded);
        let position = fields
            .iter()
            .position(|name| *name == "Proxy-Authorization")
            .unwrap_or_else(|| panic!("caller field was not placed: {fields:?}"));
        assert_eq!(fields[position + 1], before);
        assert_eq!(fields.last(), Some(&"x-trace"));
        assert!(expanded[position].is_sensitive());
    }

    // A request that no proxy forwards keeps the caller's order.
    let (expanded, _) = expand_on_route(
        &chrome::v154_windows_navigation_template().http1_fields,
        &caller,
        None,
        false,
        Forwarding::default(),
    );
    assert_eq!(names(&expanded).last(), Some(&"proxy-authorization"));
}

/// After a cross-origin redirect the template keeps no credential field or
/// slot: a required `Authorization` slot no longer demands the caller field
/// the redirect removed, and other fields stay.
#[test]
fn template_after_a_cross_origin_hop_keeps_no_credential_slot()
-> Result<(), Box<dyn std::error::Error>> {
    let fields = vec![
        RequestField::required_caller("authorization"),
        RequestField::literal("proxy-authorization", "Basic dGVtcGxhdGU="),
        RequestField::literal("x-kept", "yes"),
    ];
    let template = RequestTemplate {
        http1_fields: fields.clone(),
        http2_fields: fields,
        http3_fields: None,
        http2_priority: None,
        requested_client_hint_placement: false,
        restarts_for_connection_accept_ch: false,
    };
    let prepared = PreparedRequestTemplate::new(template)?;
    let scope = exact(HttpProtocol::Http1);
    let missing = check(&prepared, scope, false, &[], None, false)
        .err()
        .map(|error| error.kind());
    assert_eq!(missing, Some(RequestErrorKind::RequestTemplate));

    let after_hop = prepared.without_credentials(&crate::RedirectPolicy::none());

    assert!(check(&after_hop, scope, false, &[], None, false).is_ok());
    let fields = after_hop
        .fields_for(HttpProtocol::Http1)
        .ok_or("the HTTP/1.1 list is missing")?;
    assert_eq!(names(&expand(fields, &[], None, true)), ["x-kept"]);
    Ok(())
}

#[test]
fn registered_credentials_leave_every_protocol_template_without_mutating_the_original()
-> Result<(), Box<dyn std::error::Error>> {
    use http::header::HeaderName;

    let fields = vec![
        RequestField::literal("x-literal-key", "secret"),
        RequestField::by_trust("x-trust-key", "secure-secret", "insecure-secret"),
        RequestField::unless_forwarded("x-route-key", "direct-secret"),
        RequestField::required_caller("x-caller-key"),
        RequestField::literal("x-kept", "yes"),
    ];
    let prepared = PreparedRequestTemplate::new(RequestTemplate {
        http1_fields: fields.clone(),
        http2_fields: fields.clone(),
        http3_fields: Some(fields),
        http2_priority: None,
        requested_client_hint_placement: false,
        restarts_for_connection_accept_ch: false,
    })?;
    let policy = crate::RedirectPolicy::none().credential_headers([
        HeaderName::from_static("x-literal-key"),
        HeaderName::from_static("x-trust-key"),
        HeaderName::from_static("x-route-key"),
        HeaderName::from_static("x-caller-key"),
    ]);
    let after_hop = prepared.without_credentials(&policy);

    for protocol in [
        HttpProtocol::Http1,
        HttpProtocol::Http2,
        HttpProtocol::Http3,
    ] {
        let fields = after_hop
            .fields_for(protocol)
            .ok_or("missing protocol list")?;
        assert_eq!(names(&expand(fields, &[], None, true)), ["x-kept"]);
        assert!(check(&after_hop, exact(protocol), false, &[], None, false).is_ok());
        assert_eq!(
            prepared
                .fields_for(protocol)
                .ok_or("missing original list")?
                .len(),
            5
        );
        assert_eq!(
            check(&prepared, exact(protocol), false, &[], None, false)
                .err()
                .map(|error| error.kind()),
            Some(RequestErrorKind::RequestTemplate)
        );
    }
    Ok(())
}

/// Browser requests revalidating cached responses with `fetch()`,
/// recorded by `scripts/capture/http_lifecycle.py --scenario revalidate`.
const CHROME_REVALIDATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/lifecycle/chrome/154.0.8037.97/windows-11-26200/revalidate.txt"
));
const BRAVE_REVALIDATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/lifecycle/brave/154.1.96.59/windows-11-26200/revalidate.txt"
));
const OPERA_REVALIDATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/lifecycle/opera/136.0.6008.52/windows-11-26200/revalidate.txt"
));
const EDGE_REVALIDATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/lifecycle/edge/154.0.4258.48/windows-11-26200/revalidate.txt"
));
const CHROME_MACOS_156_REVALIDATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/lifecycle/chrome/156.0.8078.48/macos-15.5-arm64/revalidate.txt"
));
const FIREFOX_REVALIDATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/lifecycle/firefox/157.0/windows-11-26200/revalidate.txt"
));

/// The ordinary HTTP/2 field names of each request a capture answered with
/// `304`, after the pseudo-header fields.
fn revalidations(capture: &str) -> Vec<Vec<&str>> {
    capture
        .lines()
        .filter(|line| line.starts_with("request_") && line.contains(",status:304,"))
        .map(|line| {
            let fields = line
                .split_once(",fields:")
                .map_or("", |(_, rest)| rest.split(',').next().unwrap_or(""));
            fields
                .split('|')
                .filter(|name| !name.starts_with(':'))
                .collect()
        })
        .collect()
}

/// Expands `template`'s HTTP/2 list with a `Referer`, the validators that
/// `names` holds, and `extra` caller fields, as a caller that revalidates its
/// own cached response sends them.
fn expand_revalidation(
    template: &RequestTemplate,
    names: &[&str],
    extra: &[RequestHeader],
) -> Vec<String> {
    let mut caller = vec![RequestHeader::new("referer", "https://example.test/")];
    for validator in ["if-modified-since", "if-none-match"] {
        if names.contains(&validator) {
            caller.push(RequestHeader::new(validator, "v"));
        }
    }
    caller.extend_from_slice(extra);
    expand(&template.http2_fields, &caller, None, true)
        .iter()
        .map(|header| header.name().to_owned())
        .collect()
}

#[test]
fn chrome_fetch_template_places_validators_as_the_revalidation_capture() {
    let captured = revalidations(CHROME_REVALIDATION);
    assert_eq!(captured.len(), 3);
    let hints = [
        RequestHeader::new("sec-ch-ua-platform", "\"Windows\""),
        RequestHeader::new("sec-ch-ua", "\"Chromium\""),
        RequestHeader::new("sec-ch-ua-mobile", "?0"),
    ];
    for names in captured {
        assert_eq!(
            expand_revalidation(&chrome::v154_windows_fetch_template(), &names, &hints),
            names
        );
    }
}

#[test]
fn brave_catalog_fetch_places_validators_as_the_revalidation_capture()
-> Result<(), Box<dyn std::error::Error>> {
    use phantom_profile::catalog::{RequestTemplateKind, profile};

    let template = profile("brave-154-windows")?.request_template(RequestTemplateKind::Fetch)?;
    template.validate()?;
    let captured = revalidations(BRAVE_REVALIDATION);
    assert_eq!(captured.len(), 3);
    let caller = [
        RequestHeader::new("user-agent", CHROME_154),
        RequestHeader::new("accept-language", "en-US,en;q=0.9"),
        RequestHeader::new("sec-ch-ua-platform", "\"Windows\""),
        RequestHeader::new("sec-ch-ua", "\"Brave\""),
        RequestHeader::new("sec-ch-ua-mobile", "?0"),
    ];
    for names in captured {
        assert_eq!(expand_revalidation(&template, &names, &caller), names);
    }
    Ok(())
}

#[test]
fn opera_catalog_fetch_places_validators_as_the_revalidation_capture()
-> Result<(), Box<dyn std::error::Error>> {
    use phantom_profile::catalog::{RequestTemplateKind, profile};

    let template = profile("opera-136-windows")?.request_template(RequestTemplateKind::Fetch)?;
    template.validate()?;
    let captured = revalidations(OPERA_REVALIDATION);
    assert_eq!(captured.len(), 3);
    let caller = [
        RequestHeader::new("user-agent", CHROME_154),
        RequestHeader::new("accept-language", "en-US,en;q=0.9"),
        RequestHeader::new("sec-ch-ua-platform", "\"Windows\""),
        RequestHeader::new("sec-ch-ua", "\"Opera\""),
        RequestHeader::new("sec-ch-ua-mobile", "?0"),
    ];
    for names in captured {
        assert_eq!(expand_revalidation(&template, &names, &caller), names);
    }
    Ok(())
}

#[test]
fn edge_and_chrome_macos_catalog_fetch_match_ordinary_and_conditional_requests()
-> Result<(), Box<dyn std::error::Error>> {
    use phantom_profile::catalog::{RequestTemplateKind, profile};

    for (selector, capture, platform) in [
        ("edge-154-windows", EDGE_REVALIDATION, "\"Windows\""),
        (
            "chrome-156-macos",
            CHROME_MACOS_156_REVALIDATION,
            "\"macOS\"",
        ),
    ] {
        let template = profile(selector)?.request_template(RequestTemplateKind::Fetch)?;
        template.validate()?;
        let caller = [
            RequestHeader::new("user-agent", "caller-agent"),
            RequestHeader::new("sec-ch-ua-platform", platform),
            RequestHeader::new("sec-ch-ua", "caller-brands"),
            RequestHeader::new("sec-ch-ua-mobile", "?0"),
        ];
        let mut captured = revalidations(capture);
        assert_eq!(captured.len(), 3, "{selector}");
        let ordinary = capture
            .lines()
            .find(|line| line.starts_with("request_1="))
            .and_then(|line| line.split_once(",fields:"))
            .ok_or("ordinary Fetch fields absent")?
            .1
            .split(',')
            .next()
            .ok_or("ordinary Fetch fields empty")?
            .split('|')
            .filter(|name| !name.starts_with(':'))
            .collect();
        captured.push(ordinary);
        for names in captured {
            assert_eq!(
                expand_revalidation(&template, &names, &caller),
                names,
                "{selector}"
            );
        }
    }
    Ok(())
}

#[test]
fn firefox_fetch_template_places_validators_as_the_revalidation_capture() {
    let captured = revalidations(FIREFOX_REVALIDATION);
    assert_eq!(captured.len(), 3);
    for names in captured {
        assert_eq!(
            expand_revalidation(&firefox::v157_windows_fetch_template(), &names, &[]),
            names
        );
    }
}

#[test]
fn default_mode_fetch_templates_send_no_pragma_or_cache_control() {
    let chrome = expand(
        &chrome::v154_windows_fetch_template().http1_fields,
        &[],
        None,
        true,
    );
    assert_eq!(
        names(&chrome),
        [
            "Connection",
            "User-Agent",
            "Accept",
            "Sec-Fetch-Site",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Dest",
            "Accept-Encoding",
            "Accept-Language",
        ]
    );
    let firefox = expand(
        &firefox::v157_windows_fetch_template().http1_fields,
        &[RequestHeader::new("If-None-Match", "\"v1\"")],
        None,
        true,
    );
    assert_eq!(
        names(&firefox),
        [
            "User-Agent",
            "Accept",
            "Accept-Language",
            "Accept-Encoding",
            "Connection",
            "Sec-Fetch-Dest",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Site",
            "If-None-Match",
            "Priority",
        ]
    );
}

#[test]
fn alt_used_slot_expands_only_the_trusted_transport_value() {
    let fields = [
        RequestField::literal("x-before", "one"),
        RequestField::AltUsed,
        RequestField::caller("referer"),
        RequestField::literal("x-after", "two"),
    ];
    let caller = [RequestHeader::new("referer", "https://example.test/")];
    for authority in [None, Some("alternative.test:443")] {
        let (expanded, credentials) = super::expand_on_route_with_alt_used(
            &fields,
            &caller,
            None,
            true,
            super::Forwarding::default(),
            &[],
            authority,
        );
        assert!(!credentials);
        let mut expected = vec![("x-before", b"one".as_slice())];
        if let Some(authority) = authority {
            expected.push(("alt-used", authority.as_bytes()));
        }
        expected.extend([
            ("referer", b"https://example.test/".as_slice()),
            ("x-after", b"two".as_slice()),
        ]);
        assert_eq!(
            expanded
                .iter()
                .map(|header| (header.name(), header.value()))
                .collect::<Vec<_>>(),
            expected
        );
    }
}

#[test]
fn a_navigation_sends_user_activation_unless_the_caller_declines_it() {
    let template = chrome::v154_windows_navigation_template();
    let fields = &template.http2_fields;
    let activation = |headers: &[RequestHeader]| {
        headers
            .iter()
            .filter(|header| header.name().eq_ignore_ascii_case("sec-fetch-user"))
            .map(|header| header.value().to_vec())
            .collect::<Vec<_>>()
    };

    assert_eq!(activation(&expand(fields, &[], None, true)), [b"?1"]);

    let declined = [RequestHeader::new("Sec-Fetch-User", "?0")];
    assert!(activation(&expand(fields, &declined, None, true)).is_empty());

    // Without a template entry, the caller's field is an ordinary field.
    let other = [RequestField::literal("accept", "*/*")];
    assert_eq!(activation(&expand(&other, &declined, None, true)), [b"?0"]);
}
