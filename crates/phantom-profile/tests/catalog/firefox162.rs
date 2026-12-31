//! The Firefox 162 rows against the retained headed samples of their builds.

use phantom_profile::{
    Http3PriorityUpdate, RequestField, RequestTemplate, browser,
    catalog::{LayerSupport, ProfileLayer, RequestTemplateKind, profile, profile_for},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MACOS_SAMPLES: [&str; 3] = [
    include_str!(
        "../../../../fixtures/snapshots/firefox/162.0.2/macos-arm64/samples/snapshot-1.txt"
    ),
    include_str!(
        "../../../../fixtures/snapshots/firefox/162.0.2/macos-arm64/samples/snapshot-2.txt"
    ),
    include_str!(
        "../../../../fixtures/snapshots/firefox/162.0.2/macos-arm64/samples/snapshot-3.txt"
    ),
];

fn value<'a>(sample: &'a str, key: &str) -> TestResult<&'a str> {
    sample
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .ok_or_else(|| format!("sample has no {key}").into())
}

/// The ordered field names of the sample's first request of one protocol
/// and kind.
fn observed_order<'a>(sample: &'a str, protocol: &str, kind: &str) -> TestResult<Vec<&'a str>> {
    let count: usize = value(sample, "request_count")?.parse()?;
    for index in 0..count {
        let request = value(sample, &format!("request_{index}"))?;
        if request.starts_with(&format!("protocol:{protocol},"))
            && request.contains(&format!(",kind:{kind},"))
        {
            return Ok(value(sample, &format!("request_{index}_field_order"))?
                .split(',')
                .collect());
        }
    }
    Err(format!("sample has no {protocol} {kind} request").into())
}

/// The names a template sends for an `https` request when the caller fills
/// the slots in `supplied` and no others.
fn template_order<'a>(fields: &'a [RequestField], supplied: &[&str]) -> Vec<&'a str> {
    fields
        .iter()
        .filter_map(|field| match field {
            RequestField::Caller { name, .. } => supplied
                .iter()
                .any(|given| given.eq_ignore_ascii_case(name))
                .then_some(&**name),
            RequestField::AltUsed => supplied.contains(&"alt-used").then_some("alt-used"),
            // Credentials for a proxy, which no sample used.
            RequestField::ProxyAuthorization { .. } => None,
            other => other.name(),
        })
        .collect()
}

fn template(kind: RequestTemplateKind) -> TestResult<RequestTemplate> {
    Ok(profile_for("firefox-162-macos", kind)?
        .request_template()
        .ok_or("row has no template of this kind")?
        .clone())
}

fn without_pseudo<'a>(order: &[&'a str]) -> Vec<&'a str> {
    order
        .iter()
        .copied()
        .filter(|name| !name.starts_with(':') && *name != "Host")
        .collect()
}

#[test]
fn macos_row_reuses_firefox_157_components_and_states_priorities() -> TestResult {
    let row = profile("firefox-162-macos")?;
    assert_eq!(row.id().as_str(), "firefox/162.0.2/macos-15.5-arm64/r1");
    let client = browser::firefox::v162_macos();
    assert_eq!(client.tls(), &browser::firefox::v157_tcp_tls());
    assert_eq!(client.http2(), Some(&browser::firefox::v157_http2()));
    assert_eq!(client.tcp(), Some(&browser::firefox::v157_macos_tcp()));
    let http3 = client.http3().ok_or("row lost HTTP/3")?;
    assert_eq!(http3.tls(), &browser::firefox::v157_quic_tls());
    assert_eq!(http3.quic_transport(), &browser::firefox::v157_quic());
    assert_eq!(http3.http3(), &browser::firefox::v157_http3());
    assert_eq!(http3.request(), &browser::firefox::v162_http3_request());
    assert_eq!(
        http3.request().priority_update,
        Http3PriorityUpdate::InitialFromPriorityField
    );
    // The Windows address cache reads native TTLs; no macOS recipe exists.
    assert!(client.dns_cache().is_none());
    let support = |wanted| {
        row.layers()
            .iter()
            .find(|layer| layer.layer() == wanted)
            .map(|layer| layer.support())
    };
    assert_eq!(support(ProfileLayer::Dns), Some(LayerSupport::Unavailable));
    assert_eq!(
        support(ProfileLayer::Http3Request),
        Some(LayerSupport::Configured)
    );
    assert_eq!(
        support(ProfileLayer::ClientHints),
        Some(LayerSupport::IntentionallyAbsent)
    );
    Ok(())
}

#[test]
fn macos_templates_send_the_observed_fields_in_order() -> TestResult {
    let navigation = template(RequestTemplateKind::Navigation)?;
    let fetch = template(RequestTemplateKind::FetchNoStore)?;
    for sample in MACOS_SAMPLES {
        assert_eq!(
            template_order(&navigation.http2_fields, &["sec-fetch-user"]),
            without_pseudo(&observed_order(sample, "h2", "start")?)
        );
        assert_eq!(
            template_order(&fetch.http2_fields, &["referer"]),
            without_pseudo(&observed_order(sample, "h2", "fetch")?)
        );
        let observed = observed_order(sample, "h3", "next")?;
        let mut supplied = vec!["referer"];
        if observed.contains(&"alt-used") {
            supplied.push("alt-used");
        }
        assert_eq!(
            template_order(
                navigation.http3_fields.as_deref().ok_or("no HTTP/3 list")?,
                &supplied
            ),
            without_pseudo(&observed)
        );
        assert_eq!(
            template_order(
                fetch.http3_fields.as_deref().ok_or("no HTTP/3 list")?,
                &["referer", "alt-used"]
            ),
            without_pseudo(&observed_order(sample, "h3", "fetch")?)
        );
        // The plaintext page is not a trustworthy URL to Firefox's fetch
        // metadata rules, but the sample's loopback address is.
        assert_eq!(
            template_order(&navigation.http1_fields, &[]),
            without_pseudo(&observed_order(sample, "http/1.1", "plain")?)
        );
        assert_eq!(
            template_order(&fetch.http1_fields, &["referer"]),
            without_pseudo(&observed_order(sample, "http/1.1", "done")?)
        );
    }
    Ok(())
}

#[test]
fn macos_templates_carry_the_observed_user_agent_and_no_fetch_priority() -> TestResult {
    const USER_AGENT: &str =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:162.0) Gecko/20100101 Firefox/162.0";
    // `User-Agent: <value>` as the plaintext request line holds it.
    let line: String = format!("User-Agent: {USER_AGENT}")
        .bytes()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    for sample in MACOS_SAMPLES {
        assert!(sample.contains(&line));
    }
    for kind in [
        RequestTemplateKind::Navigation,
        RequestTemplateKind::Fetch,
        RequestTemplateKind::FetchNoStore,
        RequestTemplateKind::FetchUpload,
    ] {
        let template = template(kind)?;
        for fields in [
            Some(&template.http1_fields),
            Some(&template.http2_fields),
            template.http3_fields.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            assert!(fields.contains(&RequestField::literal(
                if std::ptr::eq(fields, &template.http1_fields) {
                    "User-Agent"
                } else {
                    "user-agent"
                },
                USER_AGENT
            )));
            let priority = fields
                .iter()
                .find(|field| {
                    field
                        .name()
                        .is_some_and(|n| n.eq_ignore_ascii_case("priority"))
                })
                .ok_or("template has no priority position")?;
            if kind == RequestTemplateKind::Navigation {
                assert!(
                    matches!(priority, RequestField::Literal { value, .. } if &**value == "u=0, i")
                );
            } else {
                // Firefox 162 sends none for a default fetch; a caller can.
                assert!(matches!(
                    priority,
                    RequestField::Caller {
                        required: false,
                        ..
                    }
                ));
            }
        }
    }
    Ok(())
}
