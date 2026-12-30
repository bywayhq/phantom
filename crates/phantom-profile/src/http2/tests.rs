use super::{
    Http2HpackSettings, Http2IdleTimeout, Http2Priority, Http2PseudoHeader, Http2Setting,
    Http2Settings, Http2StreamSettings, InvalidHttp2Settings,
};

use std::time::Duration;

fn settings() -> Http2Settings {
    Http2Settings {
        initial_settings: vec![
            Http2Setting::HeaderTableSize(4_096),
            Http2Setting::InitialWindowSize(65_535),
        ],
        initial_connection_window_size: 65_535,
        initial_stream_window_target: None,
        pseudo_header_order: vec![
            Http2PseudoHeader::Method,
            Http2PseudoHeader::Authority,
            Http2PseudoHeader::Scheme,
            Http2PseudoHeader::Path,
        ],
        extended_connect_pseudo_header_order: None,
        extended_connect_priority: None,
        headers_priority: None,
        hpack: Http2HpackSettings::default(),
        streams: Http2StreamSettings::default(),
        preface_ping_after: None,
        ping_timeout: None,
        ping_failure_retries: 0,
        idle_ping_after: None,
        idle_ping_timeout: None,
        idle_timeout: Http2IdleTimeout::Unlimited,
        writes: crate::Http2Writes::Buffered,
    }
}

#[test]
fn default_stream_settings_number_from_one_without_a_limit() {
    assert_eq!(
        Http2StreamSettings::default(),
        Http2StreamSettings {
            first_stream_id: 1,
            assumed_max_concurrent_streams: None,
            max_concurrent_streams_cap: None,
        }
    );
}

#[test]
fn rejects_an_even_or_oversized_first_stream_id() {
    for first_stream_id in [0, 2, 4, 1 << 31] {
        let mut settings = settings();
        settings.streams.first_stream_id = first_stream_id;
        assert_field(settings.validate(), "streams.first_stream_id");
    }
}

#[test]
fn accepts_odd_first_stream_ids() -> Result<(), Box<dyn std::error::Error>> {
    for first_stream_id in [1, 3, (1 << 31) - 1] {
        let mut settings = settings();
        settings.streams.first_stream_id = first_stream_id;
        settings.validate()?;
    }
    Ok(())
}

#[test]
fn rejects_a_zero_assumed_stream_limit() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    settings.streams.assumed_max_concurrent_streams = Some(0);
    assert_field(
        settings.validate(),
        "streams.assumed_max_concurrent_streams",
    );
    settings.streams.assumed_max_concurrent_streams = Some(1);
    settings.validate()?;
    Ok(())
}

#[test]
fn rejects_a_zero_stream_limit_cap() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    settings.streams.max_concurrent_streams_cap = Some(0);
    assert_field(settings.validate(), "streams.max_concurrent_streams_cap");
    settings.streams.max_concurrent_streams_cap = Some(1);
    settings.validate()?;
    Ok(())
}

#[test]
fn ping_timeout_must_be_positive_and_needs_a_preface_ping() -> Result<(), Box<dyn std::error::Error>>
{
    let mut settings = settings();
    settings.ping_timeout = Some(Duration::from_secs(10));
    assert_field(settings.validate(), "ping_timeout");
    settings.preface_ping_after = Some(Duration::from_secs(10));
    settings.validate()?;
    settings.ping_timeout = Some(Duration::ZERO);
    assert_field(settings.validate(), "ping_timeout");
    settings.ping_timeout = Some(Duration::MAX);
    assert_field(settings.validate(), "ping_timeout");
    Ok(())
}

#[test]
fn ping_failure_retries_need_a_ping_timeout() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    settings.ping_failure_retries = 2;
    assert_field(settings.validate(), "ping_failure_retries");
    settings.idle_ping_after = Some(Duration::from_secs(58));
    settings.idle_ping_timeout = Some(Duration::from_secs(8));
    settings.validate()?;
    settings.idle_ping_after = None;
    settings.idle_ping_timeout = None;
    settings.preface_ping_after = Some(Duration::from_secs(10));
    settings.ping_timeout = Some(Duration::from_secs(10));
    settings.validate()?;
    Ok(())
}

#[test]
fn chromium_recipe_allows_two_ping_failure_retries_and_firefox_none() {
    // `kMaxRetryAttempts`, `net/http/http_network_transaction.cc:106-108` at
    // `154.0.8037.58`; Firefox 157 does not restart a transaction its
    // session closed with `NS_ERROR_NET_TIMEOUT`.
    assert_eq!(crate::browser::chrome::v154_http2().ping_failure_retries, 2);
    assert_eq!(
        crate::browser::firefox::v157_http2().ping_failure_retries,
        0
    );
}

#[test]
fn idle_ping_times_must_be_positive_and_the_timeout_needs_an_idle_ping()
-> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    settings.idle_ping_timeout = Some(Duration::from_secs(8));
    assert_field(settings.validate(), "idle_ping_timeout");
    settings.idle_ping_after = Some(Duration::from_secs(58));
    settings.validate()?;
    settings.idle_ping_timeout = Some(Duration::ZERO);
    assert_field(settings.validate(), "idle_ping_timeout");
    settings.idle_ping_timeout = Some(Duration::MAX);
    assert_field(settings.validate(), "idle_ping_timeout");
    settings.idle_ping_timeout = None;
    settings.validate()?;
    settings.idle_ping_after = Some(Duration::ZERO);
    assert_field(settings.validate(), "idle_ping_after");
    settings.idle_ping_after = Some(Duration::MAX);
    assert_field(settings.validate(), "idle_ping_after");
    Ok(())
}

#[test]
fn firefox_recipe_sends_an_idle_ping_and_chromium_none() {
    // `network.http.http2.ping-threshold` and `ping-timeout`,
    // `modules/libpref/init/StaticPrefList.yaml:16497-16505` at
    // `FIREFOX_157_0_RELEASE`.
    let firefox = crate::browser::firefox::v157_http2();
    assert_eq!(firefox.idle_ping_after, Some(Duration::from_secs(58)));
    assert_eq!(firefox.idle_ping_timeout, Some(Duration::from_secs(8)));
    let chrome = crate::browser::chrome::v154_http2();
    assert_eq!(
        (chrome.idle_ping_after, chrome.idle_ping_timeout),
        (None, None)
    );
}

#[test]
fn a_data_payload_limit_is_from_1_to_16777215_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    assert_eq!(settings.writes, crate::Http2Writes::default());
    for limit in [None, Some(1), Some(16_375), Some(0x00ff_ffff)] {
        settings.writes = crate::Http2Writes::PerFrame {
            data_payload_limit: limit,
        };
        settings.validate()?;
    }
    for limit in [0, 0x0100_0000, u32::MAX] {
        settings.writes = crate::Http2Writes::PerFrame {
            data_payload_limit: Some(limit),
        };
        assert_field(settings.validate(), "writes");
    }
    assert_eq!(
        crate::browser::chrome::v154_http2().writes,
        crate::Http2Writes::PerFrame {
            data_payload_limit: Some(16_375)
        }
    );
    Ok(())
}

#[test]
fn a_continuous_data_payload_limit_is_from_1_to_16777215_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    for limit in [None, Some(1), Some(16_374), Some(0x00ff_ffff)] {
        settings.writes = crate::Http2Writes::ContinuousData {
            data_payload_limit: limit,
        };
        settings.validate()?;
    }
    for limit in [0, 0x0100_0000, u32::MAX] {
        settings.writes = crate::Http2Writes::ContinuousData {
            data_payload_limit: Some(limit),
        };
        assert_field(settings.validate(), "writes");
    }
    Ok(())
}

#[test]
fn firefox_recipe_joins_the_stream_window_update_and_limits_data_to_16000_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let mut settings = crate::browser::firefox::v157_http2();
    assert_eq!(
        settings.writes,
        crate::Http2Writes::HeadersWithWindowUpdate {
            data_payload_limit: Some(16_000)
        }
    );
    // The WINDOW_UPDATE that shares the HEADERS write is the one this sends.
    assert_eq!(settings.initial_stream_window_target, Some(12_582_912));
    for limit in [None, Some(1), Some(0x00ff_ffff)] {
        settings.writes = crate::Http2Writes::HeadersWithWindowUpdate {
            data_payload_limit: limit,
        };
        settings.validate()?;
    }
    for limit in [0, 0x0100_0000, u32::MAX] {
        settings.writes = crate::Http2Writes::HeadersWithWindowUpdate {
            data_payload_limit: Some(limit),
        };
        assert_field(settings.validate(), "writes");
    }
    Ok(())
}

#[test]
fn an_idle_timer_limit_is_from_1_to_65535_seconds() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    assert_eq!(settings.idle_timeout, Http2IdleTimeout::default());
    assert_eq!(settings.idle_timeout.closed_on_timer(), None);
    for limit in [1, 170, 65_535] {
        settings.idle_timeout = Http2IdleTimeout::ClosedOnTimer(Duration::from_secs(limit));
        settings.validate()?;
    }
    for limit in [
        Duration::ZERO,
        Duration::from_millis(999),
        Duration::from_secs(65_535) + Duration::from_millis(1),
        Duration::from_secs(65_536),
        Duration::MAX,
    ] {
        settings.idle_timeout = Http2IdleTimeout::ClosedOnTimer(limit);
        assert_eq!(settings.idle_timeout.closed_on_timer(), Some(limit));
        assert_field(settings.validate(), "idle_timeout");
    }
    Ok(())
}

#[test]
fn firefox_recipe_closes_idle_connections_after_170_seconds_and_chromium_never() {
    // `network.http.http2.timeout`,
    // `modules/libpref/init/StaticPrefList.yaml:16477-16480` at
    // `FIREFOX_157_0_RELEASE`.
    assert_eq!(
        crate::browser::firefox::v157_http2().idle_timeout,
        Http2IdleTimeout::ClosedOnTimer(Duration::from_secs(170))
    );
    assert_eq!(
        crate::browser::chrome::v154_http2().idle_timeout,
        Http2IdleTimeout::Unlimited
    );
}

#[test]
fn rejects_a_repeated_literal_pseudo_header() {
    let mut settings = settings();
    settings.hpack.literal_pseudo_headers =
        vec![Http2PseudoHeader::Method, Http2PseudoHeader::Method];
    assert_field(settings.validate(), "hpack.literal_pseudo_headers");
}

#[test]
fn accepts_distinct_literal_pseudo_headers() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    settings.hpack.literal_pseudo_headers =
        vec![Http2PseudoHeader::Method, Http2PseudoHeader::Protocol];
    settings.validate()?;
    Ok(())
}

#[test]
fn accepts_owned_customizable_settings() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    settings.initial_settings[0] = Http2Setting::HeaderTableSize(65_536);
    settings.headers_priority = Some(Http2Priority {
        dependency_stream_id: 0,
        weight: 256,
        exclusive: true,
    });

    settings.validate()?;
    Ok(())
}

#[test]
fn rejects_duplicate_initial_settings() {
    let mut settings = settings();
    settings
        .initial_settings
        .push(Http2Setting::HeaderTableSize(1));

    assert_field(settings.validate(), "initial_settings");
}

#[test]
fn requires_one_initial_stream_window() {
    let mut settings = settings();
    settings
        .initial_settings
        .retain(|setting| !matches!(setting, Http2Setting::InitialWindowSize(_)));

    assert_field(settings.validate(), "initial_settings");
}

#[test]
fn rejects_stream_window_overflow() {
    let mut stream = settings();
    stream.initial_settings[1] = Http2Setting::InitialWindowSize(1 << 31);
    assert_field(stream.validate(), "initial_settings.initial_window_size");
}

#[test]
fn validates_connection_window_range() -> Result<(), Box<dyn std::error::Error>> {
    let mut below_minimum = settings();
    below_minimum.initial_connection_window_size = 65_534;
    assert_field(below_minimum.validate(), "initial_connection_window_size");

    let mut minimum = settings();
    minimum.initial_connection_window_size = 65_535;
    minimum.validate()?;

    let mut maximum = settings();
    maximum.initial_connection_window_size = (1 << 31) - 1;
    maximum.validate()?;

    let mut above_maximum = settings();
    above_maximum.initial_connection_window_size = 1 << 31;
    assert_field(above_maximum.validate(), "initial_connection_window_size");

    Ok(())
}

#[test]
fn rejects_invalid_maximum_frame_sizes() {
    for size in [16_383, 16_777_216] {
        let mut settings = settings();
        settings
            .initial_settings
            .push(Http2Setting::MaxFrameSize(size));

        assert_field(settings.validate(), "initial_settings.max_frame_size");
    }
}

#[test]
fn requires_each_request_pseudo_header_once() {
    let mut missing = settings();
    missing.pseudo_header_order.pop();
    assert_field(missing.validate(), "pseudo_header_order");

    let mut duplicate = settings();
    duplicate.pseudo_header_order[3] = Http2PseudoHeader::Method;
    assert_field(duplicate.validate(), "pseudo_header_order");

    let mut extended = settings();
    extended.pseudo_header_order[3] = Http2PseudoHeader::Protocol;
    assert_field(extended.validate(), "pseudo_header_order");
}

#[test]
fn accepts_custom_extended_connect_pseudo_header_order() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = settings();
    settings.extended_connect_pseudo_header_order = Some(vec![
        Http2PseudoHeader::Method,
        Http2PseudoHeader::Protocol,
        Http2PseudoHeader::Authority,
        Http2PseudoHeader::Scheme,
        Http2PseudoHeader::Path,
    ]);

    settings.validate()?;
    Ok(())
}

#[test]
fn requires_each_extended_connect_pseudo_header_once() {
    let mut missing = settings();
    missing.extended_connect_pseudo_header_order = Some(vec![
        Http2PseudoHeader::Method,
        Http2PseudoHeader::Authority,
        Http2PseudoHeader::Scheme,
        Http2PseudoHeader::Path,
    ]);
    assert_field(missing.validate(), "extended_connect_pseudo_header_order");

    let mut duplicate = settings();
    duplicate.extended_connect_pseudo_header_order = Some(vec![
        Http2PseudoHeader::Method,
        Http2PseudoHeader::Authority,
        Http2PseudoHeader::Scheme,
        Http2PseudoHeader::Path,
        Http2PseudoHeader::Method,
    ]);
    assert_field(duplicate.validate(), "extended_connect_pseudo_header_order");
}

#[test]
fn rejects_invalid_header_priority() {
    for (priority, field) in [
        (
            Http2Priority {
                dependency_stream_id: 1 << 31,
                weight: 16,
                exclusive: false,
            },
            "headers_priority.dependency_stream_id",
        ),
        (
            Http2Priority {
                dependency_stream_id: 0,
                weight: 0,
                exclusive: false,
            },
            "headers_priority.weight",
        ),
        (
            Http2Priority {
                dependency_stream_id: 0,
                weight: 257,
                exclusive: false,
            },
            "headers_priority.weight",
        ),
    ] {
        let mut settings = settings();
        settings.headers_priority = Some(priority);
        assert_field(settings.validate(), field);
    }
}

fn assert_field(result: Result<(), InvalidHttp2Settings>, expected_field: &'static str) {
    assert_eq!(
        result.as_ref().map_err(InvalidHttp2Settings::field),
        Err(expected_field)
    );
}

#[test]
fn opening_stream_target_is_bounded_by_its_advertised_window()
-> Result<(), Box<dyn std::error::Error>> {
    for target in [None, Some(65_535), Some((1 << 31) - 1)] {
        let mut value = settings();
        value.initial_stream_window_target = target;
        value.validate()?;
    }
    for target in [0, 65_534, 1 << 31, u32::MAX] {
        let mut value = settings();
        value.initial_stream_window_target = Some(target);
        assert_field(value.validate(), "initial_stream_window_target");
    }
    let mut zero = settings();
    zero.initial_settings = vec![Http2Setting::InitialWindowSize(0)];
    zero.initial_stream_window_target = Some(0);
    zero.validate()?;
    Ok(())
}

#[test]
fn captured_opening_stream_credit_is_distinct_from_the_connection_window()
-> Result<(), Box<dyn std::error::Error>> {
    use super::session_capture::SessionCapture;
    let input =
        include_str!("../../../../fixtures/websocket/firefox/157.0/windows-11-26200/accept.txt");
    let observed = SessionCapture::parse(input)?.navigation_settings()?;
    assert_eq!(observed.len(), 3);
    assert!(
        observed
            .iter()
            .all(|settings| settings.initial_stream_window_target == Some(12_582_912))
    );
    let omitted = input.replace(
        "stream:3,length:4,increment:12451840",
        "stream:0,length:4,increment:12451840",
    );
    assert!(
        SessionCapture::parse(&omitted)?
            .navigation_settings()?
            .iter()
            .all(|settings| settings.initial_stream_window_target.is_none())
    );
    let invalid = input.replace(
        "stream:3,length:4,increment:12451840",
        "stream:3,length:4,increment:2147483647",
    );
    assert!(
        SessionCapture::parse(&invalid)?
            .navigation_settings()
            .is_err()
    );
    Ok(())
}
