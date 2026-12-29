use super::{v157_http2, v157_http3, v157_http3_request, v157_quic, v157_quic_tls, v157_tcp_tls};
use crate::http2::{
    Http2HpackSettings, Http2IdleTimeout, Http2Priority, Http2PseudoHeader, Http2Setting,
    Http2Settings, Http2StreamSettings, session_capture::SessionCapture,
};
use crate::http3::Http3AltUsed;
use crate::tls::{
    CertificateCompression, CipherSuite, ClientHelloExtension, ClientHelloExtensionOrder,
    EchGreaseAead, EchGreasePayloadLength, NamedGroup, SignatureScheme, TlsVersion,
};

const V157_SESSION_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/websocket/firefox/157.0/windows-11-26200/accept.txt"
));

#[test]
fn firefox_157_tls_settings_match_retained_vector() -> Result<(), Box<dyn std::error::Error>> {
    let settings = v157_tcp_tls();
    settings.validate()?;

    assert_eq!(settings.versions.min(), TlsVersion::Tls12);
    assert_eq!(settings.versions.max(), TlsVersion::Tls13);
    assert_eq!(
        settings.cipher_suites,
        [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Chacha20Poly1305Sha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::EcdheEcdsaAes128GcmSha256,
            CipherSuite::EcdheRsaAes128GcmSha256,
            CipherSuite::EcdheEcdsaChacha20Poly1305Sha256,
            CipherSuite::EcdheRsaChacha20Poly1305Sha256,
            CipherSuite::EcdheEcdsaAes256GcmSha384,
            CipherSuite::EcdheRsaAes256GcmSha384,
            CipherSuite::EcdheRsaAes128CbcSha,
            CipherSuite::EcdheRsaAes256CbcSha,
            CipherSuite::RsaAes128GcmSha256,
            CipherSuite::RsaAes256GcmSha384,
            CipherSuite::RsaAes128CbcSha,
            CipherSuite::RsaAes256CbcSha,
        ]
    );
    // Firefox 157, like 156, offers no FFDHE group.
    assert_eq!(
        settings.groups,
        [
            NamedGroup::X25519MlKem768,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
            NamedGroup::Secp521r1,
        ]
    );
    assert_eq!(
        settings.key_shares,
        [
            NamedGroup::X25519MlKem768,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
        ]
    );
    assert_eq!(
        settings.signature_schemes,
        [
            SignatureScheme::EcdsaSecp256r1Sha256,
            SignatureScheme::EcdsaSecp384r1Sha384,
            SignatureScheme::EcdsaSecp521r1Sha512,
            SignatureScheme::RsaPssRsaeSha256,
            SignatureScheme::RsaPssRsaeSha384,
            SignatureScheme::RsaPssRsaeSha512,
            SignatureScheme::RsaPkcs1Sha256,
            SignatureScheme::RsaPkcs1Sha384,
            SignatureScheme::RsaPkcs1Sha512,
            SignatureScheme::EcdsaSha1,
            SignatureScheme::RsaPkcs1Sha1,
        ]
    );
    assert_eq!(
        settings.delegated_credential_schemes,
        [
            SignatureScheme::EcdsaSecp256r1Sha256,
            SignatureScheme::EcdsaSecp384r1Sha384,
            SignatureScheme::EcdsaSecp521r1Sha512,
            SignatureScheme::EcdsaSha1,
        ]
    );
    assert_eq!(
        settings
            .alpn_protocols
            .iter()
            .map(|protocol| protocol.as_ref())
            .collect::<Vec<&[u8]>>(),
        [b"h2".as_slice(), b"http/1.1".as_slice()]
    );
    assert!(settings.alps.is_none());
    assert_eq!(
        settings.certificate_compression,
        [
            CertificateCompression::Zlib,
            CertificateCompression::Brotli,
            CertificateCompression::Zstd,
        ]
    );
    assert!(settings.session_tickets.is_enabled());
    assert!(settings.tcp_early_data);
    assert_eq!(settings.record_size_limit, Some(16_385));
    assert!(settings.tls12_extensions_in_tls13_client_hello);
    assert!(settings.requested_trust_anchor_ids.is_none());
    assert!(!settings.grease);
    assert!(!settings.grease_signature_algorithms);
    assert_eq!(
        settings.extension_order,
        ClientHelloExtensionOrder::Fixed(vec![
            ClientHelloExtension::ServerName,
            ClientHelloExtension::ExtendedMasterSecret,
            ClientHelloExtension::RenegotiationInfo,
            ClientHelloExtension::SupportedGroups,
            ClientHelloExtension::EcPointFormats,
            ClientHelloExtension::SessionTicket,
            ClientHelloExtension::Alpn,
            ClientHelloExtension::StatusRequest,
            ClientHelloExtension::DelegatedCredential,
            ClientHelloExtension::SignedCertificateTimestamp,
            ClientHelloExtension::KeyShare,
            ClientHelloExtension::EarlyData,
            ClientHelloExtension::SupportedVersions,
            ClientHelloExtension::SignatureAlgorithms,
            ClientHelloExtension::PskKeyExchangeModes,
            ClientHelloExtension::RecordSizeLimit,
            ClientHelloExtension::CertificateCompression,
            ClientHelloExtension::EncryptedClientHello,
        ])
    );
    assert!(settings.ech.grease().is_some());
    assert_eq!(
        settings.ech.grease().map_or(
            EchGreasePayloadLength::BackendDefault,
            crate::EchGreaseSettings::payload_length
        ),
        EchGreasePayloadLength::FromClientHello {
            maximum_name_length: 100
        }
    );
    assert_eq!(
        settings
            .ech
            .grease()
            .map_or(&[][..], crate::EchGreaseSettings::aeads),
        [EchGreaseAead::Aes128Gcm, EchGreaseAead::ChaCha20Poly1305]
    );
    assert!(settings.request_ocsp_staple);
    assert!(settings.request_signed_certificate_timestamps);
    assert!(settings.aes_hardware);

    Ok(())
}

#[test]
fn firefox_157_http2_recipe_matches_windows_session_capture()
-> Result<(), Box<dyn std::error::Error>> {
    let capture = SessionCapture::parse(V157_SESSION_FIXTURE)?;
    assert_eq!(capture.value("client")?, "Mozilla Firefox");
    assert_eq!(capture.value("client_version")?, "157.0");
    assert_eq!(
        capture.value("operating_system")?,
        "Windows 11 Home 10.0.26200 x64"
    );
    assert_eq!(capture.value("scenario")?, "accept");

    let settings = v157_http2();
    settings.validate()?;
    assert_eq!(
        settings.initial_settings,
        [
            Http2Setting::HeaderTableSize(65_536),
            Http2Setting::EnablePush(false),
            Http2Setting::InitialWindowSize(131_072),
            Http2Setting::MaxFrameSize(16_384),
        ]
    );
    assert_eq!(settings.initial_connection_window_size, 12_582_912);
    assert_eq!(settings.initial_stream_window_target, Some(12_582_912));
    assert_eq!(
        settings.pseudo_header_order,
        [
            Http2PseudoHeader::Method,
            Http2PseudoHeader::Path,
            Http2PseudoHeader::Authority,
            Http2PseudoHeader::Scheme,
        ]
    );
    assert_eq!(
        settings.headers_priority,
        Some(Http2Priority {
            dependency_stream_id: 0,
            weight: 42,
            exclusive: false,
        })
    );
    // Firefox source states the limit; the capture servers all state 100.
    assert_eq!(
        settings.streams,
        Http2StreamSettings {
            first_stream_id: 3,
            assumed_max_concurrent_streams: Some(100),
            max_concurrent_streams_cap: None,
        }
    );

    // Navigation HEADERS carry no extended CONNECT shape, and one block shows
    // only the static-name choice; the WebSocket recipe tests compare the whole
    // encoder identity with every captured CONNECT.
    let navigation = Http2Settings {
        extended_connect_pseudo_header_order: None,
        extended_connect_priority: None,
        hpack: Http2HpackSettings {
            static_name_index: settings.hpack.static_name_index,
            ..Http2HpackSettings::default()
        },
        // A capture shows the first stream ID but not the assumed limit.
        streams: Http2StreamSettings {
            assumed_max_concurrent_streams: None,
            ..settings.streams
        },
        // The idle PING follows a minute without a read, and the idle close
        // 170 seconds, past these runs.
        idle_ping_after: None,
        idle_ping_timeout: None,
        idle_timeout: Http2IdleTimeout::Unlimited,
        // A frame capture does not record how frames were grouped into writes.
        writes: crate::Http2Writes::Buffered,
        ..settings
    };
    let observed = capture.navigation_settings()?;
    assert_eq!(observed.len(), 3);
    for run in observed {
        assert_eq!(run, navigation);
    }
    Ok(())
}

/// The macOS 15.5 arm64 page loads carry the same H2 settings as on Windows.
#[test]
fn firefox_157_macos_http2_session_capture_matches_the_recipe()
-> Result<(), Box<dyn std::error::Error>> {
    let capture = SessionCapture::parse(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/websocket/firefox/157.0/macos-15.5-arm64/accept.txt"
    )))?;
    assert_eq!(capture.value("client")?, "Mozilla Firefox");
    assert_eq!(
        capture.value("operating_system")?,
        "macOS 15.5 (24F74) arm64"
    );
    assert_eq!(capture.value("scenario")?, "accept");
    let settings = v157_http2();
    let navigation = Http2Settings {
        extended_connect_pseudo_header_order: None,
        extended_connect_priority: None,
        hpack: Http2HpackSettings {
            static_name_index: settings.hpack.static_name_index,
            ..Http2HpackSettings::default()
        },
        // A capture shows the first stream ID but not the assumed limit.
        streams: Http2StreamSettings {
            assumed_max_concurrent_streams: None,
            ..settings.streams
        },
        // The idle PING follows a minute without a read, and the idle close
        // 170 seconds, past these runs.
        idle_ping_after: None,
        idle_ping_timeout: None,
        idle_timeout: Http2IdleTimeout::Unlimited,
        // A frame capture does not record how frames were grouped into writes.
        writes: crate::Http2Writes::Buffered,
        ..settings
    };
    let observed = capture.navigation_settings()?;
    assert_eq!(observed.len(), 3);
    for run in observed {
        assert_eq!(run, navigation);
    }
    Ok(())
}

#[test]
fn firefox_157_http3_tls_keeps_the_quic_tail_and_tcp_extensions() {
    let settings = v157_quic_tls();
    assert_eq!(settings.versions.min(), TlsVersion::Tls13);
    assert_eq!(
        settings.extension_order,
        ClientHelloExtensionOrder::PermutedWithTail(vec![
            ClientHelloExtension::QuicTransportParameters,
            ClientHelloExtension::EncryptedClientHello,
        ])
    );
    assert_eq!(settings.record_size_limit, Some(16_385));
    assert!(settings.tls12_extensions_in_tls13_client_hello);
    assert_eq!(
        settings.ech.grease().map_or(
            EchGreasePayloadLength::BackendDefault,
            crate::EchGreaseSettings::payload_length
        ),
        EchGreasePayloadLength::FromClientHello {
            maximum_name_length: 100
        }
    );
}

const V157_ALT_SVC_SNAPSHOT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/http3/firefox/157.0/windows-11-26200/snapshot-1.txt"
));

#[test]
fn alternative_fields_use_request_time_mapping_eligibility() {
    assert_eq!(
        v157_http3_request().alt_used,
        Http3AltUsed::ValidatedMapping
    );
    assert_eq!(
        v157_http3_request().alt_used_port,
        crate::Http3AltUsedPort::OmitDefault
    );
    // These fields show both outcomes; their mapping schedule was not recorded.
    assert!(V157_ALT_SVC_SNAPSHOT.lines().any(|line| {
        line.strip_prefix("request_2_field_order=")
            .is_some_and(|order| !order.split(',').any(|name| name == "alt-used"))
    }));
    assert!(V157_ALT_SVC_SNAPSHOT.lines().any(|line| {
        line.strip_prefix("request_3_field_order=")
            .is_some_and(|order| order.split(',').any(|name| name == "alt-used"))
    }));
}

#[test]
fn http3_recipes_are_valid_profile_data() {
    assert_eq!(v157_quic_tls().validate(), Ok(()));
    assert_eq!(v157_quic().validate(), Ok(()));
    assert_eq!(v157_http3().validate(), Ok(()));
    assert_eq!(v157_http3_request().validate(), Ok(()));
}

/// Without `Sec-Fetch-*` fields, as on a request to a plaintext origin, the
/// jar's `Cookie` still precedes the validators of a revalidation, which
/// `nsHttpChannel::OnCacheEntryCheck` adds after the cookies.
#[test]
fn cookie_precedes_the_validators_on_a_plaintext_origin() {
    let fields = [
        "user-agent",
        "accept",
        "referer",
        "if-modified-since",
        "if-none-match",
        "priority",
    ];
    assert_eq!(
        super::v157_cookie_placement().insertion_index(fields),
        Some(3)
    );
}
