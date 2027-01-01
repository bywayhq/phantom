//! Public HTTP/3 profile construction checks.

use phantom_profile::{
    Http3AltUsed, Http3AltUsedPort, Http3CookieCrumbs, Http3PriorityUpdate, Http3PseudoHeader,
    Http3QpackDecoderStream, Http3QpackEncoderStream, Http3QpackEncoding, Http3QpackStreamOrder,
    Http3RequestSettings, Http3Setting, Http3SettingOrder, Http3Settings,
};

#[test]
fn downstream_code_can_build_and_customize_an_http3_profile() {
    let mut settings = Http3Settings {
        connection_reuse: phantom_profile::Http3ConnectionReuse::SameOrigin,
        misdirected_request: phantom_profile::Http3MisdirectedRequest::ReturnResponse,
        alt_svc_validation: phantom_profile::Http3AltSvcValidation::OnRequest,
        initial_settings: vec![
            Http3Setting::QpackMaxTableCapacity(4_096),
            Http3Setting::QpackBlockedStreams(16),
            Http3Setting::MaxFieldSectionSize(65_536),
            Http3Setting::RandomizedGrease,
        ],
        setting_order: Http3SettingOrder::Ascending,
        qpack_encoding: Http3QpackEncoding::Dynamic,
        qpack_decoder_stream: Http3QpackDecoderStream::OnFeedback,
        qpack_encoder_stream: Http3QpackEncoderStream::OnFirstInstruction,
        qpack_stream_order: Http3QpackStreamOrder::DecoderFirst,
        reserved_frame_after_settings: phantom_profile::Http3ReservedFrame::Omit,
    };
    let mut request = Http3RequestSettings {
        pseudo_header_order: vec![
            Http3PseudoHeader::Method,
            Http3PseudoHeader::Authority,
            Http3PseudoHeader::Scheme,
            Http3PseudoHeader::Path,
        ],
        extended_connect_pseudo_header_order: None,
        cookie_crumbs: Http3CookieCrumbs::Whole,
        alt_used: Http3AltUsed::Omit,
        alt_used_port: Http3AltUsedPort::Explicit,
        priority_update: Http3PriorityUpdate::Omit,
    };

    assert!(settings.validate().is_ok());

    settings
        .initial_settings
        .retain(|setting| !matches!(setting, Http3Setting::RandomizedGrease));
    settings.setting_order = Http3SettingOrder::Fixed;
    settings.qpack_encoding = Http3QpackEncoding::Stateless;
    settings.qpack_decoder_stream = Http3QpackDecoderStream::Eager;
    request.pseudo_header_order.swap(0, 1);
    request.alt_used = Http3AltUsed::Append;
    request.alt_used_port = Http3AltUsedPort::OmitDefault;

    assert!(settings.validate().is_ok());
    assert!(request.validate().is_ok());
    assert_eq!(settings.qpack_encoding, Http3QpackEncoding::Stateless);
    assert_eq!(request.alt_used, Http3AltUsed::Append);
    assert_eq!(request.alt_used_port, Http3AltUsedPort::OmitDefault);
    assert_eq!(
        request.pseudo_header_order,
        [
            Http3PseudoHeader::Authority,
            Http3PseudoHeader::Method,
            Http3PseudoHeader::Scheme,
            Http3PseudoHeader::Path,
        ]
    );
}
