//! Backend-neutral HTTP/3 settings and wire ordering.

use std::{error::Error, fmt};

const MAX_VARINT: u64 = (1 << 62) - 1;
const MAX_QPACK_TABLE_CAPACITY: u64 = (1 << 30) - 1;

/// One entry in the initial HTTP/3 SETTINGS frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3Setting {
    /// SETTINGS_QPACK_MAX_TABLE_CAPACITY (`0x01`).
    QpackMaxTableCapacity(u64),
    /// SETTINGS_MAX_FIELD_SECTION_SIZE (`0x06`).
    MaxFieldSectionSize(u64),
    /// SETTINGS_QPACK_BLOCKED_STREAMS (`0x07`).
    QpackBlockedStreams(u64),
    /// SETTINGS_H3_DATAGRAM (`0x33`).
    H3Datagram(bool),
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL (`0x08`, RFC 9220).
    ///
    /// A client's value has no effect: an HTTP/3 server never sends requests.
    EnableConnectProtocol(bool),
    /// SETTINGS_ENABLE_WEBTRANSPORT (`0x2b603742`) of draft-ietf-webtrans-http3-02.
    ///
    /// Only `false` is valid: Phantom does not implement WebTransport.
    EnableWebTransportDraft02(bool),
    /// The draft SETTINGS_H3_DATAGRAM (`0xffd277`) of
    /// draft-ietf-masque-h3-datagram-04.
    ///
    /// Firefox sends it beside `0x33`. Phantom only announces it: HTTP
    /// Datagrams use the RFC 9297 format and are negotiated by `0x33` alone,
    /// in both directions. So `true` is valid only alongside
    /// [`Self::H3Datagram`] set to `true`.
    H3DatagramDraft04(bool),
    /// One reserved setting generated from two independent random `u32` values.
    ///
    /// The identifier is `31 * N + 33`; the second value is sent directly.
    RandomizedGrease,
}

impl Http3Setting {
    fn kind(self) -> SettingKind {
        match self {
            Self::QpackMaxTableCapacity(_) => SettingKind::QpackMaxTableCapacity,
            Self::MaxFieldSectionSize(_) => SettingKind::MaxFieldSectionSize,
            Self::QpackBlockedStreams(_) => SettingKind::QpackBlockedStreams,
            Self::H3Datagram(_) => SettingKind::H3Datagram,
            Self::EnableConnectProtocol(_) => SettingKind::EnableConnectProtocol,
            Self::EnableWebTransportDraft02(_) => SettingKind::EnableWebTransportDraft02,
            Self::H3DatagramDraft04(_) => SettingKind::H3DatagramDraft04,
            Self::RandomizedGrease => SettingKind::RandomizedGrease,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SettingKind {
    QpackMaxTableCapacity,
    MaxFieldSectionSize,
    QpackBlockedStreams,
    H3Datagram,
    EnableConnectProtocol,
    EnableWebTransportDraft02,
    H3DatagramDraft04,
    RandomizedGrease,
}

/// Ordering policy for the initial HTTP/3 SETTINGS frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3SettingOrder {
    /// Preserve [`Http3Settings::initial_settings`] order.
    Fixed,
    /// Sort materialized settings by their numeric identifier.
    Ascending,
}

/// Outbound QPACK policy for request field sections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3QpackEncoding {
    /// Encode requests without using the peer's dynamic table.
    Stateless,
    /// Wait for peer SETTINGS and use the connection-owned dynamic table.
    ///
    /// Every field without an exact static-table match is inserted, with a
    /// name reference when one exists, and encoder-stream strings use Huffman
    /// coding only when it is shorter (Chromium's QPACK encoder).
    Dynamic,
    /// Wait for peer SETTINGS and insert only fields whose name matches no
    /// table entry.
    ///
    /// Exact static and then exact dynamic matches are indexed; a static name
    /// match, preferred to a dynamic one, becomes a literal with a name
    /// reference. A field whose name matches nothing is inserted with a
    /// literal name and indexed, while the blocked-stream limit allows; once
    /// an insert fails, the rest of that field section is sent as literals.
    /// Every encoder-stream string is Huffman-coded (neqo's QPACK encoder, as
    /// in Firefox).
    DynamicUnmatchedNames,
}

/// Stream-type emission policy for the local QPACK decoder stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3QpackDecoderStream {
    /// Write the decoder stream type when the HTTP/3 connection starts.
    Eager,
    /// Reserve the stream but write its type only when feedback is available.
    OnFeedback,
}

/// Opening order of the local QPACK encoder and decoder streams.
///
/// Both streams are opened after the control stream, so on QUIC the control
/// stream is client stream 2 and the QPACK streams are 6 and 10 in this order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3QpackStreamOrder {
    /// Open the encoder stream (6) before the decoder stream (10).
    EncoderFirst,
    /// Open the decoder stream (6) before the encoder stream (10).
    DecoderFirst,
}

/// Stream-type emission policy for the local QPACK encoder stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3QpackEncoderStream {
    /// Write the encoder stream type when the HTTP/3 connection starts.
    Eager,
    /// Reserve the stream but write its type only with the first request
    /// field section that is prepared while encoder instructions are queued.
    ///
    /// The type is then written with every queued instruction, such as the
    /// dynamic table capacity and that field section's own inserts, ahead of
    /// its HEADERS. A connection that sends no request, or never queues an
    /// instruction, never writes to the stream.
    OnFirstInstruction,
}

/// A request pseudo-header in its QPACK field-section order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3PseudoHeader {
    /// `:method`.
    Method,
    /// `:authority`.
    Authority,
    /// `:scheme`.
    Scheme,
    /// `:path`.
    Path,
    /// `:protocol`.
    ///
    /// This pseudo-header is present only on extended CONNECT requests.
    Protocol,
}

/// Which origins may share an HTTP/3 connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3ConnectionReuse {
    /// Reuse a connection only for the origin that opened it.
    SameOrigin,
    /// Reuse a connection for other origins authorized by its peer and certificate.
    AuthorizedOrigins,
}

/// When to validate an advertised HTTP/3 alternative.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3AltSvcValidation {
    /// Validate the alternative when a request selects it.
    OnRequest,
    /// Start validation when a response advertises the alternative.
    ///
    /// The client authenticates HTTP/3 setup without sending a request. Only
    /// validated mappings are selected. Applies to direct connections and
    /// HTTP/3 CONNECT-UDP proxies when the origin used no ECH configuration.
    /// Pending setups are bounded and cancelled on clear, refresh or shutdown.
    OnAdvertisement,
}

/// How to handle an HTTP/3 `421 Misdirected Request` response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3MisdirectedRequest {
    /// Return the response to the caller.
    ReturnResponse,
    /// Retry a replayable request if its first attempt receives HTTP/3 421.
    ///
    /// Earlier automatic restarts suppress this retry. The resend uses the
    /// request's existing deadline and attempt budget. Negotiated requests
    /// return to the origin; exact HTTP/3 requests keep their selected location.
    /// Existing response streams finish on the retired connection.
    RetryFirst,
}

/// Ordered HTTP/3 settings independent of the concrete HTTP/3 backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Http3Settings {
    /// Which origins may reuse this connection.
    pub connection_reuse: Http3ConnectionReuse,
    /// Response policy for HTTP/3 421.
    pub misdirected_request: Http3MisdirectedRequest,
    /// When to validate alternatives learned from Alt-Svc responses.
    pub alt_svc_validation: Http3AltSvcValidation,
    /// Initial SETTINGS entries. Position is wire order when order is fixed.
    pub initial_settings: Vec<Http3Setting>,
    /// Ordering applied after per-connection settings are materialized.
    pub setting_order: Http3SettingOrder,
    /// QPACK policy for request field sections sent on this connection.
    pub qpack_encoding: Http3QpackEncoding,
    /// Controls when the local QPACK decoder stream becomes visible on the wire.
    pub qpack_decoder_stream: Http3QpackDecoderStream,
    /// Controls when the local QPACK encoder stream becomes visible on the wire.
    pub qpack_encoder_stream: Http3QpackEncoderStream,
    /// Opening order, and so stream identifiers, of the local QPACK streams.
    pub qpack_stream_order: Http3QpackStreamOrder,
    /// The reserved frame the control stream carries right after SETTINGS.
    pub reserved_frame_after_settings: Http3ReservedFrame,
}

impl Http3Settings {
    /// Validates settings independent of a concrete HTTP/3 backend.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHttp3Settings`] for repeated SETTINGS, values outside
    /// their supported ranges, enabled WebTransport, or a draft Datagram
    /// setting without the final Datagram setting enabled.
    pub fn validate(&self) -> Result<(), InvalidHttp3Settings> {
        let mut kinds = Vec::with_capacity(self.initial_settings.len());

        for setting in &self.initial_settings {
            let kind = setting.kind();
            if kinds.contains(&kind) {
                return Err(InvalidHttp3Settings::new(
                    crate::ValidationErrorKind::Duplicate,
                    "initial_settings",
                    format!("{kind:?} must not repeat"),
                ));
            }
            kinds.push(kind);

            match *setting {
                Http3Setting::EnableWebTransportDraft02(true) => {
                    return Err(InvalidHttp3Settings::new(
                        crate::ValidationErrorKind::Unsupported,
                        "initial_settings.enable_webtransport",
                        "WebTransport is not implemented",
                    ));
                }
                Http3Setting::H3DatagramDraft04(true)
                    if !self
                        .initial_settings
                        .contains(&Http3Setting::H3Datagram(true)) =>
                {
                    return Err(InvalidHttp3Settings::new(
                        crate::ValidationErrorKind::Inconsistent,
                        "initial_settings.h3_datagram_draft04",
                        "the draft HTTP Datagram setting requires H3Datagram(true)",
                    ));
                }
                Http3Setting::QpackMaxTableCapacity(value) if value > MAX_QPACK_TABLE_CAPACITY => {
                    return Err(InvalidHttp3Settings::new(
                        crate::ValidationErrorKind::OutOfRange,
                        "initial_settings.qpack_max_table_capacity",
                        "QPACK table capacity must not exceed 1073741823 bytes",
                    ));
                }
                Http3Setting::MaxFieldSectionSize(value)
                | Http3Setting::QpackBlockedStreams(value)
                    if value > MAX_VARINT =>
                {
                    return Err(InvalidHttp3Settings::new(
                        crate::ValidationErrorKind::OutOfRange,
                        "initial_settings",
                        "setting values must be smaller than 2^62",
                    ));
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Returns whether this profile advertises HTTP Datagram receive support.
    #[must_use]
    pub fn receives_datagrams(&self) -> bool {
        self.initial_settings
            .iter()
            .any(|setting| matches!(setting, Http3Setting::H3Datagram(true)))
    }
}

/// How each `cookie` request field is split before QPACK encoding.
///
/// RFC 9114 section 4.2.1 lets a client split `cookie` into one field per
/// cookie, called crumbs, so that each can be indexed on its own. The rule
/// applies to every `cookie` field, whether the cookie jar or the caller
/// supplied it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3CookieCrumbs {
    /// Send each `cookie` field whole, encoded like any other field.
    #[default]
    Whole,
    /// Split at every `;`, skipping one space after it, and encode each crumb
    /// like any other field (Chromium's `ValueSplittingHeaderList`).
    ///
    /// Under [`Http3QpackEncoding::Dynamic`] each crumb enters the dynamic
    /// table. Crumbs are never sent as never-indexed literals: marking the
    /// `cookie` field with `RequestHeader::sensitive` then only hides its
    /// value from `Debug` output.
    Split,
}

/// Whether an HTTP/3 request sent to an alternative service carries
/// `Alt-Used`.
///
/// RFC 7838 section 5 asks a client (SHOULD) to name the alternative service
/// it uses in an `Alt-Used` field; Chrome 154 does not. This policy applies
/// to alternatives learned from `Alt-Svc` or pinned by the caller. An exact
/// HTTP/3 request to the origin, and one sent to the origin's own host and
/// port because an HTTPS record lists `h3`, never carry the field.
///
/// The client generates the alternative's host, with IPv6 literals in
/// brackets. [`Http3RequestSettings::alt_used_port`] controls the port.
/// A caller-supplied `Alt-Used` field or trailer is rejected under every
/// setting. Automatic client-hint settings cannot generate, move or request
/// a hint replay for this field. Other custom hint names retain their
/// configured behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3AltUsed {
    /// Send no `Alt-Used` field.
    Omit,
    /// Send one `Alt-Used` field on every request to an alternative service.
    ///
    /// [`crate::RequestField::AltUsed`] places it in the template. Without
    /// that slot, it follows every other ordinary request field.
    Append,
    /// Send `Alt-Used` when the mapping was validated at request planning.
    ///
    /// A learned mapping becomes eligible after authenticated HTTP/3 setup
    /// completes. A caller-pinned alternative is immediately eligible.
    /// Setup completing later cannot change the current hop's decision,
    /// including when its headers are rebuilt for a retry. A redirect hop
    /// samples eligibility again.
    ///
    /// Placement follows [`Self::Append`]. This models Firefox's mapping-time
    /// header decision, without reproducing its background setup scheduler.
    ValidatedMapping,
}

/// How a generated `Alt-Used` field writes the alternative's port.
///
/// Connection targets always retain their port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3AltUsedPort {
    /// Include the port, including HTTPS's default port 443.
    Explicit,
    /// Omit port 443 on HTTPS requests. Keep every other port.
    OmitDefault,
}

/// The reserved frame that follows SETTINGS on the control stream.
///
/// A sent frame has a type of the reserved form `0x1f * N + 0x21` and a
/// random payload (RFC 9114 section 7.2.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3ReservedFrame {
    /// Send no reserved frame.
    Omit,
    /// `N` is random below 2^57 and the payload has 0 to 7 bytes, as
    /// Firefox's HTTP/3 stack, neqo, draws it.
    Neqo,
    /// `N` is a random 32-bit value and the payload has `N % 4` bytes, as
    /// Chromium's HTTP/3 stack, QUICHE, draws it.
    Quiche,
}

/// Whether a new request states its priority in a `PRIORITY_UPDATE` frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Http3PriorityUpdate {
    /// Send no `PRIORITY_UPDATE` frame.
    Omit,
    /// Follow a request's HEADERS frame with one `PRIORITY_UPDATE` frame for
    /// its stream on the control stream (RFC 9218 section 7.2), when the
    /// request's `priority` field names a priority other than the default.
    ///
    /// The frame's value is the field's urgency and incremental flag written
    /// as Firefox's HTTP/3 stack writes them: `u=<urgency>` unless the urgency
    /// is 3, then `i` when incremental, joined by a comma without a space. So
    /// `priority: u=0, i` gives `u=0,i` and `priority: u=4` gives `u=4`. A
    /// request with no `priority` field, with urgency 3 and no incremental
    /// flag, or with a field that holds anything else, gets no frame.
    InitialFromPriorityField,
    /// Send one `PRIORITY_UPDATE` frame before a request's HEADERS frame, for
    /// the same requests as [`Self::InitialFromPriorityField`].
    ///
    /// The frame's value is written as Chromium's HTTP/3 stack, QUICHE, writes
    /// it: the same members joined by a comma and a space, so
    /// `priority: u=0, i` gives `u=0, i`.
    BeforeHeadersFromPriorityField,
}

/// Ordered HTTP/3 request construction independent of the concrete backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Http3RequestSettings {
    /// Wire order of `:method`, `:authority`, `:scheme`, and `:path`.
    pub pseudo_header_order: Vec<Http3PseudoHeader>,
    /// Wire order of pseudo-headers on an extended CONNECT request.
    ///
    /// When configured, this must contain `:method`, `:authority`, `:scheme`,
    /// `:path`, and `:protocol` exactly once. One order applies to every
    /// extended CONNECT protocol. `None` leaves extended CONNECT ordering
    /// unconfigured.
    pub extended_connect_pseudo_header_order: Option<Vec<Http3PseudoHeader>>,
    /// How each `cookie` field is split.
    pub cookie_crumbs: Http3CookieCrumbs,
    /// Whether a request to an alternative service carries `Alt-Used`.
    pub alt_used: Http3AltUsed,
    /// How the generated `Alt-Used` value writes the alternative's port.
    pub alt_used_port: Http3AltUsedPort,
    /// Whether a new request states its priority in a `PRIORITY_UPDATE` frame.
    pub priority_update: Http3PriorityUpdate,
}

impl Http3RequestSettings {
    /// Validates the request profile independently of a concrete backend.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHttp3RequestSettings`] when the ordinary pseudo-header
    /// order does not contain method, authority, scheme, and path exactly
    /// once. An extended CONNECT order must also contain protocol exactly
    /// once. An ordinary order must not contain protocol.
    pub fn validate(&self) -> Result<(), InvalidHttp3RequestSettings> {
        validate_pseudo_header_order(&self.pseudo_header_order)?;
        if let Some(order) = &self.extended_connect_pseudo_header_order {
            validate_extended_connect_pseudo_header_order(order)?;
        }
        Ok(())
    }
}

fn validate_pseudo_header_order(
    order: &[Http3PseudoHeader],
) -> Result<(), InvalidHttp3RequestSettings> {
    const REQUIRED_COUNT: usize = 4;
    if order.len() != REQUIRED_COUNT {
        return Err(InvalidHttp3RequestSettings::new(
            crate::ValidationErrorKind::InvalidValue,
            "pseudo_header_order",
            "order must contain method, authority, scheme, and path exactly once",
        ));
    }

    let mut present = [false; REQUIRED_COUNT];
    for header in order {
        let index = match header {
            Http3PseudoHeader::Method => 0,
            Http3PseudoHeader::Authority => 1,
            Http3PseudoHeader::Scheme => 2,
            Http3PseudoHeader::Path => 3,
            Http3PseudoHeader::Protocol => {
                return Err(InvalidHttp3RequestSettings::new(
                    crate::ValidationErrorKind::Unsupported,
                    "pseudo_header_order",
                    "ordinary requests must not contain protocol",
                ));
            }
        };
        if present[index] {
            return Err(InvalidHttp3RequestSettings::new(
                crate::ValidationErrorKind::Duplicate,
                "pseudo_header_order",
                "order must contain method, authority, scheme, and path exactly once",
            ));
        }
        present[index] = true;
    }

    Ok(())
}

fn validate_extended_connect_pseudo_header_order(
    order: &[Http3PseudoHeader],
) -> Result<(), InvalidHttp3RequestSettings> {
    const REQUIRED_COUNT: usize = 5;
    const FIELD: &str = "extended_connect_pseudo_header_order";
    const MESSAGE: &str =
        "order must contain method, authority, scheme, path, and protocol exactly once";
    if order.len() != REQUIRED_COUNT {
        return Err(InvalidHttp3RequestSettings::new(
            crate::ValidationErrorKind::InvalidValue,
            FIELD,
            MESSAGE,
        ));
    }

    let mut present = [false; REQUIRED_COUNT];
    for header in order {
        let index = match header {
            Http3PseudoHeader::Method => 0,
            Http3PseudoHeader::Authority => 1,
            Http3PseudoHeader::Scheme => 2,
            Http3PseudoHeader::Path => 3,
            Http3PseudoHeader::Protocol => 4,
        };
        if present[index] {
            return Err(InvalidHttp3RequestSettings::new(
                crate::ValidationErrorKind::Duplicate,
                FIELD,
                MESSAGE,
            ));
        }
        present[index] = true;
    }

    Ok(())
}

/// Error returned when HTTP/3 request settings are inconsistent.
///
/// Use [`Self::kind`] for recovery and [`Self::field`] and [`Self::reason`]
/// for diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidHttp3RequestSettings {
    kind: crate::ValidationErrorKind,
    field: &'static str,
    message: Box<str>,
}

impl InvalidHttp3RequestSettings {
    /// Returns the stable recovery category.
    #[must_use]
    pub const fn kind(&self) -> crate::ValidationErrorKind {
        self.kind
    }

    fn new(
        kind: crate::ValidationErrorKind,
        field: &'static str,
        message: impl Into<Box<str>>,
    ) -> Self {
        Self {
            kind,
            field,
            message: message.into(),
        }
    }

    /// Returns the invalid setting's field name.
    #[must_use]
    pub fn field(&self) -> &'static str {
        self.field
    }

    /// Returns the reason the setting is invalid.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for InvalidHttp3RequestSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid HTTP/3 request {}: {}",
            self.field, self.message
        )
    }
}

impl Error for InvalidHttp3RequestSettings {}

/// Error returned when HTTP/3 profile settings are inconsistent.
///
/// Use [`Self::kind`] for recovery and [`Self::field`] and [`Self::reason`]
/// for diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidHttp3Settings {
    kind: crate::ValidationErrorKind,
    field: &'static str,
    message: Box<str>,
}

impl InvalidHttp3Settings {
    /// Returns the stable recovery category.
    #[must_use]
    pub const fn kind(&self) -> crate::ValidationErrorKind {
        self.kind
    }

    fn new(
        kind: crate::ValidationErrorKind,
        field: &'static str,
        message: impl Into<Box<str>>,
    ) -> Self {
        Self {
            kind,
            field,
            message: message.into(),
        }
    }

    /// Returns the invalid setting's field name.
    #[must_use]
    pub fn field(&self) -> &'static str {
        self.field
    }

    /// Returns the reason the setting is invalid.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for InvalidHttp3Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid HTTP/3 {}: {}", self.field, self.message)
    }
}

impl Error for InvalidHttp3Settings {}

#[cfg(test)]
mod tests;
