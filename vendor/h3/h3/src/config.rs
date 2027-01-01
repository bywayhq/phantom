use std::convert::TryFrom;

use crate::proto::{frame, varint::VarInt};

const LOCAL_QPACK_MAX_TABLE_CAPACITY: u64 = (1 << 30) - 1;

pub(crate) fn validate_local_qpack_max_table_capacity(
    value: u64,
) -> Result<(), frame::SettingsError> {
    if value > LOCAL_QPACK_MAX_TABLE_CAPACITY {
        return Err(frame::SettingsError::InvalidSettingValue(
            frame::SettingId::QPACK_MAX_TABLE_CAPACITY.0,
            value,
        ));
    }
    Ok(())
}

/// Which request fields the stateful QPACK encoder inserts into the dynamic
/// table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum QpackInsertPolicy {
    /// Insert every field that has no exact match in the static table, using
    /// a name reference when one exists, and reuse exact dynamic matches.
    #[default]
    EveryField,
    /// Insert, with a literal name, only a field whose name matches no entry
    /// in either table; otherwise use an exact match or a literal with a name
    /// reference, preferring a static name. This is neqo's policy
    /// (`neqo-qpack` `Encoder::encode_header_block`).
    UnmatchedNames,
}

/// When string literals on the QPACK encoder stream use Huffman coding.
///
/// Field lines in a HEADERS frame are always Huffman-coded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum QpackHuffman {
    /// Use Huffman coding only when it is shorter than the raw string.
    #[default]
    WhenShorter,
    /// Always use Huffman coding, as neqo does.
    Always,
}

/// How the reserved frame that follows SETTINGS on the control stream is
/// drawn.
///
/// Both types have the reserved form `0x1f * N + 0x21` (RFC 9114, section
/// 7.2.8) and a random payload.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReservedFrameShape {
    /// `N` is the upper 57 bits of a random 64-bit value and the payload has
    /// zero to seven bytes, as neqo draws it.
    #[default]
    Neqo,
    /// `N` is a random 32-bit value and the payload has `N % 4` bytes, as
    /// QUICHE draws it.
    Quiche,
}

/// Configures the HTTP/3 connection
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Config {
    /// Just like in HTTP/2, HTTP/3 also uses the concept of "grease"
    /// to prevent potential interoperability issues in the future.
    /// In HTTP/3, the concept of grease is used to ensure that the protocol can evolve
    /// and accommodate future changes without breaking existing implementations.
    pub(crate) send_grease: bool,

    /// Use the peer's QPACK settings for stateful request-field encoding.
    pub(crate) dynamic_qpack: bool,

    /// Delay the local QPACK decoder stream type until feedback is available.
    pub(crate) defer_qpack_decoder_stream: bool,

    /// Open the local QPACK decoder stream before the encoder stream.
    pub(crate) qpack_decoder_stream_first: bool,

    /// Delay the local QPACK encoder stream type until the first field
    /// section needs encoder instructions.
    pub(crate) defer_qpack_encoder_stream: bool,

    /// Follow the local SETTINGS frame with one reserved frame on the
    /// control stream.
    pub(crate) reserved_frame_after_settings: bool,

    /// How the control stream's reserved frame is drawn.
    pub(crate) reserved_frame_shape: ReservedFrameShape,

    /// Which request fields the stateful QPACK encoder inserts.
    pub(crate) qpack_insert_policy: QpackInsertPolicy,

    /// When encoder-stream string literals use Huffman coding.
    pub(crate) qpack_huffman: QpackHuffman,

    #[cfg(test)]
    pub(crate) send_settings: bool,

    /// HTTP/3 Settings
    pub settings: Settings,

    /// Maximum number of extension streams buffered awaiting a consumer.
    pub(crate) max_buffered_extension_streams: usize,

    /// An exact, caller-supplied SETTINGS frame.
    pub(crate) ordered_settings: Option<frame::Settings>,

    /// Peer SETTINGS received through TLS application settings.
    pub(crate) peer_settings: Option<frame::Settings>,

    /// Peer SETTINGS remembered from the connection that issued the session
    /// ticket this connection resumes with early data.
    pub(crate) remembered_settings: Option<frame::Settings>,
}

/// HTTP/3 Settings
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// Maximum dynamic table capacity this endpoint permits its peer to use.
    pub(crate) qpack_max_table_capacity: u64,

    /// Maximum number of request or push streams that may be QPACK-blocked.
    pub(crate) qpack_blocked_streams: u64,

    /// The MAX_FIELD_SECTION_SIZE in HTTP/3 refers to the maximum size of the dynamic table used in HPACK compression.
    /// HPACK is the compression algorithm used in HTTP/3 to reduce the size of the header fields in HTTP requests and responses.

    /// In HTTP/3, the MAX_FIELD_SECTION_SIZE is set to 12.
    /// This means that the dynamic table used for HPACK compression can have a maximum size of 2^12 bytes, which is 4KB.
    pub(crate) max_field_section_size: u64,

    /// https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-3.1
    /// Sets `SETTINGS_ENABLE_WEBTRANSPORT` if enabled
    pub(crate) enable_webtransport: bool,
    /// https://www.rfc-editor.org/info/rfc8441 defines an extended CONNECT method in Section 4,
    /// enabled by the SETTINGS_ENABLE_CONNECT_PROTOCOL parameter.
    /// That parameter is only defined for HTTP/2.
    /// for extended CONNECT in HTTP/3; instead, the SETTINGS_ENABLE_WEBTRANSPORT setting implies that an endpoint supports extended CONNECT.
    pub(crate) enable_extended_connect: bool,
    /// Enable HTTP Datagrams, see https://datatracker.ietf.org/doc/rfc9297/ for details
    pub(crate) enable_datagram: bool,
    /// The maximum number of concurrent streams that can be opened by the peer.
    pub(crate) max_webtransport_sessions: u64,
}

impl From<&frame::Settings> for Settings {
    fn from(settings: &frame::Settings) -> Self {
        let defaults: Self = Default::default();
        Self {
            qpack_max_table_capacity: settings
                .get(frame::SettingId::QPACK_MAX_TABLE_CAPACITY)
                .unwrap_or(defaults.qpack_max_table_capacity),
            qpack_blocked_streams: settings
                .get(frame::SettingId::QPACK_MAX_BLOCKED_STREAMS)
                .unwrap_or(defaults.qpack_blocked_streams),
            max_field_section_size: settings
                .get(frame::SettingId::MAX_HEADER_LIST_SIZE)
                .unwrap_or(defaults.max_field_section_size),
            enable_webtransport: settings
                .get(frame::SettingId::ENABLE_WEBTRANSPORT)
                .map(|value| value != 0)
                .unwrap_or(defaults.enable_webtransport),
            max_webtransport_sessions: settings
                .get(frame::SettingId::WEBTRANSPORT_MAX_SESSIONS)
                .unwrap_or(defaults.max_webtransport_sessions),
            enable_datagram: settings
                .get(frame::SettingId::H3_DATAGRAM)
                .map(|value| value != 0)
                .unwrap_or(defaults.enable_datagram),
            enable_extended_connect: settings
                .get(frame::SettingId::ENABLE_CONNECT_PROTOCOL)
                .map(|value| value != 0)
                .unwrap_or(defaults.enable_extended_connect),
        }
    }
}

impl TryFrom<Config> for frame::Settings {
    type Error = frame::SettingsError;
    fn try_from(value: Config) -> Result<Self, Self::Error> {
        if let Some(settings) = value.ordered_settings {
            return Ok(settings);
        }

        let mut settings = frame::Settings::default();

        let Config {
            send_grease,
            max_buffered_extension_streams: _,
            dynamic_qpack: _,
            defer_qpack_decoder_stream: _,
            qpack_decoder_stream_first: _,
            defer_qpack_encoder_stream: _,
            reserved_frame_after_settings: _,
            reserved_frame_shape: _,
            qpack_insert_policy: _,
            qpack_huffman: _,
            #[cfg(test)]
                send_settings: _,
            settings:
                Settings {
                    qpack_max_table_capacity,
                    qpack_blocked_streams,
                    max_field_section_size,
                    enable_webtransport,
                    enable_extended_connect,
                    enable_datagram,
                    max_webtransport_sessions,
                },
            ordered_settings: _,
            peer_settings: _,
            remembered_settings: _,
        } = value;

        if send_grease {
            //  Grease Settings (https://www.rfc-editor.org/rfc/rfc9114.html#name-defined-settings-parameters)
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
            //# Setting identifiers of the format 0x1f * N + 0x21 for non-negative
            //# integer values of N are reserved to exercise the requirement that
            //# unknown identifiers be ignored.  Such settings have no defined
            //# meaning.  Endpoints SHOULD include at least one such setting in their
            //# SETTINGS frame.

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
            //# Setting identifiers that were defined in [HTTP/2] where there is no
            //# corresponding HTTP/3 setting have also been reserved
            //# (Section 11.2.2).  These reserved settings MUST NOT be sent, and
            //# their receipt MUST be treated as a connection error of type
            //# H3_SETTINGS_ERROR.
            match settings.insert(frame::SettingId::grease(), 0) {
                Ok(_) => (),
                Err(_err) => {
                    #[cfg(feature = "tracing")]
                    tracing::warn!("Error when adding the grease Setting. Reason {}", _err);
                }
            }
        }

        if qpack_max_table_capacity != 0 {
            validate_local_qpack_max_table_capacity(qpack_max_table_capacity)?;
            settings.insert(
                frame::SettingId::QPACK_MAX_TABLE_CAPACITY,
                qpack_max_table_capacity,
            )?;
        }

        settings.insert(
            frame::SettingId::MAX_HEADER_LIST_SIZE,
            max_field_section_size,
        )?;
        if qpack_blocked_streams != 0 {
            settings.insert(
                frame::SettingId::QPACK_MAX_BLOCKED_STREAMS,
                qpack_blocked_streams,
            )?;
        }
        settings.insert(
            frame::SettingId::ENABLE_CONNECT_PROTOCOL,
            enable_extended_connect as u64,
        )?;
        settings.insert(
            frame::SettingId::ENABLE_WEBTRANSPORT,
            enable_webtransport as u64,
        )?;
        settings.insert(frame::SettingId::H3_DATAGRAM, enable_datagram as u64)?;
        settings.insert(
            frame::SettingId::WEBTRANSPORT_MAX_SESSIONS,
            max_webtransport_sessions,
        )?;

        Ok(settings)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            qpack_max_table_capacity: 0,
            qpack_blocked_streams: 0,
            max_field_section_size: VarInt::MAX.0,
            enable_webtransport: false,
            enable_extended_connect: false,
            enable_datagram: false,
            max_webtransport_sessions: 0,
        }
    }
}

impl Settings {
    /// https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-3.1
    /// Sets `SETTINGS_ENABLE_WEBTRANSPORT` if enabled
    pub fn enable_webtransport(&self) -> bool {
        self.enable_webtransport
    }

    /// Enable HTTP Datagrams, see https://datatracker.ietf.org/doc/rfc9297/ for details
    pub fn enable_datagram(&self) -> bool {
        self.enable_datagram
    }

    /// https://www.rfc-editor.org/info/rfc8441 defines an extended CONNECT method in Section 4,
    /// enabled by the SETTINGS_ENABLE_CONNECT_PROTOCOL parameter.
    /// That parameter is only defined for HTTP/2.
    /// for extended CONNECT in HTTP/3; instead, the SETTINGS_ENABLE_WEBTRANSPORT setting implies that an endpoint supports extended CONNECT.
    pub fn enable_extended_connect(&self) -> bool {
        self.enable_extended_connect
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            send_grease: true,
            max_buffered_extension_streams: usize::MAX,
            dynamic_qpack: false,
            defer_qpack_decoder_stream: false,
            qpack_decoder_stream_first: false,
            defer_qpack_encoder_stream: false,
            reserved_frame_after_settings: false,
            reserved_frame_shape: ReservedFrameShape::Neqo,
            qpack_insert_policy: QpackInsertPolicy::EveryField,
            qpack_huffman: QpackHuffman::WhenShorter,
            #[cfg(test)]
            send_settings: true,
            settings: Default::default(),
            ordered_settings: None,
            peer_settings: None,
            remembered_settings: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_settings_default_to_zero() {
        let settings = Settings::default();

        assert_eq!(settings.qpack_max_table_capacity, 0);
        assert_eq!(settings.qpack_blocked_streams, 0);
    }

    #[test]
    fn dynamic_qpack_is_disabled_by_default() {
        assert!(!Config::default().dynamic_qpack);
    }

    #[test]
    fn qpack_decoder_stream_is_eager_by_default() {
        assert!(!Config::default().defer_qpack_decoder_stream);
    }

    #[test]
    fn qpack_encoder_stream_is_eager_and_opened_first_by_default() {
        let config = Config::default();
        assert!(!config.qpack_decoder_stream_first);
        assert!(!config.defer_qpack_encoder_stream);
    }

    #[test]
    fn control_stream_reserved_frame_is_disabled_by_default() {
        assert!(!Config::default().reserved_frame_after_settings);
    }

    #[test]
    fn qpack_encoder_policies_default_to_the_existing_behavior() {
        let config = Config::default();
        assert_eq!(config.qpack_insert_policy, QpackInsertPolicy::EveryField);
        assert_eq!(config.qpack_huffman, QpackHuffman::WhenShorter);
    }

    #[test]
    fn maximum_qpack_settings_round_trip_through_frame_view() {
        let mut config = Config {
            send_grease: false,
            ..Config::default()
        };
        config.settings.qpack_max_table_capacity = (1 << 30) - 1;
        config.settings.qpack_blocked_streams = VarInt::MAX.0;

        let frame = frame::Settings::try_from(config).unwrap();
        assert_eq!(
            frame.get(frame::SettingId::QPACK_MAX_TABLE_CAPACITY),
            Some((1 << 30) - 1)
        );
        assert_eq!(
            frame.get(frame::SettingId::QPACK_MAX_BLOCKED_STREAMS),
            Some(VarInt::MAX.0)
        );

        let settings = Settings::from(&frame);
        assert_eq!(settings.qpack_max_table_capacity, (1 << 30) - 1);
        assert_eq!(settings.qpack_blocked_streams, VarInt::MAX.0);
    }

    #[test]
    fn qpack_settings_reject_values_outside_quic_varint_range() {
        let mut config = Config::default();
        config.settings.qpack_max_table_capacity = 1 << 30;
        assert_eq!(
            frame::Settings::try_from(config),
            Err(frame::SettingsError::InvalidSettingValue(0x1, 1 << 30))
        );

        let mut config = Config::default();
        config.settings.qpack_max_table_capacity = 1 << 62;
        assert_eq!(
            frame::Settings::try_from(config),
            Err(frame::SettingsError::InvalidSettingValue(0x1, 1 << 62))
        );

        let mut config = Config::default();
        config.settings.qpack_blocked_streams = 1 << 62;
        assert_eq!(
            frame::Settings::try_from(config),
            Err(frame::SettingsError::InvalidSettingValue(0x7, 1 << 62))
        );
    }
}
