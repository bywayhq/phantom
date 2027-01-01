//! HTTP/3 client builder

use std::{
    fmt,
    io::Cursor,
    marker::PhantomData,
    sync::{atomic::AtomicUsize, Arc},
};

use bytes::{Buf, Bytes};

use crate::{
    config::{Config, QpackHuffman, QpackInsertPolicy},
    connection::ConnectionInner,
    error::ConnectionError,
    proto::frame::{self, SettingsError},
    quic::{self},
    shared_state::SharedState,
};

use super::connection::{Connection, SendRequest};

/// An invalid HTTP/3 application-settings payload received through TLS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplicationSettingsError {
    /// The payload contains an incomplete or malformed HTTP/3 frame.
    Malformed,
    /// The payload contains a frame forbidden in application settings.
    ForbiddenFrame,
    /// The payload contains more than one SETTINGS frame.
    MultipleSettings,
    /// The SETTINGS frame is semantically invalid.
    Settings(SettingsError),
}

impl fmt::Display for ApplicationSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => formatter.write_str("malformed HTTP/3 application settings"),
            Self::ForbiddenFrame => {
                formatter.write_str("HTTP/3 application settings contain a forbidden frame")
            }
            Self::MultipleSettings => {
                formatter.write_str("HTTP/3 application settings contain multiple SETTINGS frames")
            }
            Self::Settings(error) => write!(formatter, "invalid HTTP/3 settings: {error}"),
        }
    }
}

impl std::error::Error for ApplicationSettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Settings(error) => Some(error),
            _ => None,
        }
    }
}

/// Decodes an HTTP/3 application-settings payload received through TLS.
///
/// Returns the payload's SETTINGS frame, or `None` when the payload is empty
/// or carries only unknown frames.
pub(crate) fn decode_application_settings(
    payload: &[u8],
) -> Result<Option<frame::Settings>, ApplicationSettingsError> {
    let mut payload = Cursor::new(payload);
    let mut settings = None;
    while payload.has_remaining() {
        match frame::Frame::decode(&mut payload) {
            Ok(frame::Frame::Settings(value)) if settings.is_none() => settings = Some(value),
            Ok(frame::Frame::Settings(_)) => {
                return Err(ApplicationSettingsError::MultipleSettings);
            }
            Ok(_) | Err(frame::FrameError::UnsupportedFrame(_)) => {
                return Err(ApplicationSettingsError::ForbiddenFrame);
            }
            Err(frame::FrameError::UnknownFrame {
                ty: 0x4d | 0xf0700 | 0xf0701,
                ..
            }) => {
                return Err(ApplicationSettingsError::ForbiddenFrame);
            }
            Err(frame::FrameError::UnknownFrame { len, .. }) => {
                // The decoder consumes only an unknown frame's header.
                match usize::try_from(len) {
                    Ok(len) if len <= payload.remaining() => payload.advance(len),
                    _ => return Err(ApplicationSettingsError::Malformed),
                }
            }
            Err(frame::FrameError::Settings(error)) => {
                return Err(ApplicationSettingsError::Settings(error));
            }
            Err(_) => return Err(ApplicationSettingsError::Malformed),
        }
    }
    Ok(settings)
}

/// Start building a new HTTP/3 client
pub fn builder() -> Builder {
    Builder::new()
}

/// Create a new HTTP/3 client with default settings
pub async fn new<C, O>(
    conn: C,
) -> Result<(Connection<C, Bytes>, SendRequest<O, Bytes>), ConnectionError>
where
    C: quic::Connection<Bytes, OpenStreams = O>,
    C::SendStream: quic::SendStreamUnframed<Bytes>,
    O: quic::OpenStreams<Bytes, SendStream = C::SendStream>,
{
    //= https://www.rfc-editor.org/rfc/rfc9114#section-3.3
    //= type=implication
    //# Clients SHOULD NOT open more than one HTTP/3 connection to a given IP
    //# address and UDP port, where the IP address and port might be derived
    //# from a URI, a selected alternative service ([ALTSVC]), a configured
    //# proxy, or name resolution of any of these.
    Builder::new().build(conn).await
}

/// HTTP/3 client builder
///
/// Set the configuration for a new client.
///
/// # Examples
/// ```rust
/// # use h3::quic;
/// # async fn doc<C, O, B>(quic: C)
/// # where
/// #   C: quic::Connection<B, OpenStreams = O>,
/// #   C::SendStream: quic::SendStreamUnframed<B>,
/// #   O: quic::OpenStreams<B, SendStream = C::SendStream>,
/// #   B: bytes::Buf,
/// # {
/// let h3_conn = h3::client::builder()
///     .max_field_section_size(8192)
///     .build(quic)
///     .await
///     .expect("Failed to build connection");
/// # }
/// ```
pub struct Builder {
    config: Config,
}

impl Builder {
    pub(super) fn new() -> Self {
        Builder {
            config: Default::default(),
        }
    }

    // Not public API, just used in unit tests
    #[doc(hidden)]
    #[cfg(test)]
    pub fn send_settings(&mut self, value: bool) -> &mut Self {
        self.config.send_settings = value;
        self
    }

    /// Limits accepted extension streams buffered while waiting to be claimed by a consumer.
    ///
    /// The limit is shared across the connection and currently applies to WebTransport
    /// unidirectional streams. Claimed streams no longer count towards this limit.
    /// Excess streams are rejected using the extension's error code.
    ///
    /// Defaults to `usize::MAX`, effectively unlimited. Configure a finite limit when
    /// enabling extensions that buffer incoming streams. A value of zero disables
    /// buffering. This is a local resource limit and is not advertised to the peer
    /// in HTTP/3 SETTINGS.
    pub fn max_buffered_extension_streams(&mut self, value: usize) -> &mut Self {
        self.config.max_buffered_extension_streams = value;
        self
    }

    /// Set the maximum header size this client is willing to accept
    ///
    /// See [header size constraints] section of the specification for details.
    ///
    /// [header size constraints]: https://www.rfc-editor.org/rfc/rfc9114.html#name-header-size-constraints
    pub fn max_field_section_size(&mut self, value: u64) -> &mut Self {
        self.config.settings.max_field_section_size = value;
        self
    }

    /// Just like in HTTP/2, HTTP/3 also uses the concept of "grease"
    /// to prevent potential interoperability issues in the future.
    /// In HTTP/3, the concept of grease is used to ensure that the protocol can evolve
    /// and accommodate future changes without breaking existing implementations.
    pub fn send_grease(&mut self, enabled: bool) -> &mut Self {
        self.config.send_grease = enabled;
        self
    }

    /// Replaces the generated SETTINGS frame with the supplied entries.
    ///
    /// Identifier and value pairs are emitted in slice order using the
    /// shortest QUIC variable-length integer encoding. Automatic GREASE and
    /// the other setting builder methods do not alter an explicit list, so
    /// call this after configuring those options.
    ///
    /// The list is rejected if it contains duplicate or forbidden
    /// identifiers, values outside the QUIC variable-length integer range, or
    /// invalid values for settings with constrained domains.
    pub fn ordered_settings(&mut self, entries: &[(u64, u64)]) -> Result<&mut Self, SettingsError> {
        let settings = frame::Settings::from_ordered(entries)?;
        let semantic_settings: crate::config::Settings = (&settings).into();
        crate::config::validate_local_qpack_max_table_capacity(
            semantic_settings.qpack_max_table_capacity,
        )?;
        self.config.settings = semantic_settings;
        self.config.ordered_settings = Some(settings);
        Ok(self)
    }

    /// Applies peer HTTP/3 SETTINGS received through TLS application settings.
    ///
    /// An empty payload negotiates application settings without replacing the
    /// peer's required control-stream SETTINGS. Unknown frames are ignored.
    /// At most one SETTINGS frame is accepted.
    pub fn peer_application_settings(
        &mut self,
        payload: &[u8],
    ) -> Result<&mut Self, ApplicationSettingsError> {
        self.config.peer_settings = decode_application_settings(payload)?;
        Ok(self)
    }

    /// Starts the connection from peer SETTINGS remembered from an earlier
    /// connection, for a client that resumes with early (0-RTT) data.
    ///
    /// `payload` is a SETTINGS frame as returned by
    /// [`Connection::peer_settings_to_remember`] on the connection that
    /// received the session ticket. It is validated as
    /// [`Self::peer_application_settings`] validates its payload; an empty
    /// payload remembers nothing.
    ///
    /// The remembered values initialize the peer semantic view and the QPACK
    /// encoder before the peer's SETTINGS arrive (RFC 9114, section 7.2.4.2),
    /// so a dynamic QPACK request can be encoded at once. They do not replace
    /// the control stream's required SETTINGS frame. Later SETTINGS, from the
    /// control stream or from application settings, must stay compatible
    /// with them: a remembered nonzero QPACK table capacity must be repeated
    /// exactly (RFC 9204, section 3.2.3); a remembered QPACK blocked-stream
    /// limit, field-section limit, or WebTransport session limit must not be
    /// omitted or reduced; and a remembered enabled extension setting must
    /// not be omitted or disabled. A violation closes the connection with
    /// `H3_SETTINGS_ERROR`.
    pub fn remembered_peer_settings(
        &mut self,
        payload: &[u8],
    ) -> Result<&mut Self, ApplicationSettingsError> {
        self.config.remembered_settings = decode_application_settings(payload)?;
        Ok(self)
    }

    /// Indicates that the client supports HTTP/3 datagrams
    ///
    /// See: <https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1>
    pub fn enable_datagram(&mut self, enabled: bool) -> &mut Self {
        self.config.settings.enable_datagram = enabled;
        self
    }

    /// Enables the extended CONNECT protocol required for various HTTP/3 extensions.
    pub fn enable_extended_connect(&mut self, value: bool) -> &mut Self {
        self.config.settings.enable_extended_connect = value;
        self
    }

    /// Enables stateful QPACK encoding for request fields.
    ///
    /// When enabled, requests wait for the peer's SETTINGS frame, or for
    /// remembered or application settings that stand in for it, and the
    /// encoder stream before publishing a dependent HEADERS frame. The default
    /// remains stateless request encoding.
    pub fn enable_dynamic_qpack(&mut self, enabled: bool) -> &mut Self {
        self.config.dynamic_qpack = enabled;
        self
    }

    /// Defers the local QPACK decoder stream type until feedback is available.
    ///
    /// The stream is still reserved during connection setup, so its identifier
    /// and critical-stream lifecycle remain unchanged.
    pub fn defer_qpack_decoder_stream(&mut self, enabled: bool) -> &mut Self {
        self.config.defer_qpack_decoder_stream = enabled;
        self
    }

    /// Opens the local QPACK decoder stream before the encoder stream.
    ///
    /// By default the client opens its control stream, then its encoder
    /// stream, then its decoder stream, so on QUIC they are client streams 2,
    /// 6, and 10. When enabled, the decoder stream is opened second and the
    /// encoder stream third, so the encoder stream is client stream 10.
    pub fn qpack_decoder_stream_first(&mut self, enabled: bool) -> &mut Self {
        self.config.qpack_decoder_stream_first = enabled;
        self
    }

    /// Defers the local QPACK encoder stream type until the first field
    /// section that is prepared while encoder instructions are queued.
    ///
    /// The stream is still reserved during connection setup, so its identifier
    /// and critical-stream lifecycle remain unchanged. Instructions queued
    /// before any field section, such as the dynamic table capacity, are
    /// held. With that field section, the type and every queued instruction,
    /// its own inserts included, are written ahead of its HEADERS. A
    /// connection that prepares no field section, or never queues an
    /// instruction, never writes to the stream.
    pub fn defer_qpack_encoder_stream(&mut self, enabled: bool) -> &mut Self {
        self.config.defer_qpack_encoder_stream = enabled;
        self
    }

    /// Chooses which request fields the stateful QPACK encoder inserts into
    /// the peer's dynamic table.
    ///
    /// It applies only with [`Self::enable_dynamic_qpack`]. The default,
    /// [`QpackInsertPolicy::EveryField`], keeps the existing encoding.
    /// [`QpackInsertPolicy::UnmatchedNames`] also starts each field section
    /// at a Base equal to the table's insert count, so that section's own
    /// inserts are referenced with post-base indexes.
    pub fn qpack_insert_policy(&mut self, policy: QpackInsertPolicy) -> &mut Self {
        self.config.qpack_insert_policy = policy;
        self
    }

    /// Chooses when string literals on the QPACK encoder stream use Huffman
    /// coding. It applies only with [`Self::enable_dynamic_qpack`].
    pub fn qpack_huffman(&mut self, huffman: QpackHuffman) -> &mut Self {
        self.config.qpack_huffman = huffman;
        self
    }

    /// Follows the SETTINGS frame on the control stream with one reserved
    /// frame, in the same write.
    ///
    /// The frame type has the reserved form `0x1f * N + 0x21` (RFC 9114,
    /// section 7.2.8) with `N` taken from the upper 57 bits of a random
    /// 64-bit value, and the payload holds zero to seven random bytes. This
    /// is independent of [`Self::send_grease`], which controls the reserved
    /// setting, the reserved stream, and reserved frames on request streams.
    pub fn reserved_frame_after_settings(&mut self, enabled: bool) -> &mut Self {
        self.config.reserved_frame_after_settings = enabled;
        self
    }

    /// Sets how the frame of [`Self::reserved_frame_after_settings`] is
    /// drawn. The default is [`ReservedFrameShape::Neqo`](super::ReservedFrameShape::Neqo).
    pub fn reserved_frame_shape(&mut self, shape: super::ReservedFrameShape) -> &mut Self {
        self.config.reserved_frame_shape = shape;
        self
    }

    /// Create a new HTTP/3 client from a `quic` connection
    pub async fn build<C, O, B>(
        &mut self,
        quic: C,
    ) -> Result<(Connection<C, B>, SendRequest<O, B>), ConnectionError>
    where
        C: quic::Connection<B, OpenStreams = O>,
        C::SendStream: quic::SendStreamUnframed<B>,
        // `quic::Connection` already requires this of its opener. Naming it
        // lets the request sender share the connection's control stream.
        O: quic::OpenStreams<B, SendStream = C::SendStream>,
        B: Buf,
    {
        let open = quic.opener();
        let shared = SharedState::default();

        let conn_state = Arc::new(shared);

        let mut inner = ConnectionInner::new(quic, conn_state.clone(), self.config).await?;
        let qpack_decoder = inner.qpack_decoder();
        let outbound_qpack = inner.take_outbound_qpack_sender();
        let send_request = SendRequest {
            open,
            control_send: inner.control_send(),
            conn_state,
            qpack_decoder,
            max_field_section_size: self.config.settings.max_field_section_size,
            sender_count: Arc::new(AtomicUsize::new(1)),
            send_grease_frame: self.config.send_grease,
            outbound_qpack,
            _buf: PhantomData,
        };

        Ok((
            Connection {
                inner,
                sent_closing: None,
                recv_closing: None,
            },
            send_request,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        proto::{coding::Encode, frame::Settings},
        stream::UniStreamHeader,
    };

    const CHROME_SETTINGS: [(u64, u64); 5] = [
        (0x1, 65_536),
        (0x6, 262_144),
        (0x7, 100),
        (0x33, 1),
        (47_398_610_487, 289_824_385),
    ];

    fn configured_settings(builder: &Builder) -> Settings {
        Settings::try_from(builder.config).expect("builder settings must be valid")
    }

    #[test]
    fn dynamic_qpack_is_explicitly_enabled() {
        let mut builder = Builder::new();
        assert!(!builder.config.dynamic_qpack);
        builder.enable_dynamic_qpack(true);
        assert!(builder.config.dynamic_qpack);
    }

    #[test]
    fn qpack_decoder_stream_can_be_deferred() {
        let mut builder = Builder::new();
        assert!(!builder.config.defer_qpack_decoder_stream);
        builder.defer_qpack_decoder_stream(true);
        assert!(builder.config.defer_qpack_decoder_stream);
    }

    #[test]
    fn qpack_stream_order_and_encoder_stream_type_can_follow_chromium() {
        let mut builder = Builder::new();
        builder
            .qpack_decoder_stream_first(true)
            .defer_qpack_encoder_stream(true);
        assert!(builder.config.qpack_decoder_stream_first);
        assert!(builder.config.defer_qpack_encoder_stream);
    }

    fn settings_frame_bytes(builder: &Builder) -> Vec<u8> {
        let settings = configured_settings(builder);
        let mut bytes = Vec::new();
        settings.encode(&mut bytes);
        bytes
    }

    #[test]
    fn generated_settings_bytes_are_unchanged_without_override() {
        let mut builder = Builder::new();
        builder.send_grease(false);

        assert_eq!(
            settings_frame_bytes(&builder),
            [
                0x04, 0x17, 0x06, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x08, 0x00, 0xab,
                0x60, 0x37, 0x42, 0x00, 0x33, 0x00, 0xab, 0x60, 0x37, 0x43, 0x00,
            ]
        );
        assert!(builder.config.ordered_settings.is_none());
    }

    #[test]
    fn retained_chrome_settings_keep_entry_order_and_varint_widths() {
        let mut builder = Builder::new();
        builder
            .ordered_settings(&CHROME_SETTINGS)
            .expect("retained Chrome settings must be valid");

        assert_eq!(builder.config.settings.qpack_max_table_capacity, 65_536);
        assert_eq!(builder.config.settings.qpack_blocked_streams, 100);

        let settings = configured_settings(&builder);
        let mut bytes = Vec::new();
        UniStreamHeader::Control(settings).encode(&mut bytes);

        assert_eq!(
            bytes,
            [
                0x00, 0x04, 0x1b, 0x01, 0x80, 0x01, 0x00, 0x00, 0x06, 0x80, 0x04, 0x00, 0x00, 0x07,
                0x40, 0x64, 0x33, 0x01, 0xc0, 0x00, 0x00, 0x0b, 0x09, 0x2d, 0x66, 0x37, 0x91, 0x46,
                0x5e, 0x81,
            ]
        );
    }

    #[test]
    fn peer_application_settings_preserve_empty_and_valid_settings() {
        let mut builder = Builder::new();
        builder.send_grease(false);
        let local_settings = settings_frame_bytes(&builder);
        builder
            .peer_application_settings(&[])
            .expect("empty application settings must be valid");
        assert!(builder.config.peer_settings.is_none());

        builder
            .peer_application_settings(&[0x04, 0x04, 0x01, 0x20, 0x07, 0x02])
            .expect("one SETTINGS frame must be valid");
        let settings: crate::config::Settings = builder
            .config
            .peer_settings
            .as_ref()
            .expect("peer settings must be retained")
            .into();
        assert_eq!(settings.qpack_max_table_capacity, 32);
        assert_eq!(settings.qpack_blocked_streams, 2);
        assert_eq!(settings_frame_bytes(&builder), local_settings);
    }

    #[test]
    fn peer_application_settings_reject_invalid_frame_sequences() {
        for (payload, expected) in [
            (&[0x04, 0x02, 0x01][..], ApplicationSettingsError::Malformed),
            (&[0x00, 0x00][..], ApplicationSettingsError::ForbiddenFrame),
            (
                &[0x04, 0x00, 0x04, 0x00][..],
                ApplicationSettingsError::MultipleSettings,
            ),
            (
                &[0x04, 0x02, 0x02, 0x00][..],
                ApplicationSettingsError::Settings(SettingsError::InvalidSettingId(0x02)),
            ),
            (
                &[0x04, 0x04, 0x01, 0x00, 0x01, 0x01][..],
                ApplicationSettingsError::Settings(SettingsError::Repeated(0x01)),
            ),
            (
                &[0x04, 0x04, 0x21, 0x00, 0x21, 0x01][..],
                ApplicationSettingsError::Settings(SettingsError::Repeated(0x21)),
            ),
            (
                &[0x40, 0x4d, 0x00][..],
                ApplicationSettingsError::ForbiddenFrame,
            ),
            (
                &[0x80, 0x0f, 0x07, 0x00, 0x00][..],
                ApplicationSettingsError::ForbiddenFrame,
            ),
            (
                &[0x80, 0x0f, 0x07, 0x01, 0x00][..],
                ApplicationSettingsError::ForbiddenFrame,
            ),
        ] {
            let mut builder = Builder::new();
            assert_eq!(
                builder.peer_application_settings(payload).err(),
                Some(expected)
            );
        }

        let mut builder = Builder::new();
        builder
            .peer_application_settings(&[0x21, 0x00, 0x04, 0x00, 0x40, 0x5f, 0x00])
            .expect("unknown frames around SETTINGS must be ignored");
        assert!(builder.config.peer_settings.is_some());
    }

    #[test]
    fn remembered_peer_settings_are_validated_and_kept_apart_from_application_settings() {
        let mut builder = Builder::new();
        builder
            .remembered_peer_settings(&[])
            .expect("an empty payload remembers nothing");
        assert!(builder.config.remembered_settings.is_none());
        assert_eq!(
            builder.remembered_peer_settings(&[0x04, 0x02, 0x01]).err(),
            Some(ApplicationSettingsError::Malformed)
        );
        assert_eq!(
            builder.remembered_peer_settings(&[0x00, 0x00]).err(),
            Some(ApplicationSettingsError::ForbiddenFrame)
        );

        builder
            .remembered_peer_settings(&[0x04, 0x04, 0x01, 0x20, 0x07, 0x02])
            .expect("one SETTINGS frame must be valid");
        let settings: crate::config::Settings = builder
            .config
            .remembered_settings
            .as_ref()
            .expect("remembered settings must be retained")
            .into();
        assert_eq!(settings.qpack_max_table_capacity, 32);
        assert_eq!(settings.qpack_blocked_streams, 2);
        assert!(builder.config.peer_settings.is_none());
    }

    #[test]
    fn ordered_settings_reject_duplicates_and_forbidden_identifiers() {
        let mut builder = Builder::new();
        assert_eq!(
            builder.ordered_settings(&[(0x1, 0), (0x1, 1)]).err(),
            Some(SettingsError::Repeated(0x1))
        );

        for identifier in [0x0, 0x2, 0x3, 0x4, 0x5] {
            assert_eq!(
                builder.ordered_settings(&[(identifier, 0)]).err(),
                Some(SettingsError::InvalidSettingId(identifier))
            );
        }
    }

    #[test]
    fn ordered_settings_reject_out_of_range_and_constrained_values() {
        let mut builder = Builder::new();
        let out_of_range = 1 << 62;

        assert_eq!(
            builder.ordered_settings(&[(out_of_range, 0)]).err(),
            Some(SettingsError::InvalidSettingId(out_of_range))
        );
        assert_eq!(
            builder.ordered_settings(&[(0x1, 1 << 30)]).err(),
            Some(SettingsError::InvalidSettingValue(0x1, 1 << 30))
        );
        assert_eq!(
            builder.ordered_settings(&[(0x7, out_of_range)]).err(),
            Some(SettingsError::InvalidSettingValue(0x7, out_of_range))
        );

        for identifier in [0x8, 0x33, 0x2b60_3742, 0xffd277] {
            assert_eq!(
                builder.ordered_settings(&[(identifier, 2)]).err(),
                Some(SettingsError::InvalidSettingValue(identifier, 2))
            );
        }

        let too_many = [
            (0x21, 0),
            (0x40, 0),
            (0x5f, 0),
            (0x7e, 0),
            (0x9d, 0),
            (0xbc, 0),
            (0xdb, 0),
            (0xfa, 0),
            (0x119, 0),
        ];
        assert_eq!(
            builder.ordered_settings(&too_many).err(),
            Some(SettingsError::Exceeded)
        );
    }
}
