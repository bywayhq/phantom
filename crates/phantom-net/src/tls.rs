//! BoringSSL-backed TLS connection setup.
//!
//! This module translates backend-neutral, ordered TLS settings into BoringSSL
//! configuration. The backend stays private so higher layers do not depend on
//! BoringSSL types.

use std::{
    error::Error as StdError,
    fmt, io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

#[cfg(feature = "https-records")]
use std::sync::atomic::{AtomicBool, Ordering};

use btls::{
    error::ErrorStack,
    hash::{Hasher, MessageDigest},
    ssl::{
        SslConnector as BoringConnector, SslContext, SslContextBuilder, SslMethod, SslOptions,
        SslVerifyMode, SslVersion,
    },
    x509::{
        X509,
        store::{X509Store, X509StoreBuilder},
    },
};
use phantom_profile::{
    AlpsSettings, CipherSuite, ClientProfile, EchGreaseAead, EchGreasePayloadLength,
    InvalidTlsSettings, NamedGroup, TlsSettings, TlsVersion, TrustAnchorIds,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_btls::SslStream as BoringStream;
use tracing::{Instrument, Span, debug, debug_span, field};

pub use self::client_certificate::{
    ClientCertificate, ClientCertificateError, ClientCertificateErrorKind,
};
use self::configuration::extension_order_trace_name;
#[cfg(test)]
use self::configuration::require_supported;
pub(crate) use self::early_data::{EarlyDataFailure, EarlyDataWait};
pub use self::server_pins::{InvalidServerSpkiPins, ServerSpkiPins};
pub(crate) use self::session_cache::{
    FrozenTlsSessionCache, MixedSessionOwner, MixedSessionStoreExport, MixedSessionStoreHeader,
    PreparedMixedSessionReplacement, PreparedTlsSessionReplacement, RetiredMixedSessionStores,
    RetiredTlsSessionReplacements, RetiredTlsTicketPublications, TlsSessionCache,
    TlsSessionCompatibility, TlsSessionControl, TlsSessionOwner, capture_mixed_stores,
    replace_mixed_stores,
};
use self::{early_data::EarlyData, session_cache::TicketOrder};

mod client_certificate;
mod client_hello;
pub use client_hello::preview_client_hello;
mod compression;
mod configuration;
mod early_data;
#[cfg(feature = "keylog")]
pub(crate) mod key_log;
mod server_pins;
mod session_cache;

fn bundled_server_roots<'a>() -> impl ExactSizeIterator<Item = &'a [u8]> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(AsRef::as_ref)
}

fn bundled_certificates() -> Result<&'static [X509], TlsError> {
    static CERTIFICATES: OnceLock<Vec<X509>> = OnceLock::new();
    if let Some(certificates) = CERTIFICATES.get() {
        return Ok(certificates);
    }
    let certificates = bundled_server_roots()
        .enumerate()
        .map(|(index, der)| {
            X509::from_der(der).map_err(|error| TlsError::root_certificate(index, error))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CERTIFICATES.get_or_init(|| certificates))
}

struct TrustRoots<I> {
    bundled: bool,
    additional: I,
}

impl<'a, I: IntoIterator<Item = &'a [u8]>> TrustRoots<I> {
    fn into_store(self) -> Result<X509Store, TlsError> {
        // Never publish a custom anchor or an empty, verification-disabled store.
        static DEFAULT_STORE: OnceLock<X509Store> = OnceLock::new();
        let mut additional = self.additional.into_iter().peekable();
        let share = self.bundled && additional.peek().is_none();
        if share && let Some(store) = DEFAULT_STORE.get() {
            return Ok(store.clone());
        }

        let mut root_store = X509StoreBuilder::new()
            .map_err(|error| TlsError::trust_store("failed to create trust store", error))?;
        let bundled = if self.bundled {
            bundled_certificates()?
        } else {
            &[]
        };
        for (index, certificate) in bundled.iter().enumerate() {
            root_store
                .add_cert(certificate)
                .map_err(|error| TlsError::root_certificate(index, error))?;
        }
        for (offset, der) in additional.enumerate() {
            let index = bundled.len() + offset;
            let certificate =
                X509::from_der(der).map_err(|error| TlsError::root_certificate(index, error))?;
            root_store
                .add_cert(certificate)
                .map_err(|error| TlsError::root_certificate(index, error))?;
        }

        let store = root_store.build();
        if share {
            Ok(DEFAULT_STORE.get_or_init(|| store).clone())
        } else {
            Ok(store)
        }
    }
}

/// Returns a versioned content identity of the ordered bundled DER roots.
///
/// This is only trust-store content identity. It does not bind verification
/// policy, additional roots, a server, route or authenticated session.
///
/// # Errors
///
/// Returns a backend hashing failure or an unrepresentable framing length.
pub fn bundled_server_root_identity() -> Result<[u8; 32], TlsError> {
    static IDENTITY: OnceLock<[u8; 32]> = OnceLock::new();
    if let Some(identity) = IDENTITY.get() {
        return Ok(*identity);
    }
    let identity = root_content_identity(bundled_server_roots())?;
    Ok(*IDENTITY.get_or_init(|| identity))
}

fn root_content_identity<'a>(
    roots: impl ExactSizeIterator<Item = &'a [u8]>,
) -> Result<[u8; 32], TlsError> {
    const FIELD: &str = "bundled server root identity";
    let mut digest =
        Hasher::new(MessageDigest::sha256()).map_err(|error| TlsError::backend(FIELD, error))?;
    let mut update = |bytes: &[u8]| {
        digest
            .update(bytes)
            .map_err(|error| TlsError::backend(FIELD, error))
    };
    update(b"phantom-ticket-bundled-roots-v1")?;
    update(
        &u64::try_from(roots.len())
            .map_err(|_| TlsError::configuration(FIELD, "root count exceeds framing range"))?
            .to_be_bytes(),
    )?;
    for root in roots {
        update(
            &u64::try_from(root.len())
                .map_err(|_| TlsError::configuration(FIELD, "root length exceeds framing range"))?
                .to_be_bytes(),
        )?;
        update(root)?;
    }
    let result = digest
        .finish()
        .map_err(|error| TlsError::backend(FIELD, error))?;
    result
        .as_ref()
        .try_into()
        .map_err(|_| TlsError::configuration(FIELD, "SHA-256 returned an invalid digest length"))
}

#[cfg(test)]
mod bundled_roots_tests {
    use super::*;

    #[test]
    fn only_the_unmodified_bundled_store_is_shared() -> Result<(), TlsError> {
        let store = |bundled| {
            TrustRoots {
                bundled,
                additional: std::iter::empty(),
            }
            .into_store()
        };
        let first = store(true)?;
        let second = store(true)?;
        let empty = store(false)?;
        assert!(std::ptr::eq(&*first, &*second));
        assert!(!std::ptr::eq(&*first, &*empty));
        assert!(
            TrustRoots {
                bundled: true,
                additional: [b"invalid".as_slice()]
            }
            .into_store()
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn shared_certificates_preserve_the_bundled_roots_in_order() -> Result<(), Box<dyn StdError>> {
        let certificates = bundled_certificates()?;
        assert!(std::ptr::eq(certificates, bundled_certificates()?));
        assert_eq!(certificates.len(), bundled_server_roots().len());
        for (certificate, der) in certificates.iter().zip(bundled_server_roots()) {
            assert_eq!(certificate.to_der()?, der);
        }
        Ok(())
    }

    #[test]
    fn bundled_root_identity_uses_actual_ordered_der_framing() -> Result<(), TlsError> {
        let roots: Vec<_> = bundled_server_roots().collect();
        let mut framed = b"phantom-ticket-bundled-roots-v1".to_vec();
        framed.extend_from_slice(&(roots.len() as u64).to_be_bytes());
        for root in roots {
            framed.extend_from_slice(&(root.len() as u64).to_be_bytes());
            framed.extend_from_slice(root);
        }
        assert_eq!(bundled_server_root_identity()?, btls::sha::sha256(&framed));
        Ok(())
    }

    #[test]
    fn root_identity_binds_order_count_and_der_boundaries() -> Result<(), TlsError> {
        let identity = |values: &[&[u8]]| root_content_identity(values.iter().copied());
        assert_ne!(identity(&[b"a", b"bc"])?, identity(&[b"ab", b"c"])?);
        assert_ne!(identity(&[b"a", b"b"])?, identity(&[b"b", b"a"])?);
        assert_ne!(identity(&[])?, identity(&[b""])?);
        assert_ne!(identity(&[b"a"])?, identity(&[b"b"])?);
        Ok(())
    }
}

/// Policy for authenticating a TLS server certificate.
///
/// TLS versions come from the profile. Browser recipes use TLS 1.2 or later.
/// TLS 1.0/1.1 require a custom TCP profile with an explicit
/// [`TlsSettings::versions`] range and compatible ciphers. QUIC requires TLS 1.3.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ServerAuthentication {
    /// Verify the certificate chain and the requested server name.
    ///
    /// This does not check certificate revocation or enforce Certificate
    /// Transparency. Requesting OCSP staples or signed certificate timestamps
    /// does not enable these checks.
    #[default]
    WebPki,
    /// Accept any server certificate, without chain or name verification.
    ///
    /// Anyone on the path can then read and change the connection, and
    /// receives the client certificate and every cookie sent on it. This is
    /// for controlled protocol conformance and diagnostics only. Server Name
    /// Indication is still sent. Requires the `danger-disable-verification`
    /// feature.
    #[cfg(feature = "danger-disable-verification")]
    DangerDisabled,
}

impl ServerAuthentication {
    /// Whether this policy verifies the server's certificate chain and name.
    #[must_use]
    pub const fn verifies(self) -> bool {
        match self {
            Self::WebPki => true,
            #[cfg(feature = "danger-disable-verification")]
            Self::DangerDisabled => false,
        }
    }

    const fn trace_name(self) -> &'static str {
        if self.verifies() {
            "webpki"
        } else {
            "disabled"
        }
    }
}

/// A reusable TLS connector with a validated immutable configuration.
#[derive(Clone)]
pub(crate) struct TlsConnector {
    backend: BoringConnector,
    server_authentication: ServerAuthentication,
    peer_role: crate::connection_diagnostics::TlsPeerRole,
    alpn_wire: Arc<[u8]>,
    alps: Option<Arc<AlpsSettings>>,
    tls13_key_shares: Option<Arc<[NamedGroup]>>,
    ech_grease: bool,
    ech_grease_payload_length: EchGreasePayloadLength,
    ech_grease_aeads: Box<[EchGreaseAead]>,
    /// A trust anchor ID list whose order each connection draws; fixed and
    /// per-client lists are set on the context instead.
    per_connection_trust_anchors: Option<Arc<TrustAnchorIds>>,
    ech_from_https_records: bool,
    close_notify: bool,
    scoped_sessions_enabled: bool,
    session_tickets: phantom_profile::SessionTickets,
    session_ticket_order: TicketOrder,
    session_ticket_extension_when_resuming: bool,
    /// `TlsSettings::tcp_early_data`, kept only when scoped sessions keep the
    /// early-data capability their server granted.
    early_data: bool,
    session_cache: Option<TlsSessionCache>,
    session_cache_compatibility: TlsSessionCompatibility,
    client_certificate: Option<ClientCertificate>,
    #[cfg(feature = "keylog")]
    key_log: key_log::KeyLogSlot,
}

impl fmt::Debug for TlsConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let alps_protocol = self
            .alps
            .as_ref()
            .map(|alps| trace_alpn(Some(&alps.protocol)));
        let alps_settings_len = self.alps.as_ref().map(|alps| alps.settings.len());
        let alps_use_new_codepoint = self.alps.as_ref().map(|alps| alps.use_new_codepoint);

        formatter
            .debug_struct("TlsConnector")
            .field("server_authentication", &self.server_authentication)
            .field("alpn_protocol_count", &count_alpn(&self.alpn_wire))
            .field("alps_protocol", &alps_protocol)
            .field("alps_settings_len", &alps_settings_len)
            .field("alps_use_new_codepoint", &alps_use_new_codepoint)
            .field("tls13_key_shares", &self.tls13_key_shares)
            .field("ech_grease", &self.ech_grease)
            .field("ech_grease_payload_length", &self.ech_grease_payload_length)
            .field("ech_grease_aeads", &self.ech_grease_aeads)
            .field("client_certificate", &self.client_certificate.is_some())
            .finish_non_exhaustive()
    }
}

impl TlsConnector {
    pub(crate) fn with_peer_role(
        mut self,
        role: crate::connection_diagnostics::TlsPeerRole,
    ) -> Self {
        self.peer_role = role;
        self
    }
    /// Builds a connector, rejecting invalid or unsupported settings immediately.
    pub(crate) fn new(settings: &TlsSettings) -> Result<Self, TlsError> {
        Self::build_with_roots(
            settings,
            ServerAuthentication::WebPki,
            TrustRoots {
                bundled: true,
                additional: std::iter::empty(),
            },
        )
    }

    /// Builds a connector with the bundled public roots and additional DER certificates.
    pub(crate) fn new_with_additional_roots<'a>(
        settings: &TlsSettings,
        roots: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, TlsError> {
        Self::build_with_roots(
            settings,
            ServerAuthentication::WebPki,
            TrustRoots {
                bundled: true,
                additional: roots,
            },
        )
    }

    pub(crate) fn new_with_spki_pins<'a>(
        settings: &TlsSettings,
        roots: impl IntoIterator<Item = &'a [u8]>,
        pins: &ServerSpkiPins,
    ) -> Result<Self, TlsError> {
        Self::build_with_roots_and_sessions(
            settings,
            ServerAuthentication::WebPki,
            TrustRoots {
                bundled: true,
                additional: roots,
            },
            ClientSessions::Scoped,
            Some(pins),
        )
    }

    /// Builds a connector with an explicit server-authentication policy.
    pub(crate) fn new_with_server_authentication(
        settings: &TlsSettings,
        server_authentication: ServerAuthentication,
    ) -> Result<Self, TlsError> {
        if server_authentication.verifies() {
            Self::new(settings)
        } else {
            Self::build_with_roots(
                settings,
                server_authentication,
                TrustRoots {
                    bundled: false,
                    additional: std::iter::empty(),
                },
            )
        }
    }

    /// Builds a connector for QUIC with the bundled public roots and `roots`.
    ///
    /// The TCP scoped-session machinery is never installed. When the profile
    /// enables session tickets, `prepare_sessions` receives the builder so the
    /// QUIC adapter can install its own ticket delivery. The key-log callback
    /// is installed as for TCP connectors.
    pub(crate) fn new_quic_with_additional_roots<'a>(
        settings: &TlsSettings,
        server_authentication: ServerAuthentication,
        roots: impl IntoIterator<Item = &'a [u8]>,
        pins: Option<&ServerSpkiPins>,
        mut prepare_sessions: impl FnMut(&mut SslContextBuilder),
    ) -> Result<Self, TlsError> {
        Self::build_with_roots_and_sessions(
            settings,
            server_authentication,
            TrustRoots {
                bundled: server_authentication.verifies(),
                additional: roots,
            },
            ClientSessions::External(&mut prepare_sessions),
            pins,
        )
    }

    /// Consumes this connector and returns its configured TLS context.
    pub(crate) fn into_context(self) -> SslContext {
        self.backend.into_context()
    }

    /// Returns the key-log slot of this connector's TLS context.
    #[cfg(feature = "keylog")]
    pub(crate) fn key_log(&self) -> &key_log::KeyLogSlot {
        &self.key_log
    }

    /// Returns whether direct connections offer early data when a cached
    /// session permits it.
    pub(crate) const fn offers_early_data(&self) -> bool {
        self.early_data
    }

    /// Removes every cached session for `server_name`.
    pub(crate) fn forget_sessions(&self, server_name: &str) {
        if let Some(cache) = &self.session_cache {
            cache.forget(server_name);
        }
    }

    /// Returns a clone, sharing this connector's session cache, whose direct
    /// connections never offer early data.
    pub(crate) fn without_early_data(&self) -> Self {
        let mut connector = self.clone();
        connector.early_data = false;
        connector
    }

    /// Returns a clone, sharing this connector's TLS context and session
    /// cache, that offers `protocols` by ALPN.
    ///
    /// The ALPS offer is kept only while its protocol stays in `protocols`,
    /// as `WebSocketConnectionPolicy::http1_tls_settings` derives it. ALPN
    /// and ALPS are set on each connection, not on the context, so a
    /// connection from the clone sends the ClientHello of a connector built
    /// from those settings, and can resume the sessions this connector's
    /// connections were issued.
    pub(crate) fn with_alpn_protocols(&self, protocols: &[Box<[u8]>]) -> Result<Self, TlsError> {
        let mut connector = self.clone();
        connector.alpn_wire = encode_alpn(protocols)?;
        if connector.alps.as_ref().is_some_and(|alps| {
            !protocols
                .iter()
                .any(|protocol| protocol.as_ref() == alps.protocol.as_ref())
        }) {
            connector.alps = None;
        }
        Ok(connector)
    }

    pub(crate) fn with_isolated_session_cache(&self) -> Self {
        let mut connector = self.clone();
        connector.session_cache = self
            .session_tickets
            .tcp_per_origin_limit()
            .filter(|_| self.scoped_sessions_enabled)
            .map(|limit| {
                TlsSessionCache::with_compatibility(
                    limit.get(),
                    self.session_ticket_order,
                    self.backend.context().to_owned(),
                    self.session_cache_compatibility.clone(),
                )
            });
        connector
    }

    pub(crate) fn with_session_ticket_cache(
        &self,
        owner: &crate::SessionTicketCacheOwner,
    ) -> Result<Self, TlsError> {
        let mut connector = self.clone();
        if self.session_tickets.tcp_per_origin_limit().is_none() || !self.scoped_sessions_enabled {
            return Err(TlsError::configuration(
                "session_cache",
                "session tickets are disabled",
            ));
        }
        connector.session_cache = Some(
            owner
                .tcp_cache(&self.session_cache_compatibility)
                .ok_or_else(|| {
                    TlsError::configuration(
                        "session_cache",
                        "cache belongs to a different TLS configuration",
                    )
                })?,
        );
        Ok(connector)
    }

    pub(crate) fn session_ticket_cache(&self) -> Option<crate::SessionTicketCache> {
        self.session_cache
            .as_ref()
            .map(|cache| crate::SessionTicketCache::tcp(cache.control()))
    }

    /// Returns a clone that presents `certificate` when a server requests
    /// client authentication.
    ///
    /// The clone gets an empty session cache of its own when this connector
    /// has one, so a session authenticated with the certificate is never
    /// resumed by a connector without it, or the reverse.
    pub(crate) fn with_client_certificate(&self, certificate: &ClientCertificate) -> Self {
        let mut connector = self.clone();
        connector
            .session_cache_compatibility
            .set_client_certificate(certificate.chain_fingerprint());
        connector = connector.with_isolated_session_cache();
        if self.session_cache.is_none() {
            connector.session_cache = None;
        }
        connector.client_certificate = Some(certificate.clone());
        connector
    }

    /// Returns whether the profile uses an HTTPS record's `ech` on direct
    /// TCP connections; see `TlsSettings::ech`.
    pub(crate) const fn ech_from_https_records(&self) -> bool {
        self.ech_from_https_records
    }

    /// Returns the offered ALPN protocols in preference order.
    pub(crate) fn alpn_protocols(&self) -> Vec<Box<[u8]>> {
        let mut protocols = Vec::new();
        let mut remaining = self.alpn_wire.as_ref();
        while let Some((&length, rest)) = remaining.split_first() {
            let Some((protocol, tail)) = rest.split_at_checked(usize::from(length)) else {
                break;
            };
            protocols.push(Box::from(protocol));
            remaining = tail;
        }
        protocols
    }

    pub(crate) fn offers_alpn(&self, expected: &[u8]) -> bool {
        let mut remaining = self.alpn_wire.as_ref();

        while let Some((&length, protocols)) = remaining.split_first() {
            let length = usize::from(length);
            let Some((protocol, tail)) = protocols.split_at_checked(length) else {
                return false;
            };
            if protocol == expected {
                return true;
            }
            remaining = tail;
        }

        false
    }

    fn build_with_roots<'a>(
        settings: &TlsSettings,
        server_authentication: ServerAuthentication,
        roots: TrustRoots<impl IntoIterator<Item = &'a [u8]>>,
    ) -> Result<Self, TlsError> {
        Self::build_with_roots_and_sessions(
            settings,
            server_authentication,
            roots,
            ClientSessions::Scoped,
            None,
        )
    }

    fn build_with_roots_and_sessions<'a>(
        settings: &TlsSettings,
        server_authentication: ServerAuthentication,
        roots: TrustRoots<impl IntoIterator<Item = &'a [u8]>>,
        sessions: ClientSessions<'_>,
        pins: Option<&ServerSpkiPins>,
    ) -> Result<Self, TlsError> {
        let span = debug_span!(
            "tls.connector.build",
            cipher_suite_count = settings.cipher_suites.len(),
            group_count = settings.groups.len(),
            signature_scheme_count = settings.signature_schemes.len(),
            delegated_credential_signature_scheme_count =
                settings.delegated_credential_schemes.len(),
            alpn_protocol_count = settings.alpn_protocols.len(),
            certificate_compression_count = settings.certificate_compression.len(),
            session_tickets = settings.session_tickets.is_enabled(),
            record_size_limit_configured = settings.record_size_limit.is_some(),
            grease = settings.grease,
            extension_order = extension_order_trace_name(&settings.extension_order),
            ech_grease = settings.ech.grease().is_some(),
            ech_grease_payload_length_configured = settings.ech.grease().map_or(
                EchGreasePayloadLength::BackendDefault,
                phantom_profile::EchGreaseSettings::payload_length
            ) != EchGreasePayloadLength::BackendDefault,
            ech_grease_aead_count = settings
                .ech
                .grease()
                .map_or(&[][..], phantom_profile::EchGreaseSettings::aeads)
                .len(),
            server_authentication = server_authentication.trace_name(),
            outcome = field::Empty,
            error_kind = field::Empty,
        );
        let _entered = span.enter();
        let result = Self::build_connector(settings, server_authentication, roots, sessions, pins);
        record_tls_result(&span, &result);
        result
    }

    fn build_connector<'a>(
        settings: &TlsSettings,
        server_authentication: ServerAuthentication,
        roots: TrustRoots<impl IntoIterator<Item = &'a [u8]>>,
        sessions: ClientSessions<'_>,
        pins: Option<&ServerSpkiPins>,
    ) -> Result<Self, TlsError> {
        settings
            .validate()
            .map_err(TlsError::invalid_configuration)?;

        debug!("building TLS connector");

        let root_store = roots.into_store()?;
        let mut builder = BoringConnector::bare_builder(SslMethod::tls())
            .map_err(|error| TlsError::backend("connector", error))?;
        builder.set_cert_store(root_store);
        builder.set_verify(if server_authentication.verifies() {
            SslVerifyMode::PEER
        } else {
            SslVerifyMode::NONE
        });
        configuration::apply(&mut builder, settings)?;
        if let Some(pins) = pins {
            if !server_authentication.verifies() {
                return Err(TlsError::configuration(
                    "server_spki_pins",
                    "server pins require certificate and hostname verification",
                ));
            }
            pins.install(&mut builder)?;
        }

        let context_trust_anchors = match &settings.requested_trust_anchor_ids {
            None | Some(TrustAnchorIds::PerConnection(_)) => None,
            Some(TrustAnchorIds::Fixed(ids)) => Some(ids.as_slice()),
            // Without a client to share it, a connector draws its own order.
            Some(ids @ TrustAnchorIds::PerClient(_)) => Some(draw_trust_anchor_order(ids)?),
            Some(_) => {
                return Err(TlsError::configuration(
                    "requested_trust_anchor_ids",
                    "this trust anchor ID order policy is not supported",
                ));
            }
        };
        if let Some(ids) = context_trust_anchors {
            builder
                .set_requested_trust_anchors(&encode_trust_anchor_ids(ids))
                .map_err(|error| TlsError::backend("requested_trust_anchor_ids", error))?;
        }
        let per_connection_trust_anchors = match &settings.requested_trust_anchor_ids {
            Some(ids @ TrustAnchorIds::PerConnection(_)) => Some(Arc::new(ids.clone())),
            _ => None,
        };

        let tickets_verifiable =
            settings.session_tickets.is_enabled() && server_authentication.verifies();
        let early_data = matches!(sessions, ClientSessions::Scoped)
            && tickets_verifiable
            && settings.tcp_early_data;
        let scoped_sessions_enabled = match sessions {
            ClientSessions::Scoped if tickets_verifiable => {
                if early_data {
                    builder.enable_scoped_client_sessions_with_early_data();
                } else {
                    builder.enable_scoped_client_sessions();
                }
                true
            }
            // QUIC owns its authentication policy and isolated ticket cache.
            // Its callback is required by ticket-enabled TLS profiles even
            // when the caller explicitly disables peer authentication.
            ClientSessions::External(prepare) if settings.session_tickets.is_enabled() => {
                prepare(&mut builder);
                false
            }
            ClientSessions::Scoped | ClientSessions::External(_) => false,
        };
        let session_ticket_order = TicketOrder::from_profile(settings.session_ticket_order)
            .ok_or_else(|| {
                TlsError::unsupported("session_ticket_order", settings.session_ticket_order)
            })?;

        #[cfg(feature = "keylog")]
        let key_log = key_log::KeyLogSlot::default();
        #[cfg(feature = "keylog")]
        key_log.install(&mut builder);

        let alpn_wire = encode_alpn(&settings.alpn_protocols)?;
        debug!("TLS connector built");

        Ok(Self {
            backend: builder.build(),
            server_authentication,
            alpn_wire,
            alps: settings.alps.clone().map(Arc::new),
            tls13_key_shares: (settings.versions.max() == TlsVersion::Tls13)
                .then(|| Arc::from(settings.key_shares.as_slice())),
            ech_grease: settings.ech.grease().is_some(),
            ech_grease_payload_length: settings.ech.grease().map_or(
                EchGreasePayloadLength::BackendDefault,
                phantom_profile::EchGreaseSettings::payload_length,
            ),
            ech_grease_aeads: settings
                .ech
                .grease()
                .map_or(&[][..], phantom_profile::EchGreaseSettings::aeads)
                .into(),
            per_connection_trust_anchors,
            ech_from_https_records: settings.ech.uses_https_records(),
            close_notify: settings.close_notify,
            scoped_sessions_enabled,
            session_tickets: settings.session_tickets,
            session_ticket_order,
            session_ticket_extension_when_resuming: settings.session_ticket_extension_when_resuming,
            early_data,
            session_cache: None,
            session_cache_compatibility: TlsSessionCompatibility::default(),
            client_certificate: None,
            peer_role: crate::connection_diagnostics::TlsPeerRole::Origin,
            #[cfg(feature = "keylog")]
            key_log,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_with_roots<'a>(
        settings: &TlsSettings,
        roots: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, TlsError> {
        Self::build_with_roots(
            settings,
            ServerAuthentication::WebPki,
            TrustRoots {
                bundled: false,
                additional: roots,
            },
        )
    }

    /// Performs a TLS client handshake over an already-connected byte stream.
    pub(crate) async fn connect<S>(
        &self,
        server_name: &str,
        stream: S,
    ) -> Result<TlsStream<S>, TlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.connect_with_ech(server_name, stream, None).await
    }

    /// Performs a TLS client handshake that offers `ech_config_list`, the
    /// bytes of an `ECHConfigList`, as Chromium's `ConfigureEch` does.
    ///
    /// ECH GREASE stays as the profile sets it; BoringSSL replaces it with
    /// real ECH when the list holds a configuration it supports. A list
    /// BoringSSL rejects fails with [`EchFailure::InvalidConfigList`] before
    /// any TLS byte is written. A server that cannot decrypt the inner
    /// ClientHello and authenticates as the public name fails the handshake
    /// with [`EchFailure::Rejected`], carrying its retry configurations.
    pub(crate) async fn connect_with_ech<S>(
        &self,
        server_name: &str,
        stream: S,
        ech_config_list: Option<&[u8]>,
    ) -> Result<TlsStream<S>, TlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.handshake(server_name, stream, ech_config_list, SessionOffer::Cached)
            .await
    }

    /// Performs a TLS client handshake for a direct connection to an origin,
    /// offering early data when `TlsSettings::tcp_early_data` allows it.
    ///
    /// When the cached session permits early data, the ClientHello offers it
    /// and this returns as soon as the ClientHello is sent: writes travel as
    /// early data until the server answers, and [`TlsStream::early_data_wait`]
    /// lets the protocol layer hold back requests that are not replay safe.
    /// Firefox disables early data on proxy connections
    /// (`TlsHandshaker::InitSSLParams`,
    /// `netwerk/protocol/http/TlsHandshaker.cpp:134-137` at tag
    /// `FIREFOX_157_0_RELEASE`), so only direct routes call this.
    pub(crate) async fn connect_offering_early_data<S>(
        &self,
        server_name: &str,
        stream: S,
    ) -> Result<TlsStream<S>, TlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.connect_offering_early_data_with_ech(server_name, stream, None)
            .await
    }

    /// Offers ECH and early data through the same authenticated handshake.
    pub(crate) async fn connect_offering_early_data_with_ech<S>(
        &self,
        server_name: &str,
        stream: S,
        ech_config_list: Option<&[u8]>,
    ) -> Result<TlsStream<S>, TlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.handshake(
            server_name,
            stream,
            ech_config_list,
            SessionOffer::EarlyData,
        )
        .await
    }

    /// Completes a fresh authenticated handshake without consuming a cached
    /// session. New tickets still belong to the origin's existing cache.
    #[cfg(feature = "https-records")]
    pub(crate) async fn connect_ech_retry<S>(
        &self,
        server_name: &str,
        stream: S,
        ech_config_list: Option<&[u8]>,
    ) -> Result<TlsStream<S>, TlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.handshake(server_name, stream, ech_config_list, SessionOffer::Fresh)
            .await
    }

    fn handshake_configuration(
        &self,
        server_name: &str,
        ech_config_list: Option<&[u8]>,
    ) -> Result<btls::ssl::ConnectConfiguration, TlsError> {
        let mut configuration = self
            .backend
            .configure()
            .map_err(|error| TlsError::backend("handshake configuration", error))?;
        configuration.set_use_server_name_indication(true);
        configuration.set_verify_hostname(self.server_authentication.verifies());
        configuration.set_enable_ech_grease(self.ech_grease);
        configuration::apply_ech_grease_payload_length(
            &mut configuration,
            self.ech_grease_payload_length,
            server_name,
        )?;
        if !self.ech_grease_aeads.is_empty() {
            let aead_ids = self
                .ech_grease_aeads
                .iter()
                .map(|aead| aead.hpke_id())
                .collect::<Vec<_>>();
            configuration
                .set_ech_grease_aeads(&aead_ids)
                .map_err(|error| TlsError::backend("ech_grease_aeads", error))?;
        }
        if let Some(list) = ech_config_list {
            configuration
                .set_ech_config_list(list)
                .map_err(TlsError::invalid_ech_config_list)?;
        }
        configuration
            .set_alpn_protos(&self.alpn_wire)
            .map_err(|error| TlsError::backend("alpn_protocols", error))?;
        if let Some(ids) = &self.per_connection_trust_anchors {
            configuration
                .set_requested_trust_anchors(&encode_trust_anchor_ids(draw_trust_anchor_order(
                    ids,
                )?))
                .map_err(|error| TlsError::backend("requested_trust_anchor_ids", error))?;
        }

        if let Some(alps) = &self.alps {
            configuration
                .add_application_settings_with_payload(&alps.protocol, &alps.settings)
                .map_err(|error| TlsError::backend("alps", error))?;
            configuration.set_alps_use_new_codepoint(alps.use_new_codepoint);
        }

        if let Some(key_shares) = &self.tls13_key_shares {
            let key_shares = key_shares
                .iter()
                .copied()
                .map(configuration::key_share)
                .collect::<Result<Vec<_>, _>>()?;
            configuration
                .set_client_key_shares(&key_shares)
                .map_err(|error| TlsError::backend("key_shares", error))?;
        }

        if let Some(certificate) = &self.client_certificate {
            certificate
                .apply(&mut configuration)
                .map_err(|error| TlsError::backend("client_certificate", error))?;
        }
        Ok(configuration)
    }

    /// Offers early data when requested, the connector keeps
    /// early-data sessions, and the cached session permits it.
    async fn handshake<S>(
        &self,
        server_name: &str,
        stream: S,
        ech_config_list: Option<&[u8]>,
        session_offer: SessionOffer,
    ) -> Result<TlsStream<S>, TlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let span = debug_span!(
            "tls.handshake",
            ech_offered = ech_config_list.is_some(),
            early_data_offered = field::Empty,
            ech_accepted = field::Empty,
            alpn_protocol_count = count_alpn(&self.alpn_wire),
            negotiated_alpn = field::Empty,
            alps_negotiated = field::Empty,
            peer_application_settings_len = field::Empty,
            tls_version = field::Empty,
            cipher_suite = field::Empty,
            session_reused = field::Empty,
            server_authentication = self.server_authentication.trace_name(),
            outcome = field::Empty,
            error_kind = field::Empty,
        );
        let mut diagnostic = crate::request_diagnostics::PhaseObservation::begin(
            crate::RequestTimingPhase::TlsHandshake,
            None,
        );
        let outcome = HandshakeOutcome::new(&span);
        let result = async {
            debug!("TLS handshake started");
            let mut attempted_reusable_session = None;
            let mut session_capture = None;

            let mut configuration = self.handshake_configuration(server_name, ech_config_list)?;

            let ssl = if let Some(cache) = &self.session_cache {
                let capture = cache.begin_handshake(server_name);
                let session = match session_offer {
                    #[cfg(feature = "https-records")]
                    SessionOffer::Fresh => None,
                    SessionOffer::Cached | SessionOffer::EarlyData => capture.take_session(),
                };
                // BoringSSL keeps the empty TLS 1.2 `session_ticket`
                // extension beside a TLS 1.3 PSK. `SSL_OP_NO_TICKET` on this
                // connection alone omits it, as NSS does; the connection
                // still offers the PSK and stores the TLS 1.3 tickets the
                // server sends.
                let omit_session_ticket_extension = !self.session_ticket_extension_when_resuming
                    && session
                        .as_ref()
                        .is_some_and(|session| session.protocol_version() == SslVersion::TLS1_3);
                let reusable = session
                    .as_ref()
                    .is_some_and(|session| !session.should_be_single_use());
                let offers_early_data = matches!(session_offer, SessionOffer::EarlyData)
                    && self.early_data
                    && session
                        .as_ref()
                        .is_some_and(btls::ssl::ScopedSslSession::early_data_capable);
                if omit_session_ticket_extension {
                    configuration.set_options(SslOptions::NO_TICKET);
                }
                if offers_early_data {
                    configuration.set_early_data_enabled(true);
                }
                let callback_capture = capture.clone();
                let callback = move |session| callback_capture.capture(session);
                let ssl = if let Some(binding) = capture.transfer_binding() {
                    configuration
                        .set_session_transfer_policy(binding)
                        .map_err(TlsError::session_transfer)?;
                    configuration
                        .into_ssl_with_session_transfer(
                            server_name,
                            cache.scope(),
                            session.as_ref(),
                            callback,
                        )
                        .map_err(TlsError::session_transfer)?
                } else {
                    configuration
                        .into_ssl_with_scoped_session(
                            server_name,
                            cache.scope(),
                            session.as_ref(),
                            callback,
                        )
                        .map_err(|error| TlsError::backend("session resumption", error))?
                }
                .ok_or_else(|| {
                    TlsError::configuration(
                        "session resumption",
                        "cached session does not match its connector scope and hostname",
                    )
                })?;
                if reusable {
                    attempted_reusable_session = session;
                }
                session_capture = Some(capture);
                ssl
            } else {
                configuration
                    .into_ssl(server_name)
                    .map_err(|error| TlsError::backend("server_name", error))?
            };
            let mut stream = BoringStream::new(ssl, stream)
                .map_err(|error| TlsError::backend("stream", error))?;
            if let Err(error) = Pin::new(&mut stream).connect().await {
                debug!("TLS handshake failed");
                if let Some(rejection) = EchRejection::from_handshake(stream.ssl(), &error) {
                    return Err(TlsError::ech_rejected(error, rejection));
                }
                return Err(TlsError::handshake(error)
                    .with_pin_verification(stream.ssl().spki_pin_verification()));
            }
            let ech_accepted = stream.ssl().ech_accepted();
            span.record("ech_accepted", ech_accepted);

            let negotiated_alpn = stream.ssl().selected_alpn_protocol().map(Box::from);
            let peer_application_settings = stream.ssl().peer_application_settings().map(Box::from);
            let negotiated_tls_version = negotiated_tls_version(stream.ssl().version2());
            let negotiated_cipher = stream.ssl().current_cipher();
            let negotiated_cipher_suite = negotiated_cipher
                .and_then(|cipher| CipherSuite::from_iana_id(cipher.protocol_id()));
            let negotiated_cipher_name = negotiated_cipher
                .and_then(|cipher| cipher.standard_name())
                .unwrap_or("unknown");
            let session_reused = stream.ssl().session_reused();
            // A handshake that returned to send early data has not authenticated
            // the server on this connection yet; its tickets wait until it has.
            let in_early_data = stream.ssl().in_early_data();
            span.record("early_data_offered", in_early_data);
            let early_data = in_early_data.then(|| {
                Box::new(EarlyData::new(
                    negotiated_alpn.clone(),
                    session_capture.take(),
                ))
            });
            if session_capture.is_some() && !in_early_data {
                // Custom verification may retain local sessions without portable proof.
                let _ = stream.ssl().authenticate_scoped_session_publication();
            }
            let captured_session_count = session_capture
                .as_ref()
                .map_or(0, session_cache::TlsSessionCapture::commit_authenticated);
            if session_reused
                && !in_early_data
                && captured_session_count == 0
                && let (Some(capture), Some(session)) =
                    (&session_capture, attempted_reusable_session)
            {
                capture.restore(session);
            }
            span.record("negotiated_alpn", trace_alpn(negotiated_alpn.as_deref()));
            record_alps_negotiation(&span, peer_application_settings.as_deref());
            span.record("tls_version", stream.ssl().version_str());
            span.record("cipher_suite", negotiated_cipher_name);
            span.record("session_reused", session_reused);
            debug!(
                negotiated_alpn = trace_alpn(negotiated_alpn.as_deref()),
                alps_negotiated = peer_application_settings.is_some(),
                peer_application_settings_len =
                    peer_application_settings.as_deref().map_or(0, <[u8]>::len),
                tls_version = stream.ssl().version_str(),
                cipher_suite = negotiated_cipher_name,
                session_reused,
                early_data_offered = in_early_data,
                "TLS handshake completed"
            );
            let metadata = crate::connection_diagnostics::TlsMetadata::new(
                self.peer_role,
                self.server_authentication.verifies(),
                ech_config_list.is_some_and(|list| !list.is_empty()),
            );
            if !in_early_data {
                metadata.complete(stream.ssl());
            }
            Ok(TlsStream {
                inner: stream,
                ech_accepted,
                negotiated_alpn,
                peer_application_settings,
                negotiated_tls_version,
                negotiated_cipher_suite,
                session_reused,
                early_data,
                close_notify: self.close_notify,
                metadata,
            })
        }
        .instrument(span.clone())
        .await;
        diagnostic.finish(match &result {
            Ok(stream) if stream.early_data.is_some() => crate::RequestTimingOutcome::EarlyData,
            Ok(_) => crate::RequestTimingOutcome::Completed,
            Err(_) => crate::RequestTimingOutcome::Failed,
        });
        outcome.finish(&result);
        result
    }
}

#[derive(Clone, Copy)]
enum SessionOffer {
    Cached,
    EarlyData,
    #[cfg(feature = "https-records")]
    Fresh,
}

/// Which component owns client-session handling for a new context.
enum ClientSessions<'p> {
    /// TCP connections use scoped sessions; see
    /// [`TlsConnector::with_isolated_session_cache`].
    Scoped,
    /// Another adapter, such as QUIC, installs its own session handling.
    External(&'p mut dyn FnMut(&mut SslContextBuilder)),
}

fn record_tls_result<T>(span: &Span, result: &Result<T, TlsError>) {
    match result {
        Ok(_) => {
            span.record("outcome", "ok");
        }
        Err(error) => {
            span.record("outcome", "error");
            span.record("error_kind", error.kind().trace_name());
        }
    }
}

struct HandshakeOutcome {
    span: Span,
    recorded: bool,
}

impl HandshakeOutcome {
    fn new(span: &Span) -> Self {
        Self {
            span: span.clone(),
            recorded: false,
        }
    }

    fn finish<T>(mut self, result: &Result<T, TlsError>) {
        record_tls_result(&self.span, result);
        self.recorded = true;
    }
}

impl Drop for HandshakeOutcome {
    fn drop(&mut self) {
        if !self.recorded {
            let outcome = if std::thread::panicking() {
                "panicked"
            } else {
                "cancelled"
            };
            self.span.record("outcome", outcome);
        }
    }
}

/// A connected TLS stream that hides its BoringSSL representation.
///
/// A stream whose handshake returned to send early data reports the resumed
/// session's ALPN protocol and parameters until the server answers; see
/// [`Self::early_data_wait`].
pub(crate) struct TlsStream<S> {
    inner: BoringStream<S>,
    ech_accepted: bool,
    negotiated_alpn: Option<Box<[u8]>>,
    peer_application_settings: Option<Box<[u8]>>,
    negotiated_tls_version: Option<TlsVersion>,
    negotiated_cipher_suite: Option<CipherSuite>,
    session_reused: bool,
    metadata: Arc<crate::connection_diagnostics::TlsMetadata>,
    /// Present while the server has not yet answered the early data.
    /// Keep this transient replay state out of every stream's inline size.
    early_data: Option<Box<EarlyData>>,
    /// `TlsSettings::close_notify`: whether a shutdown sends the alert before
    /// the transport's own shutdown.
    close_notify: bool,
}

impl<S: crate::tcp::TcpKeepaliveSource> crate::tcp::TcpKeepaliveSource for TlsStream<S> {
    fn tcp_keepalive(&self) -> Option<crate::tcp::TcpKeepaliveControl> {
        crate::tcp::TcpKeepaliveSource::tcp_keepalive(self.inner.get_ref())
    }
}

impl<S: crate::connection_diagnostics::ConnectionMetadataSource>
    crate::connection_diagnostics::ConnectionMetadataSource for TlsStream<S>
{
    fn connection_metadata(&self) -> crate::connection_diagnostics::ConnectionMetadata {
        let mut metadata = self.inner.get_ref().connection_metadata();
        match self.metadata.role {
            crate::connection_diagnostics::TlsPeerRole::Origin => {
                metadata.origin_tls = Some(Arc::clone(&self.metadata))
            }
            crate::connection_diagnostics::TlsPeerRole::Proxy => {
                metadata.proxy_tls = Some(Arc::clone(&self.metadata))
            }
        }
        metadata
    }
}

impl<S> TlsStream<S> {
    #[cfg(feature = "https-records")]
    pub(crate) fn set_ech_retry_peer(
        &mut self,
        connector: &TlsConnector,
        server_name: &str,
        address: std::net::SocketAddr,
    ) {
        if let Some(early) = &mut self.early_data {
            early.set_ech_retry_peer(EchRetryPeer {
                address,
                server_name: server_name.into(),
                compatibility: connector.session_cache_compatibility.clone(),
            });
        }
    }

    /// Returns a handle that tells when the server answers this stream's early
    /// data, or `None` when the handshake completed without offering any.
    pub(crate) fn early_data_wait(&self) -> Option<EarlyDataWait> {
        self.early_data.as_deref().map(EarlyData::wait)
    }

    /// Rereads the handshake results once the server has answered early data,
    /// which may differ from the resumed session's after a rejection.
    fn refresh_negotiated(&mut self) {
        let ssl = self.inner.ssl();
        self.ech_accepted = ssl.ech_accepted();
        self.negotiated_alpn = ssl.selected_alpn_protocol().map(Box::from);
        self.peer_application_settings = ssl.peer_application_settings().map(Box::from);
        self.negotiated_tls_version = negotiated_tls_version(ssl.version2());
        self.negotiated_cipher_suite = ssl
            .current_cipher()
            .and_then(|cipher| CipherSuite::from_iana_id(cipher.protocol_id()));
        self.session_reused = ssl.session_reused();
        self.metadata.complete(ssl);
    }

    /// Returns the ALPN protocol selected by the server, if any.
    pub(crate) fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    /// Returns the peer's ALPS value, preserving negotiated-empty settings.
    pub(crate) fn peer_application_settings(&self) -> Option<&[u8]> {
        self.peer_application_settings.as_deref()
    }

    /// Returns the negotiated TLS protocol version.
    pub(crate) fn negotiated_tls_version(&self) -> Option<TlsVersion> {
        self.negotiated_tls_version
    }

    /// Returns the negotiated TLS cipher suite.
    pub(crate) fn negotiated_cipher_suite(&self) -> Option<CipherSuite> {
        self.negotiated_cipher_suite
    }

    /// Returns whether the handshake resumed a cached TLS session.
    pub(crate) const fn session_reused(&self) -> bool {
        self.session_reused
    }
}

impl<S> fmt::Debug for TlsStream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsStream")
            .field(
                "negotiated_alpn",
                &self
                    .negotiated_alpn
                    .as_deref()
                    .and_then(recognized_alpn_name),
            )
            .field(
                "alps_negotiated",
                &self.peer_application_settings().is_some(),
            )
            .field(
                "peer_application_settings_len",
                &self.peer_application_settings().map_or(0, <[u8]>::len),
            )
            .field("negotiated_tls_version", &self.negotiated_tls_version())
            .field("negotiated_cipher_suite", &self.negotiated_cipher_suite())
            .field("session_reused", &self.session_reused())
            .field("ech_accepted", &self.ech_accepted)
            .field("early_data_unanswered", &self.early_data.is_some())
            .finish_non_exhaustive()
    }
}

pub(crate) fn negotiated_tls_version(version: Option<SslVersion>) -> Option<TlsVersion> {
    match version? {
        SslVersion::TLS1 => Some(TlsVersion::Tls10),
        SslVersion::TLS1_1 => Some(TlsVersion::Tls11),
        SslVersion::TLS1_2 => Some(TlsVersion::Tls12),
        SslVersion::TLS1_3 => Some(TlsVersion::Tls13),
        _ => None,
    }
}

impl<S> AsyncRead for TlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.early_data.is_some() {
            return self.poll_read_early(context, buffer);
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S> AsyncWrite for TlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.early_data.is_some() {
            return self.poll_write_early(context, buffer);
        }
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.early_data.is_some() {
            // Each early write is recorded for a resend, so it goes through
            // the plain write path, as the default vectored write does.
            let buffer = buffers
                .iter()
                .find(|buffer| !buffer.is_empty())
                .map_or(&[][..], |buffer| &**buffer);
            return self.poll_write_early(context, buffer);
        }
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.early_data.is_some() {
            std::task::ready!(self.poll_restart(context))?;
        }
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.close_notify {
            Pin::new(&mut self.inner).poll_shutdown(context)
        } else {
            // Chromium closes the transport without `SSL_shutdown`.
            Pin::new(self.inner.get_mut()).poll_shutdown(context)
        }
    }
}

/// Category of a TLS connection failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsErrorKind {
    /// Settings were internally inconsistent or incomplete.
    InvalidConfiguration,
    /// The configured TLS backend rejected a setting.
    BackendConfiguration,
    /// A configured trust root could not be loaded.
    TrustStore,
    /// The profile contains a setting this backend version cannot translate.
    UnsupportedSetting,
    /// The TLS handshake failed.
    Handshake,
    /// A normally verified server leaf did not match any configured SPKI pin.
    SpkiPinMismatch,
    /// The backend could not complete the configured SPKI restriction.
    SpkiPinVerification,
}

impl TlsErrorKind {
    fn trace_name(self) -> &'static str {
        match self {
            Self::InvalidConfiguration => "invalid_configuration",
            Self::BackendConfiguration => "backend_configuration",
            Self::TrustStore => "trust_store",
            Self::UnsupportedSetting => "unsupported_setting",
            Self::Handshake => "handshake",
            Self::SpkiPinMismatch => "spki_pin_mismatch",
            Self::SpkiPinVerification => "spki_pin_verification",
        }
    }
}

/// Why a connection that offered Encrypted Client Hello failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EchFailure {
    /// BoringSSL rejected the `ECHConfigList` before the handshake, as
    /// Chrome's `ERR_INVALID_ECH_CONFIG_LIST`.
    InvalidConfigList,
    /// The server could not decrypt the inner ClientHello and completed the
    /// handshake as the configuration's public name, as Chrome's
    /// `ERR_ECH_NOT_NEGOTIATED`.
    Rejected,
}

/// `ERR_LIB_SSL`, the sixteenth library code in BoringSSL's
/// `include/openssl/err.h`.
const ERR_LIB_SSL: i32 = 16;
/// `SSL_R_ECH_REJECTED` in BoringSSL's `include/openssl/ssl.h`.
const SSL_R_ECH_REJECTED: i32 = 319;

fn is_ech_rejection(error: &btls::ssl::Error) -> bool {
    error.ssl_error().is_some_and(|stack| {
        stack.errors().iter().any(|entry| {
            entry.library_code() == ERR_LIB_SSL && entry.reason_code() == SSL_R_ECH_REJECTED
        })
    })
}

/// An authenticated rejection, including a server's decision to remove ECH.
#[derive(Clone, Debug)]
pub(crate) struct EchRejection {
    retry_configs: Option<Box<[u8]>>,
}

impl EchRejection {
    fn from_handshake(ssl: &btls::ssl::SslRef, error: &btls::ssl::Error) -> Option<Self> {
        if !is_ech_rejection(error) {
            return None;
        }
        // The getter requires SSL_R_ECH_REJECTED, which authenticates the
        // public-name handshake. An empty list asks to retry without ECH.
        Some(Self {
            retry_configs: ssl
                .get_ech_retry_configs()
                .filter(|configs| !configs.is_empty())
                .map(Box::from),
        })
    }
}

#[cfg(feature = "https-records")]
#[derive(Clone, Debug)]
struct EchRetryPeer {
    address: std::net::SocketAddr,
    server_name: Box<str>,
    compatibility: TlsSessionCompatibility,
}

/// One fresh connection allowed by an authenticated deferred ECH rejection.
///
/// Use this only with the originating TLS connector and origin. Clones share
/// one allowance, spent before dialing and never restored on cancellation.
/// The retry uses the failed peer and authenticated replacement configuration,
/// or removes ECH when the server supplied none. It offers no cached session
/// or early data. A second rejection cannot create another allowance.
#[cfg(feature = "https-records")]
#[derive(Clone)]
pub struct EchRetry(Arc<EchRetryState>);

#[cfg(feature = "https-records")]
struct EchRetryState {
    peer: EchRetryPeer,
    retry_configs: Option<Box<[u8]>>,
    spent: AtomicBool,
}

#[cfg(feature = "https-records")]
impl EchRetry {
    fn new(peer: EchRetryPeer, rejection: &EchRejection) -> Self {
        Self(Arc::new(EchRetryState {
            peer,
            retry_configs: rejection.retry_configs.clone(),
            spent: AtomicBool::new(false),
        }))
    }

    pub(crate) fn port(&self) -> u16 {
        self.0.peer.address.port()
    }

    pub(crate) fn claim(
        &self,
        connector: &TlsConnector,
        server_name: &str,
    ) -> Result<(std::net::SocketAddr, Option<&[u8]>), TlsError> {
        if !self.0.peer.server_name.eq_ignore_ascii_case(server_name)
            || self.0.peer.compatibility != connector.session_cache_compatibility
        {
            return Err(TlsError::configuration(
                "ECH retry",
                "retry belongs to a different origin or TLS configuration",
            ));
        }
        if self.0.spent.swap(true, Ordering::AcqRel) {
            let mut error = TlsError::new(
                TlsErrorKind::Handshake,
                None,
                "authenticated ECH retry is already spent".into(),
                None,
            );
            error.ech = Some(EchFailure::Rejected);
            return Err(error);
        }
        Ok((self.0.peer.address, self.0.retry_configs.as_deref()))
    }
}

#[cfg(feature = "https-records")]
impl fmt::Debug for EchRetry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EchRetry")
            .field("spent", &self.0.spent.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

/// Error returned while constructing or using the TLS connector.
#[derive(Debug)]
pub struct TlsError {
    kind: TlsErrorKind,
    field: Option<&'static str>,
    message: Box<str>,
    source: Option<Box<dyn StdError + Send + Sync>>,
    ech: Option<EchFailure>,
    ech_retry_configs: Option<Box<[u8]>>,
    #[cfg(feature = "https-records")]
    ech_retry: Option<EchRetry>,
}

impl TlsError {
    pub(crate) fn into_speculative_proxy_error(
        mut self,
    ) -> Result<crate::proxy::HttpConnectError, Self> {
        use crate::proxy::speculative::ProxyFailure;
        let is_proxy = self
            .source
            .as_ref()
            .and_then(|source| source.downcast_ref::<btls::ssl::Error>())
            .and_then(btls::ssl::Error::io_error)
            .and_then(io::Error::get_ref)
            .is_some_and(|source| source.is::<ProxyFailure>());
        if !is_proxy {
            return Err(self);
        }
        let Some(source) = self.source.take() else {
            return Err(self);
        };
        let source = match source.downcast::<btls::ssl::Error>() {
            Ok(backend) => match backend.into_io_error() {
                Ok(error) => match error.into_inner() {
                    Some(source) => match source.downcast::<ProxyFailure>() {
                        Ok(error) => return Ok(error.0),
                        Err(source) => source,
                    },
                    None => Box::new(io::Error::other("missing speculative proxy failure")),
                },
                Err(error) => Box::new(error),
            },
            Err(source) => source,
        };
        self.source = Some(source);
        Err(self)
    }

    fn new(
        kind: TlsErrorKind,
        field: Option<&'static str>,
        message: Box<str>,
        source: Option<Box<dyn StdError + Send + Sync>>,
    ) -> Self {
        Self {
            kind,
            field,
            message,
            source,
            ech: None,
            ech_retry_configs: None,
            #[cfg(feature = "https-records")]
            ech_retry: None,
        }
    }

    fn invalid_configuration(source: InvalidTlsSettings) -> Self {
        Self::new(
            TlsErrorKind::InvalidConfiguration,
            None,
            "invalid TLS settings".into(),
            Some(Box::new(source)),
        )
    }

    fn configuration(field: &'static str, message: impl Into<Box<str>>) -> Self {
        Self::new(
            TlsErrorKind::InvalidConfiguration,
            Some(field),
            message.into(),
            None,
        )
    }

    fn session_transfer(source: btls::ssl::SessionTransferError) -> Self {
        Self::new(
            TlsErrorKind::BackendConfiguration,
            Some("session transfer"),
            "native session transfer policy rejected the connection".into(),
            Some(Box::new(source)),
        )
    }

    fn backend(field: &'static str, source: ErrorStack) -> Self {
        Self::new(
            TlsErrorKind::BackendConfiguration,
            Some(field),
            "BoringSSL rejected the configured value".into(),
            Some(Box::new(source)),
        )
    }

    /// The handshake of a connection that sent early data failed after it
    /// returned, as the same failure fails a fresh connection's handshake.
    pub(crate) fn after_early_data(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::new(
            TlsErrorKind::Handshake,
            None,
            "TLS handshake failed after early data".into(),
            Some(Box::new(source)),
        )
    }

    pub(crate) fn invalid_ech_config_list(source: impl StdError + Send + Sync + 'static) -> Self {
        let mut error = Self::new(
            TlsErrorKind::InvalidConfiguration,
            Some("ech_config_list"),
            "the ECHConfigList does not parse".into(),
            Some(Box::new(source)),
        );
        error.ech = Some(EchFailure::InvalidConfigList);
        error
    }

    fn ech_rejected(
        source: impl StdError + Send + Sync + 'static,
        rejection: EchRejection,
    ) -> Self {
        let mut error = Self::new(
            TlsErrorKind::Handshake,
            None,
            "server rejected Encrypted Client Hello".into(),
            Some(Box::new(source)),
        );
        error.ech = Some(EchFailure::Rejected);
        error.ech_retry_configs = rejection.retry_configs;
        error
    }

    fn unsupported(field: &'static str, value: impl fmt::Debug) -> Self {
        Self::new(
            TlsErrorKind::UnsupportedSetting,
            Some(field),
            format!("setting {value:?} is not supported by the BoringSSL adapter").into(),
            None,
        )
    }

    fn root_certificate(index: usize, source: ErrorStack) -> Self {
        Self::trust_store(
            format!("root certificate at index {index} is invalid"),
            source,
        )
    }

    fn trust_store(message: impl Into<Box<str>>, source: ErrorStack) -> Self {
        Self::new(
            TlsErrorKind::TrustStore,
            Some("trust store"),
            message.into(),
            Some(Box::new(source)),
        )
    }

    pub(crate) fn quic_pin_failure(
        failure: phantom_quic_btls::SpkiPinFailure,
        source: impl StdError + Send + Sync + 'static,
    ) -> Self {
        use phantom_quic_btls::SpkiPinFailure;
        let kind = match failure {
            SpkiPinFailure::Mismatch => TlsErrorKind::SpkiPinMismatch,
            _ => TlsErrorKind::SpkiPinVerification,
        };
        Self::new(
            kind,
            None,
            failure.to_string().into(),
            Some(Box::new(source)),
        )
    }

    pub(crate) fn with_pin_verification(
        mut self,
        verification: btls::ssl::SpkiPinVerification,
    ) -> Self {
        match verification {
            btls::ssl::SpkiPinVerification::Mismatch => {
                self.kind = TlsErrorKind::SpkiPinMismatch;
                self.message = "server certificate does not match its SPKI pins".into();
            }
            btls::ssl::SpkiPinVerification::BackendFailure => {
                self.kind = TlsErrorKind::SpkiPinVerification;
                self.message = "server SPKI verification could not complete".into();
            }
            _ => {}
        }
        self
    }

    fn handshake(source: btls::ssl::Error) -> Self {
        Self::new(
            TlsErrorKind::Handshake,
            None,
            "TLS handshake failed".into(),
            Some(Box::new(source)),
        )
    }

    /// Returns the broad failure category without exposing backend types.
    #[must_use]
    pub fn kind(&self) -> TlsErrorKind {
        self.kind
    }

    /// Returns why a connection that offered Encrypted Client Hello failed,
    /// when that is the cause.
    #[must_use]
    pub const fn ech_failure(&self) -> Option<EchFailure> {
        self.ech
    }

    /// Returns the shared, single-use recovery for a deferred authenticated
    /// ECH rejection on a direct origin connection. Ordinary TLS failures,
    /// synchronous rejections, and a rejection of the retry return `None`.
    #[cfg(feature = "https-records")]
    #[must_use]
    pub fn ech_retry(&self) -> Option<&crate::route::EchRetry> {
        self.ech_retry.as_ref()
    }

    /// Takes the retry configurations an ECH rejection carried; `None` when
    /// the server sent none, which asks for a retry without ECH.
    #[cfg_attr(not(feature = "https-records"), allow(dead_code))]
    pub(crate) fn take_ech_retry_configs(&mut self) -> Option<Box<[u8]>> {
        self.ech_retry_configs.take()
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(field) = self.field {
            write!(formatter, "invalid TLS {field}: {}", self.message)
        } else {
            formatter.write_str(&self.message)
        }
    }
}

impl StdError for TlsError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn StdError + 'static))
    }
}

fn encode_alpn(protocols: &[Box<[u8]>]) -> Result<Arc<[u8]>, TlsError> {
    if protocols.is_empty() {
        return Err(TlsError::configuration(
            "alpn_protocols",
            "at least one ALPN protocol is required",
        ));
    }

    let capacity = protocols.iter().try_fold(0usize, |length, protocol| {
        if protocol.is_empty() || protocol.len() > u8::MAX as usize {
            return Err(TlsError::configuration(
                "alpn_protocols",
                "each ALPN protocol must contain 1..=255 bytes",
            ));
        }
        length
            .checked_add(1 + protocol.len())
            .ok_or_else(|| TlsError::configuration("alpn_protocols", "encoded list is too large"))
    })?;
    if capacity > u16::MAX as usize {
        return Err(TlsError::configuration(
            "alpn_protocols",
            "encoded ALPN protocol list exceeds 65535 bytes",
        ));
    }

    let mut encoded = Vec::with_capacity(capacity);
    for protocol in protocols {
        encoded.push(protocol.len() as u8);
        encoded.extend_from_slice(protocol);
    }
    Ok(encoded.into())
}

/// Makes a client's per-client draws, such as Opera's TCP trust anchor ID
/// order, so that every connector later built from `profile` shares them.
///
/// [`ClientProfile::draw_per_client`] describes which settings change. It
/// leaves a per-client list that validation rejects in place, so the
/// connector built from those settings rejects it. Draws use BoringSSL's
/// random number generator, which also draws the TLS GREASE values. A
/// connector built from settings that still hold a per-client list draws
/// its own order when it is built.
///
/// # Errors
///
/// Returns an error of kind [`io::ErrorKind::Other`] when BoringSSL cannot
/// generate random bytes.
pub fn draw_per_client(profile: &mut ClientProfile) -> io::Result<()> {
    profile.draw_per_client(|| random_u64().map_err(io::Error::other))
}

/// Returns a number drawn uniformly from `u64` with BoringSSL's random number
/// generator.
fn random_u64() -> Result<u64, ErrorStack> {
    let mut random = [0; size_of::<u64>()];
    btls::rand::rand_bytes(&mut random)?;
    Ok(u64::from_ne_bytes(random))
}

/// Draws one of the orders `ids` lists, uniformly, with BoringSSL's random
/// number generator, which also draws the TLS GREASE values.
fn draw_trust_anchor_order(ids: &TrustAnchorIds) -> Result<&[Box<[u8]>], TlsError> {
    let random =
        random_u64().map_err(|error| TlsError::backend("requested_trust_anchor_ids", error))?;
    ids.select(random)
        .map(|order| order.as_slice())
        .ok_or_else(|| {
            TlsError::configuration(
                "requested_trust_anchor_ids",
                "a drawn trust anchor ID order needs at least one order to draw from",
            )
        })
}

fn encode_trust_anchor_ids(ids: &[Box<[u8]>]) -> Box<[u8]> {
    let capacity = ids.iter().map(|id| 1 + id.len()).sum();
    let mut encoded = Vec::with_capacity(capacity);
    for id in ids {
        encoded.push(id.len() as u8);
        encoded.extend_from_slice(id);
    }
    encoded.into_boxed_slice()
}

fn count_alpn(mut encoded: &[u8]) -> usize {
    let mut count = 0;
    while let Some((&length, rest)) = encoded.split_first() {
        count += 1;
        encoded = &rest[usize::from(length)..];
    }
    count
}

fn recognized_alpn_name(protocol: &[u8]) -> Option<&'static str> {
    match protocol {
        b"http/1.1" => Some("http/1.1"),
        b"h2" => Some("h2"),
        b"h3" => Some("h3"),
        _ => None,
    }
}

pub(crate) fn trace_alpn(protocol: Option<&[u8]>) -> &'static str {
    match protocol {
        None => "none",
        Some(b"http/1.1") => "http/1.1",
        Some(b"h2") => "h2",
        Some(b"h3") => "h3",
        Some(_) => "other",
    }
}

fn record_alps_negotiation(span: &Span, peer_application_settings: Option<&[u8]>) {
    span.record("alps_negotiated", peer_application_settings.is_some());
    span.record(
        "peer_application_settings_len",
        peer_application_settings.map_or(0, <[u8]>::len),
    );
}

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests;
