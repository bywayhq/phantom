use phantom_profile::catalog::{
    Browser, CaptureEnvironment, EvidenceKind, EvidenceReference, LayerEvidence, LayerSupport,
    ProfileDefinition, ProfileIdentity, ProfileLayer, ProfileMetadata, ProfilePlatform,
    RequestTemplateKind,
};
use pyo3::{PyErr, PyResult};

use crate::error;

type Text = &'static str;
type ObservedFields = (Text, Text, Option<Text>, Text);
type PeerFields = (Text, Text, Text, Text);
type MetadataFields = (
    Text,
    Text,
    Text,
    u32,
    Option<ObservedFields>,
    Option<PeerFields>,
);
type ReferenceFields = (Text, Text, Text);
type LayerFields = (Text, Text, Vec<ReferenceFields>, Vec<Text>);
pub(super) type CatalogEntryFields = (
    Text,
    Text,
    MetadataFields,
    Vec<LayerFields>,
    Option<Text>,
    Vec<Text>,
);

pub(super) fn catalog_entry_fields(definition: &ProfileDefinition) -> PyResult<CatalogEntryFields> {
    Ok((
        definition.id().as_str(),
        definition.selector(),
        metadata_fields(definition.metadata())?,
        definition
            .layers()
            .iter()
            .map(layer_fields)
            .collect::<PyResult<_>>()?,
        definition.default_context().map(context_name).transpose()?,
        definition
            .request_template_kinds()
            .map(context_name)
            .collect::<PyResult<_>>()?,
    ))
}

fn metadata_fields(metadata: &ProfileMetadata) -> PyResult<MetadataFields> {
    let browser = match metadata.browser() {
        Browser::Chrome => "chrome",
        Browser::Edge => "edge",
        Browser::Brave => "brave",
        Browser::Firefox => "firefox",
        Browser::Opera => "opera",
        Browser::Safari => "safari",
        Browser::OkHttp => "okhttp",
        _ => return Err(unsupported_catalog_metadata()),
    };
    let platform = match metadata.platform() {
        ProfilePlatform::Windows => "windows",
        ProfilePlatform::Macos => "macos",
        ProfilePlatform::Linux => "linux",
        ProfilePlatform::Android => "android",
        ProfilePlatform::Ios => "ios",
        _ => return Err(unsupported_catalog_metadata()),
    };
    let (observed, peer) = match metadata.identity() {
        ProfileIdentity::Observed {
            build,
            platform_release,
            architecture,
            environment,
        } => {
            let environment = match environment {
                CaptureEnvironment::Desktop => "desktop",
                CaptureEnvironment::Emulator => "emulator",
                CaptureEnvironment::PhysicalDevice => "physical_device",
                _ => return Err(unsupported_catalog_metadata()),
            };
            (
                Some((build, platform_release, architecture, environment)),
                None,
            )
        }
        ProfileIdentity::Peer {
            project,
            source_revision,
            recipe,
            release,
        } => (None, Some((project, source_revision, recipe, release))),
        _ => return Err(unsupported_catalog_metadata()),
    };
    Ok((
        browser,
        platform,
        metadata.version(),
        metadata.revision(),
        observed,
        peer,
    ))
}

fn layer_fields(evidence: &LayerEvidence) -> PyResult<LayerFields> {
    let layer = match evidence.layer() {
        ProfileLayer::TcpTls => "tcp_tls",
        ProfileLayer::Tcp => "tcp",
        ProfileLayer::Udp => "udp",
        ProfileLayer::Dns => "dns",
        ProfileLayer::Http1 => "http1",
        ProfileLayer::Http2 => "http2",
        ProfileLayer::QuicTls => "quic_tls",
        ProfileLayer::QuicTransport => "quic_transport",
        ProfileLayer::Http3 => "http3",
        ProfileLayer::Http3Request => "http3_request",
        ProfileLayer::ClientHints => "client_hints",
        ProfileLayer::WebSocket => "websocket",
        ProfileLayer::ProxyConnect => "proxy_connect",
        ProfileLayer::CookiePlacement => "cookie_placement",
        _ => return Err(unsupported_catalog_metadata()),
    };
    let support = match evidence.support() {
        LayerSupport::Configured => "configured",
        LayerSupport::IntentionallyAbsent => "intentionally_absent",
        LayerSupport::Unavailable => "unavailable",
        _ => return Err(unsupported_catalog_metadata()),
    };
    Ok((
        layer,
        support,
        evidence
            .references()
            .iter()
            .map(reference_fields)
            .collect::<PyResult<_>>()?,
        evidence.limitations().to_vec(),
    ))
}

fn reference_fields(reference: &EvidenceReference) -> PyResult<ReferenceFields> {
    let kind = match reference.kind() {
        EvidenceKind::Capture => "capture",
        EvidenceKind::Source => "source",
        EvidenceKind::Reused => "reused",
        EvidenceKind::Recipe => "recipe",
        EvidenceKind::ExternalSource => "external_source",
        EvidenceKind::PeerCapture => "peer_capture",
        _ => return Err(unsupported_catalog_metadata()),
    };
    Ok((kind, reference.location(), reference.build()))
}

fn context_name(kind: RequestTemplateKind) -> PyResult<Text> {
    match kind {
        RequestTemplateKind::Navigation => Ok("navigation"),
        RequestTemplateKind::Fetch => Ok("fetch"),
        RequestTemplateKind::FetchNoStore => Ok("fetch_no_store"),
        RequestTemplateKind::FetchUpload => Ok("fetch_upload"),
        RequestTemplateKind::Script => Ok("script"),
        RequestTemplateKind::Stylesheet => Ok("stylesheet"),
        RequestTemplateKind::Image => Ok("image"),
        RequestTemplateKind::Font => Ok("font"),
        _ => Err(unsupported_catalog_metadata()),
    }
}

fn unsupported_catalog_metadata() -> PyErr {
    error::input("unsupported_catalog_metadata")
}
