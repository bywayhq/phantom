"""Immutable evidence and request-context metadata from the installed catalog."""

from dataclasses import dataclass, field
from typing import Literal, TypeAlias

from ._request import _CatalogContext

ProfileBrowser: TypeAlias = Literal[
    "chrome", "edge", "brave", "firefox", "opera", "safari", "okhttp"
]
ProfilePlatform: TypeAlias = Literal["windows", "macos", "linux", "android", "ios"]
CaptureEnvironment: TypeAlias = Literal["desktop", "emulator", "physical_device"]
ProfileLayer: TypeAlias = Literal[
    "tcp_tls",
    "tcp",
    "udp",
    "dns",
    "http1",
    "http2",
    "quic_tls",
    "quic_transport",
    "http3",
    "http3_request",
    "client_hints",
    "websocket",
    "proxy_connect",
    "cookie_placement",
]
LayerSupport: TypeAlias = Literal["configured", "intentionally_absent", "unavailable"]
EvidenceKind: TypeAlias = Literal[
    "capture", "source", "reused", "recipe", "external_source", "peer_capture"
]


@dataclass(frozen=True, slots=True)
class ObservedProfileIdentity:
    """Advertised build and capture environment of a browser recipe."""

    build: str
    platform_release: str
    architecture: str | None
    environment: CaptureEnvironment


@dataclass(frozen=True, slots=True)
class PeerProfileIdentity:
    """Provenance of a recipe ported from a pinned external client."""

    project: str
    source_revision: str
    recipe: str
    release: str


@dataclass(frozen=True, slots=True)
class EvidenceReference:
    """Source location and the browser or upstream build it describes."""

    kind: EvidenceKind
    location: str
    build: str


@dataclass(frozen=True, slots=True)
class LayerEvidence:
    """Recipe support, evidence sources and known limitations for a layer."""

    layer: ProfileLayer
    support: LayerSupport
    references: tuple[EvidenceReference, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProfileCatalogEntry:
    """An installed recipe revision's identity, evidence and named templates."""

    id: str
    selector: str
    browser: ProfileBrowser
    platform: ProfilePlatform
    version: str
    revision: int
    identity: ObservedProfileIdentity | PeerProfileIdentity
    layers: tuple[LayerEvidence, ...] = field(repr=False)
    default_context: _CatalogContext | None
    available_contexts: tuple[_CatalogContext, ...]

    def evidence(self, layer: ProfileLayer) -> LayerEvidence | None:
        """Find this recipe's evidence record for the given layer."""
        return next((item for item in self.layers if item.layer == layer), None)


_ObservedFields: TypeAlias = tuple[str, str, str | None, CaptureEnvironment]
_PeerFields: TypeAlias = tuple[str, str, str, str]
_MetadataFields: TypeAlias = tuple[
    ProfileBrowser,
    ProfilePlatform,
    str,
    int,
    _ObservedFields | None,
    _PeerFields | None,
]
_ReferenceFields: TypeAlias = tuple[EvidenceKind, str, str]
_LayerFields: TypeAlias = tuple[
    ProfileLayer, LayerSupport, list[_ReferenceFields], list[str]
]
_CatalogEntryFields: TypeAlias = tuple[
    str,
    str,
    _MetadataFields,
    list[_LayerFields],
    _CatalogContext | None,
    list[_CatalogContext],
]


def _catalog_entry(fields: _CatalogEntryFields) -> ProfileCatalogEntry:
    entry_id, selector, metadata, layers, default, contexts = fields
    browser, platform, version, revision, observed, peer = metadata
    if observed is not None:
        identity: ObservedProfileIdentity | PeerProfileIdentity = (
            ObservedProfileIdentity(*observed)
        )
    elif peer is not None:
        identity = PeerProfileIdentity(*peer)
    else:
        raise RuntimeError("native catalog record is missing its identity")
    return ProfileCatalogEntry(
        id=entry_id,
        selector=selector,
        browser=browser,
        platform=platform,
        version=version,
        revision=revision,
        identity=identity,
        layers=tuple(
            LayerEvidence(
                layer,
                support,
                tuple(EvidenceReference(*ref) for ref in references),
                tuple(limitations),
            )
            for layer, support, references, limitations in layers
        ),
        default_context=default,
        available_contexts=tuple(contexts),
    )
