"""Native profile authoring and strict capture imports."""

from __future__ import annotations

import json as _json
from collections.abc import Callable
from dataclasses import dataclass
from dataclasses import field as _field
from typing import Literal, TypedDict, cast

from typing_extensions import Unpack

from . import _native
from ._errors import _P, _T, ProfileError, _call
from ._native import NativeProfile as _NativeProfile
from ._profile_catalog import ProfileCatalogEntry, _catalog_entry
from ._request import _CatalogContext


class _TlsOverrides(TypedDict, total=False):
    close_notify: bool
    session_ticket_order: Literal["NewestFirst", "OldestConnectionFirst", "OldestFirst"]
    record_size_limit: int | None


class _Http1Overrides(TypedDict, total=False):
    max_connections_per_origin: int


class _HeadersPriority(TypedDict, total=False):
    dependency_stream_id: int
    weight: int
    exclusive: bool


class _Http2Overrides(TypedDict, total=False):
    headers_priority: _HeadersPriority | None
    pseudo_header_order: list[Literal["Method", "Authority", "Scheme", "Path"]]


class _BrowserOverrides(TypedDict, total=False):
    tls: _TlsOverrides
    http1: _Http1Overrides
    http2: _Http2Overrides


def _profile_call(
    function: Callable[_P, _T], *args: _P.args, **kwargs: _P.kwargs
) -> _T:
    try:
        return _call(function, *args, **kwargs)
    except _native.NativeProfileError as error:
        kind, field = cast(tuple[str, str], error.args)
        raise ProfileError(kind, field) from None


@dataclass(frozen=True, slots=True, init=False)
class Profile:
    """Immutable native settings; imports do not retain catalog identity."""

    _native: _NativeProfile = _field(repr=False)

    def __init__(self) -> None:
        raise TypeError("use Profile.from_catalog or Profile.import_json")

    @classmethod
    def _wrap(cls, native: _NativeProfile) -> Profile:
        profile = object.__new__(cls)
        object.__setattr__(profile, "_native", native)
        return profile

    @classmethod
    def from_catalog(
        cls, exact_id: str, *, context: _CatalogContext | None = None
    ) -> Profile:
        return cls._wrap(
            _profile_call(_native.NativeProfile.from_catalog, exact_id, context)
        )

    @staticmethod
    def catalog_ids() -> list[str]:
        """List the exact identifiers available in the installed library."""
        return _native.NativeProfile.catalog_ids()

    @staticmethod
    def catalog_entries() -> tuple[ProfileCatalogEntry, ...]:
        """List installed recipe metadata in exact identifier order."""
        return tuple(
            _catalog_entry(fields)
            for fields in _profile_call(_native.NativeProfile.catalog_entries)
        )

    @staticmethod
    def catalog_entry(name: str) -> ProfileCatalogEntry:
        """Look up installed recipe metadata by exact identifier or short selector."""
        return _catalog_entry(_profile_call(_native.NativeProfile.catalog_entry, name))

    @classmethod
    def browser(cls, selector: str, **overrides: Unpack[_BrowserOverrides]) -> Profile:
        """Keep the browser's default context and replace only supplied settings."""
        if overrides:
            document = _json.dumps(overrides, allow_nan=False).encode()
            return cls._wrap(
                _profile_call(_native.NativeProfile.browser, selector, document)
            )
        return cls._wrap(_profile_call(_native.NativeProfile.browser, selector))

    @classmethod
    def from_declaration(cls, declaration: dict[str, object]) -> Profile:
        """Resolve inline sparse overrides against a pinned catalog base."""
        document = _json.dumps(declaration, ensure_ascii=True, allow_nan=False).encode()
        return cls._wrap(
            _profile_call(_native.NativeProfile.from_declaration, document)
        )

    def inspect(self) -> dict[str, object]:
        """Return resolved identity and caller header requirements by context and protocol."""
        document = bytes(_profile_call(self._native.inspect_json))
        return cast(dict[str, object], _json.loads(document))

    @classmethod
    def import_json(cls, document: bytes) -> Profile:
        if not isinstance(document, bytes):
            raise TypeError("profile documents must be bytes")
        return cls._wrap(_profile_call(_native.NativeProfile.import_json, document))

    @classmethod
    def import_ja3(cls, description: str, *, base: Profile) -> ImportedProfile:
        """Import raw JA3 using the base for its missing settings."""
        _import_input(description, str, base)
        return _imported(
            _profile_call(_native.NativeProfile.import_ja3, description, base._native)
        )

    @classmethod
    def import_client_hello(cls, handshake: bytes, *, base: Profile) -> ImportedProfile:
        """Import a TCP handshake including its four-byte header, without a TLS record."""
        _import_input(handshake, bytes, base)
        return _imported(
            _profile_call(
                _native.NativeProfile.import_client_hello, handshake, base._native
            )
        )

    @classmethod
    def import_akamai(cls, description: str, *, base: Profile) -> ImportedProfile:
        """Import ordered HTTP/2 settings, window update and pseudo-header order."""
        _import_input(description, str, base)
        return _imported(
            _profile_call(
                _native.NativeProfile.import_akamai, description, base._native
            )
        )

    @classmethod
    def import_ja4(
        cls,
        description: str,
        *,
        format: Literal["sorted", "original"],
        base: Profile,
    ) -> ImportedProfile:
        """Import raw JA4; sorted input retains the explicit base's ordering."""
        _import_input(description, str, base)
        return _imported(
            _profile_call(
                _native.NativeProfile.import_ja4, description, format, base._native
            )
        )

    @classmethod
    def import_quic_transport(
        cls, parameters: bytes, *, base: Profile
    ) -> ImportedProfile:
        """Import extension 57 payload bytes; connection IDs are generated afresh."""
        _import_input(parameters, bytes, base)
        return _imported(
            _profile_call(
                _native.NativeProfile.import_quic_transport, parameters, base._native
            )
        )

    def export_json(self) -> bytes:
        return _profile_call(self._native.export_json)

    def describe(self) -> dict[str, object]:
        """Return a fresh editable document, including literal header values."""
        return cast(dict[str, object], _json.loads(self.export_json()))

    @property
    def catalog_id(self) -> str | None:
        return self._native.catalog_id

    @property
    def catalog_metadata(self) -> ProfileCatalogEntry | None:
        """Return evidence for the catalog record that created this profile."""
        fields = _profile_call(lambda: self._native.catalog_metadata)
        return None if fields is None else _catalog_entry(fields)


@dataclass(frozen=True, slots=True)
class ImportedProfile:
    """Custom profile and canonical paths supplied by input or retained from its base."""

    profile: Profile
    observed_fields: tuple[str, ...]
    supplemented_fields: tuple[str, ...]


def _import_input(
    value: object, expected: type[str] | type[bytes], base: Profile
) -> None:
    if not isinstance(base, Profile):
        raise TypeError("base must be a Profile")
    if not isinstance(value, expected):
        raise TypeError(
            "description must be str" if expected is str else "input must be bytes"
        )


def _imported(result: tuple[_NativeProfile, list[str], list[str]]) -> ImportedProfile:
    profile, observed, supplemented = result
    return ImportedProfile(Profile._wrap(profile), tuple(observed), tuple(supplemented))
