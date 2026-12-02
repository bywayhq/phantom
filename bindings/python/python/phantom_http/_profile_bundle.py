"""Offline bundles of validated profiles and publisher references."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from . import _native
from ._profile import Profile, _profile_call


@dataclass(frozen=True, slots=True)
class ProfileProvenance:
    """A publisher-supplied source and revision. The source is never fetched."""

    source: str = field(repr=False)
    revision: str = field(repr=False)


@dataclass(frozen=True, slots=True, init=False, eq=False)
class ProfileBundle(Mapping[str, Profile]):
    """An immutable mapping with exact-name lookup and sorted iteration."""

    id: str = field(repr=False)
    revision: int = field(repr=False)
    sha256: str = field(repr=False)
    _entries: Mapping[str, tuple[Profile, tuple[ProfileProvenance, ...]]] = field(
        repr=False
    )

    def __init__(self) -> None:
        raise TypeError("use ProfileBundle.from_json")

    @classmethod
    def from_json(cls, document: bytes) -> ProfileBundle:
        """Validate a complete bundle and hash the exact supplied bytes."""
        if not isinstance(document, bytes):
            raise TypeError("profile bundle documents must be bytes")
        identifier, revision, digest, entries = _profile_call(
            _native.parse_profile_bundle, document
        )
        bundle = object.__new__(cls)
        object.__setattr__(bundle, "id", identifier)
        object.__setattr__(bundle, "revision", revision)
        object.__setattr__(bundle, "sha256", digest)
        object.__setattr__(
            bundle,
            "_entries",
            MappingProxyType(
                {
                    name: (
                        Profile._wrap(profile),
                        tuple(
                            ProfileProvenance(*reference) for reference in references
                        ),
                    )
                    for name, profile, references in entries
                }
            ),
        )
        return bundle

    def __getitem__(self, name: str) -> Profile:
        return self._entries[name][0]

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def provenance(self, name: str) -> tuple[ProfileProvenance, ...]:
        """Return references for an exact name. A missing name raises KeyError."""
        return self._entries[name][1]
