"""Parsed native client-certificate ownership."""

from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field as _field
from typing import (
    TYPE_CHECKING,
    TypedDict,
)

from . import _native
from ._errors import Error, _call

if TYPE_CHECKING:
    from ._native import NativeClientCertificate as _NativeClientCertificate


class _CertificateFields(TypedDict, total=False):
    client_certificate: _NativeClientCertificate
    client_certificates_for: tuple[tuple[str, _NativeClientCertificate], ...]


_MAX_ORIGINS = 256
_MAX_ORIGIN_BYTES = 65536
_MAX_TOTAL_ORIGIN_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True, init=False, eq=False, repr=False)
class ClientCertificate:
    """Parsed leaf-first chain and matching unencrypted key; no implicit file IO.

    Inputs total at most 16 MiB; DER chains contain one through 256 certificates.
    Parsing releases the GIL. The owner has no private-key export operation.
    Client origin mappings accept at most 256 ordered pairs, with 64 KiB per
    origin and 16 MiB aggregate UTF-8 origin bytes. The last core-normalized
    origin match wins; unmapped origins use the optional default certificate.
    """

    _native: _NativeClientCertificate = _field(repr=False)

    def __init__(self) -> None:
        raise TypeError("use ClientCertificate.from_pem or ClientCertificate.from_der")

    @classmethod
    def _wrap(cls, native: _NativeClientCertificate) -> ClientCertificate:
        certificate = object.__new__(cls)
        object.__setattr__(certificate, "_native", native)
        return certificate

    @classmethod
    def from_pem(
        cls, certificate_chain: bytes, private_key: bytes
    ) -> ClientCertificate:
        cls._check_bytes((certificate_chain,), private_key)
        return cls._wrap(
            _call(
                _native.NativeClientCertificate.from_pem, certificate_chain, private_key
            )
        )

    @classmethod
    def from_der(
        cls, certificate_chain: tuple[bytes, ...], private_key: bytes
    ) -> ClientCertificate:
        if not isinstance(certificate_chain, tuple):
            raise TypeError("certificate_chain must be a tuple of DER bytes")
        if not 1 <= len(certificate_chain) <= 256:
            raise Error("client_certificate", "invalid_chain_count")
        cls._check_bytes(certificate_chain, private_key)
        return cls._wrap(
            _call(
                _native.NativeClientCertificate.from_der, certificate_chain, private_key
            )
        )

    @staticmethod
    def _check_bytes(chain: tuple[bytes, ...], key: bytes) -> None:
        if not isinstance(key, bytes) or any(
            not isinstance(item, bytes) for item in chain
        ):
            raise TypeError("certificate chain and private key must be bytes")
        if len(key) + sum(map(len, chain)) > 16 * 1024 * 1024:
            raise Error("client_certificate", "too_large")

    def __repr__(self) -> str:
        return "ClientCertificate()"


def _certificate_fields(
    default: ClientCertificate | None,
    origins: tuple[tuple[str, ClientCertificate], ...],
) -> _CertificateFields:
    if default is not None and not isinstance(default, ClientCertificate):
        raise TypeError("client_certificate must be ClientCertificate")
    if not isinstance(origins, tuple):
        raise TypeError("client_certificates_for must be an ordered tuple of pairs")
    if len(origins) > _MAX_ORIGINS:
        raise Error("input", "too_many_client_certificate_origins")
    total = 0
    for pair in origins:
        if (
            not isinstance(pair, tuple)
            or len(pair) != 2
            or not isinstance(pair[0], str)
            or not isinstance(pair[1], ClientCertificate)
        ):
            raise TypeError(
                "client_certificates_for requires (origin, certificate) pairs"
            )
        if len(pair[0]) > _MAX_ORIGIN_BYTES:
            raise Error("input", "client_certificate_origins_too_large")
        try:
            size = len(pair[0].encode("utf-8"))
        except UnicodeError:
            raise Error("input", "invalid_client_certificates_for") from None
        total += size
        if size > _MAX_ORIGIN_BYTES or total > _MAX_TOTAL_ORIGIN_BYTES:
            raise Error("input", "client_certificate_origins_too_large")
    result: _CertificateFields = {}
    if default is not None:
        result["client_certificate"] = default._native
    if origins:
        result["client_certificates_for"] = tuple(
            (origin, certificate._native) for origin, certificate in origins
        )
    return result
