"""Bounded network settings passed directly to the core client."""

import sys
import unicodedata
from dataclasses import dataclass, field
from typing import Literal

from ._configuration import INHERIT, _Inherit
from ._dns import DnsOverHttps, DnsOverTls
from ._resolver import AsyncDnsResolver, DnsResolver


def _text_size(value: str, remaining: int, name: str) -> int:
    if type(value) is not str:
        raise TypeError(f"{name} must be str")
    if len(value) > remaining:
        raise ValueError("network exceeds 65536 UTF-8 bytes")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError:
        raise ValueError(f"{name} must be valid UTF-8") from None
    if size > remaining:
        raise ValueError("network exceeds 65536 UTF-8 bytes")
    return remaining - size


@dataclass(frozen=True)
class HostOverride:
    """Resolve a logical host to ordered IP addresses; an empty tuple blocks it."""

    host: str = field(repr=False)
    addresses: tuple[str, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        if type(self.addresses) is not tuple:
            raise TypeError("addresses must be a tuple")
        if len(self.addresses) + 1 > 1024:
            raise ValueError("network exceeds 1024 entries")
        remaining = _text_size(self.host, 65536, "host")
        for address in self.addresses:
            remaining = _text_size(address, remaining, "addresses")


@dataclass(frozen=True, kw_only=True)
class DnsCacheSettings:
    """An explicit policy for addresses the client resolves locally.

    Durations are in seconds. ttl is the fallback positive lifetime, and
    min_record_ttl floors positive record TTLs. stale_grace permits stale
    positive answers while refreshing. Caller DNS answers keep their stated
    positive lifetimes. negative_ttl caps how long to cache negative answers,
    and None disables negative caching. Resolver callback exceptions stay failures.
    system_ttl="firefox_windows" uses native TTLs for system lookups on Windows.
    Set max_unusable_addresses to remember failed IPs per cache record.
    """

    max_entries: int
    ttl: float
    min_record_ttl: float = 0.0
    stale_grace: float = 0.0
    negative_ttl: float | None = None
    system_ttl: Literal["ignore", "firefox_windows"] = "ignore"
    max_unusable_addresses: int | None = None

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _positive_capacity(self.max_entries, "max_entries")
        for name, value in (
            ("ttl", self.ttl),
            ("min_record_ttl", self.min_record_ttl),
            ("stale_grace", self.stale_grace),
        ):
            _duration_seconds(value, name)
        if self.negative_ttl is not None:
            _duration_seconds(self.negative_ttl, "negative_ttl")
        if type(self.system_ttl) is not str:
            raise TypeError("system_ttl must be str")
        if self.system_ttl not in ("ignore", "firefox_windows"):
            raise ValueError("system_ttl must be ignore or firefox_windows")
        if self.max_unusable_addresses is not None:
            _positive_capacity(self.max_unusable_addresses, "max_unusable_addresses")


def _positive_capacity(value: int, name: str) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if not 0 < value <= 2 * sys.maxsize + 1:
        raise ValueError(f"{name} must fit a positive native usize")


def _duration_seconds(value: object, name: str) -> None:
    if type(value) is not int and type(value) is not float:
        raise TypeError(f"{name} must be seconds as int or float")
    if not 0 <= value < 2**64:
        raise ValueError(f"{name} must be finite nonnegative seconds below 2**64")


def _validate_checkpoint_namespace(value: object) -> None:
    name = "https_record_checkpoint_namespace"
    if type(value) is not str:
        raise TypeError(f"{name} must be str")
    if not 1 <= len(value) <= 256:
        raise ValueError(f"{name} must contain 1 to 256 UTF-8 bytes")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError:
        raise ValueError(f"{name} must be valid UTF-8") from None
    if size > 256 or any(unicodedata.category(char) == "Cc" for char in value):
        raise ValueError(f"{name} must contain 1 to 256 UTF-8 bytes without controls")


@dataclass(frozen=True, kw_only=True)
class AltSvcRttDelay:
    """Choose the origin delay using bounded, client-local HTTP/3 RTT history.

    max_age and additional_delay are seconds. The origin starts immediately
    before the first verified direct HTTP/3 success. With fresh history the
    core scales RTT by 1.5, adds additional_delay, and caps the delay at 3 s.
    """

    capacity: int
    max_age: float
    additional_delay: float = 0.0

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _positive_capacity(self.capacity, "capacity")
        _duration_seconds(self.max_age, "max_age")
        if self.max_age == 0:
            raise ValueError("max_age must be positive")
        _duration_seconds(self.additional_delay, "additional_delay")


@dataclass(frozen=True, kw_only=True)
class AltSvcRace:
    """Race learned HTTP/3 alternatives against the origin for negotiated HTTPS.

    origin_delay accepts fixed seconds or AltSvcRttDelay. The setup limit and
    broken backoff are in seconds. A failed alternative is held back for the
    initial period, which doubles on later failures up to the maximum.
    The first connection to finish setup carries the request.
    """

    origin_delay: float | AltSvcRttDelay
    alternative_setup_limit: float = 4.0
    max_alternatives: int = 1
    broken_backoff_initial: float = 300.0
    broken_backoff_maximum: float = 172800.0

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        if type(self.origin_delay) is AltSvcRttDelay:
            self.origin_delay._validate()
        else:
            _duration_seconds(self.origin_delay, "origin_delay")
        _duration_seconds(self.alternative_setup_limit, "alternative_setup_limit")
        if type(self.max_alternatives) is not int:
            raise TypeError("max_alternatives must be an integer")
        if not 1 <= self.max_alternatives <= 3:
            raise ValueError("max_alternatives must be between 1 and 3")
        _duration_seconds(self.broken_backoff_initial, "broken_backoff_initial")
        _duration_seconds(self.broken_backoff_maximum, "broken_backoff_maximum")
        if not 0 < self.broken_backoff_initial <= self.broken_backoff_maximum:
            raise ValueError("broken backoff requires 0 < initial <= maximum")


@dataclass(frozen=True, kw_only=True)
class NetworkOptions:
    """Override DNS answers and bind sources, without changing logical hosts.

    Entries share a 1024 count and 65536 UTF-8 byte bound. The last override
    for a normalized host, and the last source address per family, win.
    unix_socket connects direct H1/H2 through a fixed Unix pathname, retaining
    URL authority and TLS verification. TCP recipes, proxies, H3, source/DNS
    overrides and encrypted session checkpoints are unavailable with it.
    Paths are used verbatim; the library does not create or remove them.
    public_only admits public IPs for new direct connections. It excludes
    special-purpose ranges and cannot enforce proxy egress or revoke live pools.
    dns selects an encrypted endpoint or a shared caller resolver. Endpoints have
    their own 1024-entry/64-KiB bound. For address caching, INHERIT keeps the
    profile policy, None disables the cache, and DnsCacheSettings replaces it.
    A Unix socket cannot use a custom DNS cache.
    max_alt_svc_origins enables direct-route Alt-Svc discovery with this capacity.
    alt_svc_race requires this capacity and races learned HTTP/3 alternatives;
    None keeps sequential use.
    https_records enables HTTPS-record discovery on direct connections. It
    requires max_alt_svc_origins and uses the configured DnsOverHttps or
    DnsOverTls endpoint, sharing its trust and admission limits.
    alt_svc_https_lookup_timeout opts into a destination HTTPS-record lookup
    for learned direct alternatives, with a positive timeout in seconds.
    https_record_checkpoint_namespace asserts which discovery configurations
    may share completed answers through whole-session checkpoints.
    http3_early_data overrides the profile's 0-RTT offer on resumed HTTP/3
    connections. None keeps the profile's setting.
    """

    host_overrides: tuple[HostOverride, ...] = field(default=(), repr=False)
    local_addresses: tuple[str, ...] = field(default=(), repr=False)
    interface: str | None = field(default=None, repr=False)
    unix_socket: str | None = field(default=None, repr=False)
    public_only: bool = False
    dns: DnsOverHttps | DnsOverTls | DnsResolver | AsyncDnsResolver | None = field(
        default=None, repr=False
    )
    dns_cache: DnsCacheSettings | _Inherit | None = INHERIT
    max_alt_svc_origins: int | None = None
    alt_svc_race: AltSvcRace | None = None
    https_records: bool = False
    alt_svc_https_lookup_timeout: float | None = field(default=None, kw_only=True)
    https_record_checkpoint_namespace: str | None = field(
        default=None, repr=False, kw_only=True
    )
    http3_early_data: bool | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        if (
            self.http3_early_data is not None
            and type(self.http3_early_data) is not bool
        ):
            raise TypeError("http3_early_data must be bool or None")
        if type(self.https_records) is not bool:
            raise TypeError("https_records must be boolean")
        if self.alt_svc_https_lookup_timeout is not None:
            _duration_seconds(
                self.alt_svc_https_lookup_timeout, "alt_svc_https_lookup_timeout"
            )
            if self.alt_svc_https_lookup_timeout == 0:
                raise ValueError("alt_svc_https_lookup_timeout must be positive")
        if self.https_record_checkpoint_namespace is not None:
            _validate_checkpoint_namespace(self.https_record_checkpoint_namespace)
        if self.max_alt_svc_origins is not None and (
            type(self.max_alt_svc_origins) is not int
            or not 0 < self.max_alt_svc_origins <= sys.maxsize
        ):
            raise ValueError("max_alt_svc_origins must be a positive platform integer")
        if self.alt_svc_race is not None:
            if type(self.alt_svc_race) is not AltSvcRace:
                raise TypeError("alt_svc_race must be AltSvcRace or None")
            self.alt_svc_race._validate()
        if self.dns_cache is not INHERIT and self.dns_cache is not None:
            if type(self.dns_cache) is not DnsCacheSettings:
                raise TypeError("dns_cache must be DnsCacheSettings, INHERIT, or None")
            self.dns_cache._validate()
        if self.dns is not None:
            if type(self.dns) not in (
                DnsOverHttps,
                DnsOverTls,
                DnsResolver,
                AsyncDnsResolver,
            ):
                raise TypeError("dns must be an encrypted endpoint or caller resolver")
            self.dns._validate()
        if type(self.public_only) is not bool:
            raise TypeError("public_only must be boolean")
        if type(self.host_overrides) is not tuple:
            raise TypeError("host_overrides must be a tuple")
        if type(self.local_addresses) is not tuple:
            raise TypeError("local_addresses must be a tuple")
        count = len(self.host_overrides) + len(self.local_addresses)
        if count > 1024:
            raise ValueError("network exceeds 1024 entries")
        remaining = 65536
        for override in self.host_overrides:
            if type(override) is not HostOverride:
                raise TypeError("host_overrides must contain HostOverride")
            if type(override.addresses) is not tuple:
                raise TypeError("addresses must be a tuple")
            count += len(override.addresses)
            if count > 1024:
                raise ValueError("network exceeds 1024 entries")
            remaining = _text_size(override.host, remaining, "host")
            for address in override.addresses:
                remaining = _text_size(address, remaining, "addresses")
        for address in self.local_addresses:
            remaining = _text_size(address, remaining, "local_addresses")
        if self.interface is not None:
            remaining = _text_size(self.interface, remaining, "interface")
        if self.unix_socket is not None:
            _text_size(self.unix_socket, remaining, "unix_socket")
            if not self.unix_socket or "\x00" in self.unix_socket:
                raise ValueError("unix_socket must be a nonempty pathname without NUL")
