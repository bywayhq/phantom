"""Explicit HTTP/3 alternative service destination."""

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class AltSvcAlternative:
    """Dial this HTTPS alternative with the original request's TLS identity.

    Supply a canonical lowercase hostname, a dotted IPv4 address or a
    compressed IPv6 address without brackets. The core validates canonical
    spelling when the exact HTTP/3 request is sent.
    """

    host: str = field(repr=False)
    port: int = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.host) is not str:
            raise TypeError("Alt-Svc host must be str")
        if not 1 <= len(self.host) <= 255 or not self.host.isascii():
            raise ValueError("Alt-Svc host must contain 1 to 255 ASCII bytes")
        if type(self.port) is not int:
            raise TypeError("Alt-Svc port must be an integer")
        if not 1 <= self.port <= 65535:
            raise ValueError("Alt-Svc port must be between 1 and 65535")

    def _native_fields(self) -> tuple[str, int]:
        return self.host, self.port
