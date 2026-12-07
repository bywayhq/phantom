"""Ordered WebSocket compression offers and negotiated settings."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal, TypeAlias

PerMessageDeflateOfferParameter: TypeAlias = (
    Literal[
        "server_no_context_takeover",
        "client_no_context_takeover",
        "client_max_window_bits",
    ]
    | tuple[Literal["server_max_window_bits", "client_max_window_bits"], int]
)
_NativeCompression: TypeAlias = tuple[
    tuple[tuple[str, int | None], ...], int, int, bool
]


def _bounded_int(value: int, minimum: int, maximum: int, name: str) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")


@dataclass(frozen=True, slots=True, init=False)
class PerMessageDeflate:
    """Opt into WebSocket compression with a specific ordered offer.

    An empty offer_parameters emits the extension without parameters. A bare
    "client_max_window_bits" asks the server to choose the window. The encoder
    cap and the compression level apply locally after a successful negotiation.
    """

    offer_parameters: tuple[PerMessageDeflateOfferParameter, ...]
    client_encoder_window_bits: int
    compression_level: int
    compress_empty_messages: bool

    def __init__(
        self,
        *,
        offer_parameters: Iterable[PerMessageDeflateOfferParameter] = (
            "client_max_window_bits",
        ),
        client_encoder_window_bits: int = 15,
        compression_level: int = 6,
        compress_empty_messages: bool = True,
    ) -> None:
        _bounded_int(client_encoder_window_bits, 8, 15, "client_encoder_window_bits")
        _bounded_int(compression_level, 0, 9, "compression_level")
        if type(compress_empty_messages) is not bool:
            raise TypeError("compress_empty_messages must be bool")
        if isinstance(offer_parameters, (str, bytes)):
            raise TypeError("offer_parameters must be an iterable of parameters")
        parameters: list[PerMessageDeflateOfferParameter] = []
        seen: set[str] = set()
        name: str
        for parameter in offer_parameters:
            if len(parameters) == 4:
                raise ValueError("offer_parameters accepts at most four parameters")
            if type(parameter) is str:
                if parameter not in (
                    "server_no_context_takeover",
                    "client_no_context_takeover",
                    "client_max_window_bits",
                ):
                    raise ValueError("invalid bare permessage-deflate parameter")
                name = parameter
            elif type(parameter) is tuple and len(parameter) == 2:
                name, bits = parameter
                if type(name) is not str or name not in (
                    "server_max_window_bits",
                    "client_max_window_bits",
                ):
                    raise ValueError("invalid valued permessage-deflate parameter")
                _bounded_int(bits, 8, 15, "offer window bits")
            else:
                raise TypeError("invalid permessage-deflate parameter")
            if name in seen:
                raise ValueError("permessage-deflate offer parameters must be unique")
            seen.add(name)
            parameters.append(parameter)

        object.__setattr__(self, "offer_parameters", tuple(parameters))
        object.__setattr__(
            self, "client_encoder_window_bits", client_encoder_window_bits
        )
        object.__setattr__(self, "compression_level", compression_level)
        object.__setattr__(self, "compress_empty_messages", compress_empty_messages)

    def _native_fields(self) -> _NativeCompression:
        return (
            tuple(
                (parameter, None) if isinstance(parameter, str) else parameter
                for parameter in self.offer_parameters
            ),
            self.client_encoder_window_bits,
            self.compression_level,
            self.compress_empty_messages,
        )


@dataclass(frozen=True, slots=True)
class NegotiatedPerMessageDeflate:
    """Effective permessage-deflate settings for an established WebSocket."""

    server_no_context_takeover: bool
    client_no_context_takeover: bool
    server_max_window_bits: int
    client_max_window_bits: int
