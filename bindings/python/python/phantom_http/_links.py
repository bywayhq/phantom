"""Parsed Link fields from an already received response head."""

from __future__ import annotations

import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import cast

from . import _native
from ._errors import Error

_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


@dataclass(frozen=True, slots=True)
class LinkParameter:
    """A parameter with original name spelling and token or unescaped bytes."""

    name: str = field(repr=False)
    value: bytes | None = field(repr=False)

    @property
    def is_extended(self) -> bool:
        """Whether this is an extended parameter, whose value remains encoded."""
        return self.name.endswith("*")


@dataclass(frozen=True, slots=True)
class Link:
    """An unresolved URI reference with all parameters in received order."""

    target: str = field(repr=False)
    parameters: tuple[LinkParameter, ...] = field(repr=False)
    relations: tuple[str, ...] = field(repr=False)
    anchor: str | None = field(repr=False)

    def first_parameter(self, name: str) -> LinkParameter | None:
        """Return the first parameter with this ASCII case-insensitive name."""
        key = name.translate(_ASCII_LOWER)
        return next(
            (
                parameter
                for parameter in self.parameters
                if parameter.name.translate(_ASCII_LOWER) == key
            ),
            None,
        )

    def has_relation(self, relation: str) -> bool:
        """Match a relation ignoring ASCII case without normalizing its URI."""
        key = relation.translate(_ASCII_LOWER)
        return any(value.translate(_ASCII_LOWER) == key for value in self.relations)


class LinkParseError(Error):
    """A Link field error with zero-based field index and byte offset."""

    def __init__(self, kind: str, value_index: int, byte_offset: int) -> None:
        super().__init__("link", kind)
        self.value_index = value_index
        self.byte_offset = byte_offset
        self.args = (f"link: {kind} at value {value_index}, byte {byte_offset}",)


def _parse_links(values: Iterable[bytes], max_bytes: int) -> tuple[Link, ...]:
    if type(max_bytes) is not int:
        raise TypeError("max_bytes must be an integer")
    if not 0 <= max_bytes <= 2 * sys.maxsize + 1:
        raise ValueError("max_bytes must fit a nonnegative native size")
    try:
        links = _native.parse_response_links(values, max_bytes)
    except _native.NativeLinkParseError as error:
        kind, index, offset = cast(tuple[str, int, int], error.args)
        raise LinkParseError(kind, index, offset) from None
    return tuple(
        Link(
            target,
            tuple(LinkParameter(name, value) for name, value in parameters),
            tuple(relations),
            anchor,
        )
        for target, parameters, relations, anchor in links
    )
