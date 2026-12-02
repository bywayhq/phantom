"""Explicit snapshots of environment proxy settings."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, cast

from . import _native
from ._errors import _P, Error

if TYPE_CHECKING:
    from ._native import NativeEnvironmentProxies as _NativeEnvironmentProxies


class EnvironmentProxyError(Error):
    """A rejected environment setting, identified by name and failure kind."""

    def __init__(self, kind: str, variable: str) -> None:
        super().__init__("environment_proxy", kind)
        self.variable = variable
        self.args = (f"environment_proxy: {kind} at {variable}",)


@dataclass(frozen=True, slots=True, init=False, eq=False)
class EnvironmentProxies:
    """A reusable proxy snapshot that clients only apply when supplied."""

    _native: _native.NativeEnvironmentProxies = field(repr=False)

    def __init__(self) -> None:
        raise TypeError(
            "use EnvironmentProxies.from_env or EnvironmentProxies.from_values"
        )

    @classmethod
    def from_env(cls) -> EnvironmentProxies:
        """Read the process proxy environment once."""
        return cls._snapshot(_native.NativeEnvironmentProxies.from_env)

    @classmethod
    def from_values(cls, values: Mapping[str, str]) -> EnvironmentProxies:
        """Parse a supplied mapping without reading the process environment."""
        if not isinstance(values, Mapping):
            raise TypeError("environment proxy values must be a mapping")
        return cls._snapshot(_native.NativeEnvironmentProxies.from_values, values)

    @classmethod
    def _snapshot(
        cls,
        factory: Callable[_P, _NativeEnvironmentProxies],
        *args: _P.args,
        **kwargs: _P.kwargs,
    ) -> EnvironmentProxies:
        try:
            native = factory(*args, **kwargs)
        except _native.NativeEnvironmentProxyError as error:
            kind, variable = cast(tuple[str, str], error.args)
            raise EnvironmentProxyError(kind, variable) from None
        snapshot = object.__new__(cls)
        object.__setattr__(snapshot, "_native", native)
        return snapshot
