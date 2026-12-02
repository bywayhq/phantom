"""Explicit reusable request templates selected from a profile."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, TypeAlias

from . import _native
from ._errors import _call
from ._profile import Profile
from ._request import _CatalogContext

_RequestTemplateContext: TypeAlias = _CatalogContext | Literal["profile"]


@dataclass(frozen=True, slots=True, init=False, eq=False)
class RequestTemplate:
    """Validated, ordered request fields that can be reused across clients."""

    _native: _native.NativeRequestTemplate = field(repr=False)

    def __init__(self) -> None:
        raise TypeError("use RequestTemplate.from_profile")

    @classmethod
    def from_profile(
        cls, profile: Profile, *, context: _RequestTemplateContext = "profile"
    ) -> RequestTemplate:
        """Prepare the profile's attached template or one of its named contexts."""
        if not isinstance(profile, Profile):
            raise TypeError("profile must be a Profile")
        if not isinstance(context, str):
            raise TypeError("context must be str")
        native = _call(
            _native.NativeRequestTemplate.from_profile, profile._native, context
        )
        template = object.__new__(cls)
        object.__setattr__(template, "_native", native)
        return template
