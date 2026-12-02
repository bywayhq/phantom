"""Limits for the client's cookie jar."""

import sys
from dataclasses import dataclass


@dataclass(frozen=True, kw_only=True)
class CookieLimits:
    """Set the byte and count limits for a fresh client cookie jar.

    max_cookie_bytes bounds each full Set-Cookie field. The per-domain limit
    counts cookies across the registrable domain. Count limits trigger the
    core jar's eviction policy. All limits are positive platform integers.
    """

    max_cookie_bytes: int = 4096
    max_cookies_per_domain: int = 180
    max_cookies: int = 3300

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        for name, value in (
            ("max_cookie_bytes", self.max_cookie_bytes),
            ("max_cookies_per_domain", self.max_cookies_per_domain),
            ("max_cookies", self.max_cookies),
        ):
            if type(value) is not int:
                raise TypeError(f"{name} must be an integer")
            if not 1 <= value <= 2 * sys.maxsize + 1:
                raise ValueError(f"{name} must fit a positive platform integer")
