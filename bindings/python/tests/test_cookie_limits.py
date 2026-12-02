"""Cookie limits apply to native wire, jar and checkpoint operations."""

import sys
import unittest
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace

from phantom_http import (
    AsyncClient,
    Client,
    CookieLimits,
    CookieSnapshot,
    CookieSnapshotError,
    Error,
    SessionSharing,
    SessionSnapshotError,
    _native,
)
from test_settings_transport import PROFILE, SettingsHandler, peer

AT_LIMIT = "kept=yes; Path=/"
OVER_LIMIT = "rejected=private; Path=/"


class CookieOrigin(SettingsHandler):
    def end_headers(self):
        self.send_header("Set-Cookie", AT_LIMIT)
        self.send_header("Set-Cookie", OVER_LIMIT)
        super().end_headers()


class CookieLimitsTests(unittest.TestCase):
    def test_defaults_and_disabled_jar_are_preserved(self):
        url = "https://example.com/"
        settings = CookieLimits()
        self.assertEqual(
            (
                settings.max_cookie_bytes,
                settings.max_cookies_per_domain,
                settings.max_cookies,
            ),
            (4096, 180, 3300),
        )
        for configured in (True, settings):
            with Client(profile=PROFILE, cookies=configured) as client:
                client.cookies.set(url, "at=" + "x" * 4093)
                before = client.export_cookies()
                with self.assertRaises(Error) as caught:
                    client.cookies.set(url, "at=" + "x" * 4094)
                self.assertEqual(caught.exception.kind, "invalid_cookie")
                self.assertEqual(client.export_cookies(), before)

        with Client(profile=PROFILE, cookies=False) as disabled:
            self.assertEqual(len(disabled.cookies), 0)
            self.assertIsNone(disabled.export_cookies())
            with self.assertRaises(Error) as caught:
                disabled.cookies.set(url, "value=1")
            self.assertEqual(caught.exception.kind, "cookies_disabled")

    def test_count_limit_evicts_across_the_registrable_domain(self):
        limits = CookieLimits(max_cookies_per_domain=6)
        with Client(profile=PROFILE, cookies=limits) as client:
            client.cookies.set("https://example.net/", "other=1")
            for index in range(7):
                host = "a.example.com" if index % 2 == 0 else "b.example.com"
                secure = "; Secure" if index == 0 else ""
                client.cookies.set(f"https://{host}/", f"entry{index}=1{secure}")
            self.assertEqual(len(client.cookies), 6)
            self.assertEqual(
                {entry.name for entry in client.export_cookies().entries},
                {"other", "entry0", "entry3", "entry4", "entry5", "entry6"},
            )

    def test_total_limit_evicts_across_unrelated_domains(self):
        limits = CookieLimits(max_cookies=11)
        with Client(profile=PROFILE, cookies=limits) as client:
            for index in range(12):
                client.cookies.set(f"https://example{index}.com/", f"entry{index}=1")
            self.assertEqual(len(client.cookies), 10)
            self.assertIsNone(client.cookies.for_url("https://example0.com/"))
            self.assertIsNone(client.cookies.for_url("https://example1.com/"))
            self.assertEqual(
                client.cookies.for_url("https://example2.com/"), "entry2=1"
            )
            self.assertEqual(
                client.cookies.for_url("https://example11.com/"), "entry11=1"
            )

    def test_shared_and_isolated_forks_keep_the_configured_limits(self):
        url = "https://example.com/"
        limits = CookieLimits(
            max_cookie_bytes=16, max_cookies_per_domain=1, max_cookies=1
        )
        with (
            Client(profile=PROFILE, cookies=limits) as source,
            source.fork(sharing=SessionSharing(cookies=True)) as shared,
            source.fork() as isolated,
            Client(profile=PROFILE, cookies=limits) as separate,
        ):
            source.cookies.set(url, "first=1")
            self.assertEqual(shared.cookies.for_url(url), "first=1")
            self.assertIsNone(isolated.cookies.for_url(url))
            self.assertIsNone(separate.cookies.for_url(url))

            shared.cookies.set(url, "second=2")
            isolated.cookies.set(url, "third=3")
            isolated.cookies.set(url, "fourth=4")
            self.assertEqual(source.cookies.for_url(url), "second=2")
            self.assertEqual(isolated.cookies.for_url(url), "fourth=4")
            self.assertIsNone(separate.cookies.for_url(url))
            for fork in (shared, isolated):
                with self.assertRaises(Error) as caught:
                    fork.cookies.set(url, OVER_LIMIT)
                self.assertEqual(caught.exception.kind, "invalid_cookie")

    def test_import_and_restore_fail_without_mutating_the_receiving_jar(self):
        url = "https://example.com/"
        key = bytes(range(32))
        with (
            Client(profile=PROFILE) as source,
            Client(
                profile=PROFILE, cookies=CookieLimits(max_cookie_bytes=64)
            ) as bounded,
            Client(
                profile=PROFILE, cookies=CookieLimits(max_cookies_per_domain=1)
            ) as small,
        ):
            source.cookies.set(url, "first=1")
            source.cookies.set(url, "second=" + "private" * 12)
            snapshot = source.export_cookies()
            self.assertIsInstance(snapshot, CookieSnapshot)
            bounded.cookies.set(url, "existing=kept")
            prior = bounded.export_cookies()
            with self.assertRaises(CookieSnapshotError) as caught:
                bounded.import_cookies(snapshot)
            self.assertEqual(caught.exception.kind, "cookie_too_large")
            self.assertEqual(caught.exception.entry_index, 1)
            self.assertNotIn("private", str(caught.exception))
            self.assertEqual(bounded.export_cookies(), prior)

            checkpoint = source.export_session(key)
            small.cookies.set(url, "existing=kept")
            prior = small.export_cookies()
            with self.assertRaises(SessionSnapshotError) as caught:
                small.restore_session(checkpoint, key)
            self.assertEqual(caught.exception.kind, "capacity")
            self.assertEqual(small.export_cookies(), prior)
            self.assertEqual(source.export_cookies(), snapshot)

    def test_limits_are_frozen_keyword_only_and_checked_again_on_client_admission(self):
        settings = CookieLimits()
        with self.assertRaises(TypeError):
            CookieLimits(4096)
        with self.assertRaises(FrozenInstanceError):
            settings.max_cookies = 12
        maximum = 2 * sys.maxsize + 1
        for name in vars(settings):
            self.assertEqual(
                getattr(replace(settings, **{name: maximum}), name), maximum
            )
            for value, error_type in (
                (True, TypeError),
                (0, ValueError),
                (-1, ValueError),
                (maximum + 1, ValueError),
            ):
                with (
                    self.subTest(name=name, value=value),
                    self.assertRaisesRegex(error_type, name),
                ):
                    replace(settings, **{name: value})

        object.__setattr__(settings, "max_cookies", True)
        for client in (Client, AsyncClient):
            with self.assertRaisesRegex(TypeError, "max_cookies"):
                client(profile=PROFILE, cookies=settings)
            with self.assertRaises(TypeError):
                client(profile=PROFILE, cookies=1)

    def test_native_boundary_checks_exact_positive_usize_fields(self):
        class NumericSubclass(int):
            def __index__(self):
                raise AssertionError("private conversion callback")

        settings = vars(CookieLimits())
        for field, value in (
            ("max_cookie_bytes", NumericSubclass(10)),
            ("max_cookies_per_domain", True),
            ("max_cookies_per_domain", 2 * sys.maxsize + 2),
            ("max_cookies", 0),
        ):
            invalid = SimpleNamespace(**(settings | {field: value}))
            with (
                self.subTest(field=field, value=value),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.NativeClient(PROFILE, "h1", cookie_limits=invalid)
            self.assertEqual(caught.exception.args[:2], ("input", f"invalid_{field}"))

        with self.assertRaises(_native.NativeError) as caught:
            _native.NativeClient(PROFILE, "h1", cookie_limits=SimpleNamespace())
        self.assertEqual(caught.exception.args[:2], ("input", "invalid_cookie_limits"))


class CookieWireLimitsTests(unittest.IsolatedAsyncioTestCase):
    async def test_set_cookie_byte_limit_applies_before_next_wire_request(self):
        limits = CookieLimits(max_cookie_bytes=len(AT_LIMIT.encode("ascii")))
        with peer() as origin:
            origin.RequestHandlerClass = CookieOrigin
            async with AsyncClient(
                profile=PROFILE, protocol="h1", context="raw", cookies=limits
            ) as client:
                for _ in range(2):
                    async with await client.get(origin.url) as response:
                        self.assertEqual(await response.read(max_bytes=5), b"hello")
                self.assertEqual(client.cookies.for_url(origin.url), "kept=yes")
            self.assertEqual(
                [
                    [value for name, value in headers if name.lower() == "cookie"]
                    for _, _, headers, _ in origin.requests
                ],
                [[], ["kept=yes"]],
            )
