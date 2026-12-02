"""Explicit proxy snapshots against independent loopback routes."""

import os
import subprocess
import sys
import unittest
from collections import UserDict
from dataclasses import FrozenInstanceError
from urllib.parse import urlsplit

from phantom_http import (
    INHERIT,
    AsyncClient,
    EnvironmentProxies,
    EnvironmentProxyError,
    Error,
    RedirectPolicy,
)
from test_settings_transport import PROFILE, SettingsHandler, peer


class RedirectingProxy(SettingsHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        self.send_response(302)
        self.send_header("Location", self.server.destination)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()


class SnapshotTests(unittest.TestCase):
    def test_native_validation_reports_the_selected_name_and_redacts_values(self):
        for variable, value, kind in (
            (
                "http_proxy",
                "unsupported://fixture-secret.invalid",
                "unsupported_proxy_scheme",
            ),
            (
                "https_proxy",
                "http://user:%zz@fixture-secret.invalid",
                "invalid_credentials",
            ),
            ("no_proxy", "http://fixture-secret.invalid", "invalid_bypass_rule"),
            ("ALL_PROXY", "fixture-secret" * 2600, "too_large"),
            ("all_proxy", "é" * 16385, "too_large"),
            ("HTTP_PROXY", "http://fixture-secret\ud800.invalid", "non_unicode_value"),
        ):
            with (
                self.subTest(variable=variable, kind=kind),
                self.assertRaises(EnvironmentProxyError) as caught,
            ):
                EnvironmentProxies.from_values({variable: value})
            failure = caught.exception
            self.assertIsInstance(failure, Error)
            self.assertEqual(
                (failure.category, failure.kind, failure.variable),
                (
                    "environment_proxy",
                    kind,
                    variable,
                ),
            )
            self.assertIn(variable, str(failure))
            self.assertNotIn("fixture-secret", str(failure))
            self.assertNotIn("fixture-secret", repr(failure))
            self.assertIsNone(failure.__cause__)

    def test_shadowed_and_cgi_ignored_values_are_not_parsed(self):
        snapshots = (
            EnvironmentProxies.from_values(
                UserDict(
                    {
                        "http_proxy": "",
                        "HTTP_PROXY": "x" * 32769,
                        "https_proxy": "http://127.0.0.1:1",
                        "HTTPS_PROXY": "http://fixture-secret\ud800.invalid",
                        "IGNORED_SETTING": "unsupported://fixture-secret.invalid",
                    }
                )
            ),
            EnvironmentProxies.from_values(
                {
                    "HTTP_PROXY": "http://fixture-secret\ud800.invalid",
                    "REQUEST_METHOD": "",
                }
            ),
        )
        for snapshot in snapshots:
            self.assertEqual(repr(snapshot), "EnvironmentProxies()")
            with self.assertRaises(FrozenInstanceError):
                snapshot._native = object()

        with self.assertRaisesRegex(TypeError, "values must be a mapping"):
            EnvironmentProxies.from_values([("http_proxy", "http://127.0.0.1:1")])
        with self.assertRaisesRegex(TypeError, "environment proxy values must be str"):
            EnvironmentProxies.from_values({"http_proxy": 10})
        with self.assertRaisesRegex(TypeError, "use EnvironmentProxies.from_env"):
            EnvironmentProxies()

    def test_from_env_is_opt_in_and_retains_its_snapshot(self):
        names = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "request_method"}
        environment = {
            name: value
            for name, value in os.environ.items()
            if name.lower() not in names
        }
        with (
            peer() as first,
            peer() as second,
            peer() as origin,
        ):
            environment["HTTP_PROXY"] = first.url
            script = """
import os
import sys

from phantom_http import Client, EnvironmentProxies

profile, origin, replacement = sys.argv[1:]
snapshot = EnvironmentProxies.from_env()
os.environ["HTTP_PROXY"] = replacement
for path, settings in (
    ("/direct", {}),
    ("/snapshot", {"environment_proxies": snapshot}),
    ("/fresh", {"environment_proxies": EnvironmentProxies.from_env()}),
):
    with Client(profile=profile, protocol="h1", context="raw", timeout_ms=5000, **settings) as client:
        with client.get(origin + path) as response:
            assert response.read(max_bytes=5) == b"hello"
"""
            finished = subprocess.run(
                [sys.executable, "-c", script, PROFILE, origin.url, second.url],
                env=environment,
                capture_output=True,
                encoding="utf-8",
                timeout=20,
                check=False,
            )
            self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertEqual([row[0] for row in origin.requests], ["/direct"])
        self.assertEqual([row[0] for row in first.requests], [origin.url + "/snapshot"])
        self.assertEqual([row[0] for row in second.requests], [origin.url + "/fresh"])


class EnvironmentRouteTests(unittest.IsolatedAsyncioTestCase):
    async def test_explicit_request_and_client_routes_override_an_owned_snapshot(self):
        with peer() as environment, peer() as explicit, peer() as origin:
            values = {"http_proxy": environment.url}
            snapshot = EnvironmentProxies.from_values(values)
            values["http_proxy"] = explicit.url

            async with AsyncClient(
                profile=PROFILE,
                protocol="h1",
                context="raw",
                timeout_ms=5000,
                environment_proxies=snapshot,
            ) as client:
                for path, override in (
                    ("/snapshot", INHERIT),
                    ("/request-direct", None),
                    ("/request-proxy", explicit.url),
                ):
                    async with await client.get(
                        origin.url + path, proxy=override
                    ) as response:
                        self.assertEqual(await response.read(max_bytes=5), b"hello")

            async with (
                AsyncClient(
                    profile=PROFILE,
                    protocol="h1",
                    context="raw",
                    timeout_ms=5000,
                    environment_proxies=snapshot,
                    proxy=None,
                ) as client,
                await client.get(origin.url + "/client-direct") as response,
            ):
                self.assertEqual(await response.read(max_bytes=5), b"hello")

            async with (
                AsyncClient(
                    profile=PROFILE,
                    protocol="h1",
                    context="raw",
                    timeout_ms=5000,
                    environment_proxies=snapshot,
                    proxy=explicit.url,
                ) as client,
                await client.get(origin.url + "/client-proxy") as response,
            ):
                self.assertEqual(await response.read(max_bytes=5), b"hello")

        self.assertEqual(
            [row[0] for row in environment.requests], [origin.url + "/snapshot"]
        )
        self.assertEqual(
            [row[0] for row in origin.requests], ["/request-direct", "/client-direct"]
        )
        self.assertEqual(
            [row[0] for row in explicit.requests],
            [
                origin.url + "/request-proxy",
                origin.url + "/client-proxy",
            ],
        )

    async def test_empty_scheme_falls_back_and_redirect_reselects_a_bypass_route(self):
        with peer() as forward, peer() as origin:
            forward.RequestHandlerClass = RedirectingProxy
            forward.destination = origin.url + "/bypassed"
            snapshot = EnvironmentProxies.from_values(
                {
                    "http_proxy": "",
                    "HTTP_PROXY": "invalid://fixture-secret",
                    "ALL_PROXY": forward.url,
                    "no_proxy": urlsplit(origin.url).netloc,
                }
            )

            async with AsyncClient(
                profile=PROFILE,
                protocol="h1",
                context="raw",
                timeout_ms=5000,
                environment_proxies=snapshot,
                redirect_policy=RedirectPolicy.limited(1),
            ) as client:
                response = await client.get("http://origin.invalid/start")
                self.assertEqual(await response.read(max_bytes=5), b"hello")
                self.assertEqual(response.redirects_followed, 1)
                self.assertEqual(response.url, origin.url + "/bypassed")

        self.assertEqual(forward.requests, ["http://origin.invalid/start"])
        self.assertEqual([row[0] for row in origin.requests], ["/bypassed"])
