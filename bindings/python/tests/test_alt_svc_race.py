"""Learned Alt-Svc racing through a verified HTTPS origin and silent UDP peer."""

import socket
import ssl
import unittest
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace

from phantom_http import (
    AltSvcRace,
    AltSvcRttDelay,
    Client,
    Error,
    HostOverride,
    NetworkOptions,
    TimeoutError,
    Trust,
    _native,
)
from test_settings_transport import FIXTURES, PROFILE, ROOT, SettingsHandler, peer


class AlternativeOrigin(SettingsHandler):
    def end_headers(self):
        if self.path == "/learn":
            self.send_header("Alt-Svc", f'h3=":{self.server.alternative_port}"; ma=60')
        super().end_headers()


def bind_alternative(listener):
    for attempt in range(4):
        try:
            listener.bind(("127.0.0.1", 0))
            break
        except OSError as error:
            if getattr(error, "winerror", None) != 10055 or attempt == 3:
                raise
    listener.settimeout(5)
    return listener.getsockname()[1]


class AltSvcRaceTests(unittest.TestCase):
    def test_default_waits_for_alternative_but_race_sends_once_to_verified_origin(self):
        names = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(FIXTURES / "certificate.pem", FIXTURES / "key.pem")
        context.set_alpn_protocols(["http/1.1"])
        context.set_servername_callback(
            lambda _socket, name, _context: names.append(name)
        )
        policies = (None, AltSvcRace(origin_delay=0.1, alternative_setup_limit=4.0))
        with peer(tls_context=context) as origin:
            origin.RequestHandlerClass = AlternativeOrigin
            url = f"https://localhost:{origin.server_port}"
            for policy in policies:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as alternative:
                    origin.alternative_port = bind_alternative(alternative)
                    network = NetworkOptions(
                        host_overrides=(HostOverride("localhost", ("127.0.0.1",)),),
                        max_alt_svc_origins=4,
                        alt_svc_race=policy,
                    )
                    with Client(
                        profile=PROFILE,
                        protocol="negotiated",
                        context="raw",
                        trust=Trust(roots=(ROOT,)),
                        network=network,
                    ) as client:
                        with client.get(url + "/learn") as response:
                            self.assertEqual(response.read(max_bytes=5), b"hello")
                        entries = client.export_alt_svc().entries
                        self.assertEqual(len(entries), 1)
                        self.assertEqual(entries[0].origin, url)
                        self.assertEqual(
                            entries[0].alternative_port, origin.alternative_port
                        )
                        client.close_idle_connections()

                        if policy is None:
                            with self.assertRaises(TimeoutError):
                                client.get(url + "/sequential", timeout_ms=2000)
                        else:
                            with client.get(
                                url + "/raced", timeout_ms=2000
                            ) as response:
                                self.assertEqual(response.url, url + "/raced")
                                self.assertEqual(response.protocol, "h1")
                                self.assertEqual(response.read(max_bytes=5), b"hello")

                        packet, sender = alternative.recvfrom(65536)
                        self.assertGreaterEqual(len(packet), 1200)
                        self.assertEqual(sender[0], "127.0.0.1")

            self.assertEqual(
                [path for path, *_ in origin.requests], ["/learn", "/learn", "/raced"]
            )
            self.assertEqual(
                dict(origin.requests[-1][2])["Host"], f"localhost:{origin.server_port}"
            )
            self.assertEqual(set(names), {"localhost"})

    def test_settings_validate_at_construction_and_client_admission(self):
        rtt = AltSvcRttDelay(capacity=2, max_age=15, additional_delay=0.125)
        race = AltSvcRace(origin_delay=rtt)
        self.assertIs(
            NetworkOptions(max_alt_svc_origins=2, alt_svc_race=race).alt_svc_race, race
        )
        self.assertIsNone(NetworkOptions().alt_svc_race)
        with self.assertRaises(FrozenInstanceError):
            race.origin_delay = 0
        with self.assertRaises(FrozenInstanceError):
            rtt.capacity = 4
        for changes, error_type in (
            ({"origin_delay": True}, TypeError),
            ({"origin_delay": float("nan")}, ValueError),
            ({"alternative_setup_limit": -1}, ValueError),
            ({"alternative_setup_limit": 2**64}, ValueError),
            ({"max_alternatives": True}, TypeError),
            ({"max_alternatives": 4}, ValueError),
            ({"broken_backoff_initial": 0}, ValueError),
            ({"broken_backoff_maximum": 1}, ValueError),
        ):
            with self.subTest(changes=changes), self.assertRaises(error_type):
                replace(race, **changes)
        for changes, error_type in (
            ({"capacity": True}, TypeError),
            ({"max_age": 0}, ValueError),
            ({"additional_delay": float("inf")}, ValueError),
        ):
            with self.subTest(changes=changes), self.assertRaises(error_type):
                replace(rtt, **changes)
        with self.assertRaises(TypeError):
            NetworkOptions(alt_svc_race={})

        network = NetworkOptions(alt_svc_race=race)
        object.__setattr__(rtt, "capacity", 0)
        with self.assertRaisesRegex(ValueError, "capacity"):
            Client(profile=PROFILE, network=network)

    def test_racing_policy_requires_core_alt_svc_store(self):
        policy = AltSvcRace(origin_delay=0)
        with self.assertRaises(Error) as caught:
            Client(profile=PROFILE, network=NetworkOptions(alt_svc_race=policy))
        self.assertEqual(caught.exception.kind, "invalid_client_configuration")

    def test_native_parser_checks_exact_types_and_ranges(self):
        fields = vars(AltSvcRace(origin_delay=0))
        network = vars(NetworkOptions(max_alt_svc_origins=2, dns_cache=None))
        for changes, kind in (
            ({"origin_delay": -1}, "origin_delay"),
            ({"origin_delay": True}, "origin_delay"),
            ({"alternative_setup_limit": float("inf")}, "alternative_setup_limit"),
            ({"max_alternatives": 4}, "max_alternatives"),
            ({"broken_backoff_initial": 0}, "broken_backoff"),
            (
                {
                    "origin_delay": SimpleNamespace(
                        capacity=True, max_age=15, additional_delay=0
                    )
                },
                "rtt_capacity",
            ),
        ):
            override = SimpleNamespace(**(fields | changes))
            configured = SimpleNamespace(**(network | {"alt_svc_race": override}))
            with (
                self.subTest(changes=changes),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.NativeClient(PROFILE, "negotiated", network=configured)
            self.assertEqual(
                caught.exception.args[:2], ("input", f"invalid_alt_svc_{kind}")
            )
