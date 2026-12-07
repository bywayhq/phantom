"""Reusable request templates and declared slot fills on a loopback origin."""

import asyncio
import json
import socket
import unittest
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import patch

import phantom_http
from phantom_http import (
    AsyncClient,
    AttemptBudget,
    Client,
    Error,
    Header,
    Profile,
    RequestTemplate,
)
from test_context import ContextHandler
from test_convenience_facade import NativeClient
from test_uploads import PROFILE, server


def profile_with_slots():
    document = Profile.from_catalog(PROFILE, context="fetch").describe()
    fields = document["profile"]["request_template"]["http1_fields"]
    fields[:0] = [
        {"variant": "Literal", "name": "X-Template-First", "value": "first"},
        {"variant": "Caller", "name": "X-Template-Slot", "required": False},
        {"variant": "Literal", "name": "X-Template-Middle", "value": "middle"},
        {"variant": "Caller", "name": "X-Template-Other", "required": False},
        {"variant": "Literal", "name": "X-Template-Last", "value": "last"},
    ]
    return Profile.import_json(json.dumps(document).encode())


class RequestTemplateFacadeTests(unittest.IsolatedAsyncioTestCase):
    async def test_slot_headers_share_the_wire_budget_and_empty_slots_are_omitted(self):
        native = NativeClient()
        client = AsyncClient._from_native(native)
        profile = Profile.from_catalog(PROFILE, context="fetch")
        owner = object()
        received = []

        def from_profile(native_profile, context):
            received.append((native_profile, context))
            return owner

        with patch.object(
            phantom_http._native,
            "NativeRequestTemplate",
            SimpleNamespace(from_profile=from_profile),
            create=True,
        ):
            template = RequestTemplate.from_profile(profile)
        self.assertEqual(received, [(profile._native, "profile")])

        headers = [("X", b"a" * 65530)]
        await client.get(
            "/",
            template=template,
            headers=headers,
            trailers=[("T", "b")],
            slot_headers=iter((Header("S", b"yz", sensitive=True),)),
        )
        fields = native.calls[-1]
        self.assertEqual(fields["headers"], [("X", b"a" * 65530, False)])
        self.assertEqual(fields["trailers"], [("T", b"b", False)])
        self.assertEqual(fields["slot_headers"], [("S", b"yz", True)])
        self.assertIs(fields["template"], owner)

        await client.get("/", slot_headers=iter(()))
        for key in ("trailers", "slot_headers", "template"):
            self.assertNotIn(key, native.calls[-1])


class RequestTemplateTests(unittest.TestCase):
    def test_factory_owns_validated_fields_and_requires_a_selected_context(self):
        profile = Profile.from_catalog(PROFILE)
        with self.assertRaises(Error) as missing:
            RequestTemplate.from_profile(profile)
        self.assertEqual(missing.exception.kind, "context_unavailable")
        with self.assertRaises(Error) as unknown:
            RequestTemplate.from_profile(profile, context="raw")
        self.assertEqual(unknown.exception.kind, "invalid_context")
        with self.assertRaisesRegex(TypeError, "profile must be a Profile"):
            RequestTemplate.from_profile(PROFILE)

        template = RequestTemplate.from_profile(profile, context="fetch")
        with self.assertRaises(FrozenInstanceError):
            template._native = object()
        with self.assertRaisesRegex(TypeError, "use RequestTemplate.from_profile"):
            RequestTemplate()

    def test_sync_stream_and_verb_reuse_template_with_wire_order_and_spelling(self):
        template = RequestTemplate.from_profile(profile_with_slots())
        with (
            server(ContextHandler) as (peer, url),
            Client(profile=PROFILE, protocol="h1", context="navigation") as client,
        ):
            with client.stream(
                "GET",
                url,
                template=template,
                slot_headers=[
                    Header("x-template-other", b"last-slot", sensitive=True),
                    ("x-tEmPlAtE-sLoT", "first-slot"),
                ],
                headers=[("X-Caller-Trailing", "tail")],
            ) as response:
                self.assertEqual(response.read(max_bytes=0), b"")
            with client.get(
                url, template=template, slot_headers=[("x-template-slot", "reused")]
            ) as response:
                self.assertEqual(response.read(max_bytes=0), b"")
            with client.get(url, slot_headers=iter(())) as response:
                self.assertEqual(response.read(max_bytes=0), b"")

        first, reused, default = [record[1] for record in peer.records]
        self.assertEqual(
            [(name, value) for name, value in first if name.startswith("X-Template-")],
            [
                ("X-Template-First", "first"),
                ("X-Template-Slot", "first-slot"),
                ("X-Template-Middle", "middle"),
                ("X-Template-Other", "last-slot"),
                ("X-Template-Last", "last"),
            ],
        )
        self.assertGreater(
            first.index(("X-Caller-Trailing", "tail")),
            first.index(("X-Template-Last", "last")),
        )
        self.assertIn(("X-Template-Slot", "reused"), reused)
        self.assertNotIn(("X-Template-Other", "last-slot"), reused)
        self.assertFalse(any(name.startswith("X-Template-") for name, _ in default))
        self.assertEqual(
            {name.lower(): value for name, value in default}["sec-fetch-mode"],
            "navigate",
        )


class AsyncRequestTemplateTests(unittest.IsolatedAsyncioTestCase):
    async def test_slots_fill_the_client_default_without_an_explicit_template(self):
        profile = profile_with_slots()
        named = RequestTemplate.from_profile(
            Profile.from_catalog(PROFILE), context="fetch"
        )
        with server(ContextHandler) as (peer, url):
            async with AsyncClient(
                profile=profile, protocol="h1", context="profile"
            ) as client:
                async with client.stream(
                    "GET", url, slot_headers=[("X-Template-Slot", "default")]
                ) as response:
                    self.assertEqual(await response.read(max_bytes=0), b"")
                async with await client.get(url, template=named) as response:
                    self.assertEqual(await response.read(max_bytes=0), b"")
                async with await client.get(
                    url, context="raw", slot_headers=[]
                ) as response:
                    self.assertEqual(await response.read(max_bytes=0), b"")

        inherited, named_fields, raw = [record[1] for record in peer.records]
        self.assertIn(("X-Template-Slot", "default"), inherited)
        self.assertNotIn("x-template-first", {name.lower() for name, _ in named_fields})
        self.assertEqual(
            {name.lower(): value for name, value in named_fields}["sec-fetch-mode"],
            "cors",
        )
        self.assertNotIn("sec-fetch-mode", {name.lower() for name, _ in raw})

    async def test_invalid_fills_leave_budget_and_listener_untouched(self):
        template = RequestTemplate.from_profile(profile_with_slots())
        budget = AttemptBudget(1)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.setblocking(False)
            url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
            async with AsyncClient(
                profile=PROFILE, protocol="h1", timeout_ms=5000
            ) as client:
                with self.assertRaisesRegex(ValueError, "pass context or template"):
                    await client.get(
                        url, context="raw", template=template, budget=budget
                    )
                with self.assertRaisesRegex(
                    TypeError, "template must be a RequestTemplate"
                ):
                    await client.get(url, template=object(), budget=budget)

                for options, kind in (
                    (
                        {"slot_headers": [("X-Arbitrary", "PRIVATE")]},
                        "request_slot_undeclared",
                    ),
                    (
                        {"slot_headers": [("X-Template-First", "PRIVATE")]},
                        "request_slot_undeclared",
                    ),
                    (
                        {
                            "slot_headers": [
                                ("X-Template-Slot", "PRIVATE"),
                                ("x-template-slot", "PRIVATE"),
                            ]
                        },
                        "request_slot_already_filled",
                    ),
                    (
                        {
                            "headers": [("X-Template-Slot", "PRIVATE")],
                            "slot_headers": [("x-template-slot", "PRIVATE")],
                        },
                        "request_slot_already_filled",
                    ),
                    (
                        {
                            "slot_headers": [
                                ("X-Template-Slot", b"PRIVATE\r\nInjected: true")
                            ]
                        },
                        "request_slot_invalid_value",
                    ),
                    (
                        {
                            "protocol": "h2",
                            "slot_headers": [("X-Template-Slot", "PRIVATE")],
                        },
                        "request_slot_undeclared",
                    ),
                ):
                    with (
                        self.subTest(options=options),
                        self.assertRaises(Error) as rejected,
                    ):
                        await client.get(
                            url, template=template, budget=budget, **options
                        )
                    self.assertEqual(rejected.exception.kind, kind)
                    self.assertNotIn("PRIVATE", str(rejected.exception))

                with self.assertRaises(Error) as missing:
                    await client.get(
                        url, slot_headers=[("X-Template-Slot", "value")], budget=budget
                    )
                self.assertEqual(missing.exception.kind, "request_slot_undeclared")

                with self.assertRaisesRegex(
                    ValueError, "headers, trailers and slot headers exceed 256 fields"
                ):
                    await client.get(
                        url,
                        template=template,
                        headers=[("X", "a")] * 255,
                        trailers=[("Y", "b")],
                        slot_headers=[("X-Template-Slot", "value")],
                        budget=budget,
                    )
                with self.assertRaisesRegex(
                    ValueError, "headers, trailers and slot headers exceed 65536 bytes"
                ):
                    await client.get(
                        url,
                        template=template,
                        headers=[("X", b"a" * 65533)],
                        trailers=[("Y", b"b")],
                        slot_headers=[("X-Template-Slot", "")],
                        budget=budget,
                    )
            self.assertEqual(budget.remaining, 1)
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(
                    asyncio.get_running_loop().sock_accept(listener), timeout=0.05
                )
