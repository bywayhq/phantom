"""Prepared requests through the shared dispatch path and an HTTP/1 origin."""

import asyncio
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
    PreparedBody,
    PreparedRequest,
    RedirectPolicy,
    RequestTemplate,
    RetryPolicy,
    TimeoutOverrides,
)
from test_convenience_facade import EncodedBody, NativeClient
from test_request_bodies import Handler
from test_request_templates import profile_with_slots
from test_uploads import PROFILE, server


class PreparedRequestFacadeTests(unittest.IsolatedAsyncioTestCase):
    async def test_build_encodes_once_and_reuses_the_owned_native_body_and_controls(
        self,
    ):
        native = NativeClient()
        client = AsyncClient._from_native(native)
        encoded = []
        template = RequestTemplate.from_profile(profile_with_slots())
        redirect = RedirectPolicy.limited(2, credential_headers=("x-private",))
        retry = RetryPolicy.none()

        def encode(data, content_type, maximum):
            body = EncodedBody(data, content_type, maximum)
            encoded.append(body)
            return body

        fields = [("X-Duplicate", "one"), Header("x-duplicate", b"two", sensitive=True)]
        payload = {"nested": [1, 2]}
        with patch.object(
            phantom_http._native,
            "NativePreparedBody",
            SimpleNamespace(encoded=encode),
        ):
            request = client.build_request(
                "POST",
                "/?keep=%2f",
                template=template,
                protocol="h1",
                proxy=None,
                headers=iter(fields),
                trailers=iter([Header("X-After", "trail", sensitive=True)]),
                slot_headers=iter([("x-template-slot", "slot")]),
                params=iter([("tag", "a"), ("tag", "b")]),
                json=payload,
                timeouts=TimeoutOverrides(connect=1),
                redirect_policy=redirect,
                retry_policy=retry,
            )
            self.assertEqual(native.calls, [])
            self.assertEqual(len(encoded), 1)
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.url, "/?keep=%2f&tag=a&tag=b")
            self.assertEqual(
                request.headers,
                (
                    Header("X-Duplicate", b"one"),
                    Header("x-duplicate", b"two", sensitive=True),
                    Header("content-type", b"application/json"),
                ),
            )
            self.assertEqual(
                request.trailers, (Header("X-After", b"trail", sensitive=True),)
            )
            self.assertEqual(
                request.slot_headers, (Header("x-template-slot", b"slot"),)
            )
            self.assertIsInstance(request.body, PreparedBody)
            self.assertEqual(repr(request), "PreparedRequest()")
            with self.assertRaises(FrozenInstanceError):
                request.url = "/changed"

            fields.clear()
            payload["nested"].append(3)
            for _ in range(2):
                budget = AttemptBudget(1)
                response = await client.send(request, budget=budget)
                await response.aclose()
                fields = native.calls[-1]
                self.assertEqual(
                    (fields["method"], fields["url"], fields["headers"]),
                    (
                        "POST",
                        request.url,
                        [
                            ("X-Duplicate", b"one", False),
                            ("x-duplicate", b"two", True),
                            ("content-type", b"application/json", False),
                        ],
                    ),
                )
                self.assertIs(fields["budget"], budget._native)
                self.assertEqual(fields["timeouts"], [("connect", 1.0)])
                self.assertEqual(fields["redirect_maximum_hops"], 2)
                self.assertIs(fields["retry_policy"], retry)
                self.assertEqual(fields["redirect_credential_headers"], ("x-private",))
                self.assertEqual(fields["trailers"], [("X-After", b"trail", True)])
                self.assertEqual(
                    fields["slot_headers"], [("x-template-slot", b"slot", False)]
                )
                self.assertIs(fields["template"], template._native)
                self.assertEqual(fields["protocol"], "h1")
                self.assertEqual(fields["proxy"], (None, None, None))
                self.assertIs(fields["prepared_body"], encoded[0])
            self.assertEqual(len(encoded), 1)
            self.assertEqual(encoded[0].data, b'{"nested":[1,2]}')

    async def test_build_rejects_one_shot_and_per_send_options_without_claiming_body(
        self,
    ):
        native = NativeClient()
        client = AsyncClient._from_native(native)
        pulls = []

        async def chunks():
            pulls.append("pulled")
            yield b"payload"

        producer = chunks()
        try:
            with self.assertRaisesRegex(
                TypeError, "body must be bytes or PreparedBody"
            ):
                client.build_request("POST", "/", body=producer)
            self.assertEqual(pulls, [])
        finally:
            await producer.aclose()

        for name in (
            "upload",
            "budget",
            "header_hooks",
            "request_hooks",
            "diagnostics",
        ):
            with self.subTest(option=name), self.assertRaisesRegex(TypeError, name):
                client.build_request("POST", "/", **{name: None})
        with self.assertRaisesRegex(ValueError, "pass only one of"):
            client.build_request("POST", "/", json=None, body=b"already")
        with self.assertRaisesRegex(ValueError, "JSON body exceeds"):
            client.build_request(
                "POST", "/", json={"long": "value"}, maximum_body_bytes=1
            )
        with self.assertRaisesRegex(
            ValueError, "headers and trailers exceed 256 fields"
        ):
            client.build_request("POST", "/", headers=(("X", "v") for _ in range(257)))
        with self.assertRaisesRegex(TypeError, "expect_continue_ms must be an integer"):
            client.build_request("POST", "/", expect_continue_ms=True)
        with self.assertRaisesRegex(ValueError, "expect_continue_ms must fit"):
            client.build_request("POST", "/", expect_continue_ms=2**64)
        client.build_request("POST", "/", expect_continue_ms=2**64 - 1)
        with self.assertRaisesRegex(TypeError, "request must be a PreparedRequest"):
            await client.send(object())
        self.assertEqual(native.calls, [])


class SyncPreparedRequestTests(unittest.TestCase):
    def test_reuse_resolves_relative_url_on_the_sending_client(self):
        header_calls = []

        def hook(context):
            header_calls.append(context.url)

        with Client(
            profile=PROFILE,
            protocol="h2",
            base_url="http://127.0.0.1:1/unused/",
            header_hooks=(hook,),
        ) as builder:
            request = builder.build_request(
                "POST",
                "submit?keep=%2f",
                params=iter([("tag", "one"), ("tag", "two")]),
                headers=iter(
                    [("X-Duplicate", "a"), ("X-Middle", "b"), ("x-duplicate", "c")]
                ),
                json={"city": "Zürich"},
            )
            self.assertEqual(header_calls, [])

        with (
            server(Handler) as (peer, url),
            Client(
                profile=PROFILE, protocol="h1", base_url=url + "/actual/", context="raw"
            ) as sender,
        ):
            for _ in range(2):
                budget = AttemptBudget(1)
                with sender.send(
                    request, budget=budget, header_hooks=(hook,)
                ) as response:
                    self.assertEqual(response.read(max_bytes=0), b"")
                self.assertEqual(budget.remaining, 0)

        self.assertEqual(len(header_calls), 2)
        self.assertEqual(len(peer.records), 2)
        for _, path, fields, body, _ in peer.records:
            self.assertEqual(path, "/actual/submit?keep=%2f&tag=one&tag=two")
            self.assertEqual(body, '{"city":"Zürich"}'.encode())
            self.assertEqual(
                [
                    (name, value)
                    for name, value in fields
                    if name.lower().startswith("x-")
                ],
                [("X-Duplicate", "a"), ("X-Middle", "b"), ("x-duplicate", "c")],
            )


class AsyncPreparedRequestTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_build_is_synchronous_and_send_uses_sender_defaults(self):
        def build_sync():
            with Client(profile=PROFILE, protocol="h1") as builder:
                return builder.build_request(
                    "POST", "form", form=[("a", "one"), ("a", "two")]
                )

        request = await asyncio.to_thread(build_sync)
        with server(Handler) as (peer, url):
            async with AsyncClient(
                profile=PROFILE, protocol="h1", context="fetch", base_url=url + "/"
            ) as client:
                empty = client.build_request("POST", "empty", body=b"")
                self.assertIsInstance(empty, PreparedRequest)
                self.assertIsNone(client.build_request("POST", "absent").body)
                self.assertEqual(empty.body, b"")
                for item in (request, request, empty):
                    async with await client.send(item) as response:
                        self.assertEqual(await response.read(max_bytes=0), b"")

        self.assertEqual(
            [record[1] for record in peer.records], ["/form", "/form", "/empty"]
        )
        self.assertEqual(
            [record[3] for record in peer.records],
            [b"a=one&a=two", b"a=one&a=two", b""],
        )
        for _, _, fields, _, _ in peer.records:
            lowered = {name.lower(): value for name, value in fields}
            self.assertEqual(lowered["sec-fetch-mode"], "cors")

    async def test_bad_native_method_is_rejected_only_when_sending(self):
        with server(Handler) as (peer, url):
            async with AsyncClient(profile=PROFILE, protocol="h1") as client:
                request = client.build_request("invalid method", url)
                budget = AttemptBudget(1)
                with self.assertRaises(Error) as error:
                    await client.send(request, budget=budget)
                self.assertEqual(error.exception.kind, "invalid_method")
                self.assertEqual(budget.remaining, 1)
            self.assertEqual(peer.records, [])
