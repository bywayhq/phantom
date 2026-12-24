"""One-call response collection through the installed binding."""

import asyncio
import pickle
import subprocess
import sys
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import patch

from phantom_http import (
    AsyncClient,
    AttemptBudget,
    BodyLimitExceeded,
    BufferedResponse,
    Client,
    ClientClosed,
    ContentDecoding,
    DecodeError,
    Error,
    HTTPStatusError,
    RedirectPolicy,
    ResponseTrailers,
    TimeoutError,
)
from test_client import OPTIONS, server
from test_response_trailers import EXPECTED
from test_response_trailers import Handler as TrailerHandler
from test_uploads import server as trailer_server


class SyncBufferedResponseTests(unittest.TestCase):
    def test_plain_sync_collection_defers_private_loops_until_async_work(self):
        with (
            server() as (_, url),
            patch.object(
                asyncio, "new_event_loop", wraps=asyncio.new_event_loop
            ) as new_loop,
        ):
            with Client(**OPTIONS) as client, client.fork() as forked:
                for owner in (client, forked):
                    response = owner.request_buffered("GET", url, max_bytes=5)
                    self.assertEqual(response.content, b"hello")
                new_loop.assert_not_called()
                with client.get(url) as stream:
                    self.assertEqual(stream.read(max_bytes=5), b"hello")
                new_loop.assert_called_once_with()
            self.assertTrue(client._loop.is_closed())
            self.assertTrue(forked._loop.is_closed())

    def test_zero_client_timeout_rejects_default_collection_before_sending(self):
        with server() as (peer, url), Client(**{**OPTIONS, "timeout_ms": 0}) as client:
            with self.assertRaises(TimeoutError) as caught:
                client.request_buffered("GET", url, max_bytes=5)
            self.assertEqual(caught.exception.timeout_phase, "total")
            self.assertEqual(caught.exception.protocol, "h1")
            self.assertEqual(peer.requests, [])

    def test_interrupt_cancels_the_wait_and_rejects_reentrant_requests(self):
        # Keep the synthetic SIGINT isolated from the test runner.
        child = subprocess.run(
            [
                sys.executable,
                "-c",
                """
import _thread
import faulthandler
import signal
import threading

faulthandler.dump_traceback_later(15)
from phantom_http import Client
from test_client import OPTIONS, server

with server() as (peer, url), Client(**OPTIONS) as client:
    def interrupt():
        if peer.entered.wait(3):
            _thread.interrupt_main()

    def handler(*_):
        try:
            client.request_buffered("GET", url, max_bytes=5)
        except RuntimeError as exc:
            assert "already waiting" in str(exc)
            raise KeyboardInterrupt from None
        raise AssertionError("signal handler reentered the same client")

    signal.signal(signal.SIGINT, handler)
    threading.Thread(target=interrupt, daemon=True).start()
    try:
        client.request_buffered("GET", url + "/stall", max_bytes=1000000)
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("buffered request was not interrupted")
    assert peer.disconnected.wait(3)
    assert client.request_buffered("GET", url, max_bytes=5).content == b"hello"
""",
            ],
            cwd=Path(__file__).parent,
            timeout=20,
        )
        self.assertEqual(child.returncode, 0)

    def test_default_buffering_preserves_loop_thread_and_close_guards(self):
        with server() as (peer, url):
            with Client(**OPTIONS) as client:

                def request():
                    return client.request_buffered("GET", url, max_bytes=5)

                async def check():
                    with self.assertRaisesRegex(RuntimeError, "running event loop"):
                        request()
                    with self.assertRaisesRegex(RuntimeError, "creating thread"):
                        await asyncio.to_thread(request)

                asyncio.run(check())
                self.assertEqual(peer.requests, [])
                self.assertEqual(request().content, b"hello")
            with self.assertRaises(ClientClosed):
                request()

    def test_default_collection_runs_inherited_hooks_and_rejects_a_closed_client(self):
        calls = []
        with server() as (_, url):
            with Client(
                **OPTIONS, header_hooks=(lambda _: calls.append("request"),)
            ) as client:
                response = client.request_buffered("GET", url, max_bytes=5)
            self.assertEqual(response.content, b"hello")
            self.assertEqual(calls, ["request"])
            with self.assertRaises(ClientClosed):
                client.request_buffered("GET", url, max_bytes=5)

    def test_default_buffering_preserves_large_bodies_and_enforces_the_last_byte(self):
        with server() as (_, url), Client(**OPTIONS) as client:
            large = url + "/large"
            with self.assertRaises(BodyLimitExceeded):
                client.request_buffered("GET", large, max_bytes=199999)
            response = client.request_buffered("GET", large, max_bytes=200000)
        self.assertIs(type(response.content), bytes)
        self.assertEqual(response.content, b"x" * 200000)

    def test_snapshot_stays_readable_after_shutdown_and_preserves_status(self):
        with server() as (_, url), Client(**OPTIONS) as client:
            response = client.request_buffered("GET", url + "/status", max_bytes=11)
            parsed = client.request_buffered("GET", url + "/json-utf16", max_bytes=100)
            empty = client.request_buffered("GET", url + "/empty", max_bytes=0)
        self.assertIs(type(response), BufferedResponse)
        self.assertEqual((response.status, response.status_code), (404, 404))
        self.assertEqual(response.protocol, "h1")
        self.assertEqual(response.url, url + "/status")
        self.assertEqual(response.content, b"status body")
        self.assertEqual(response.headers.get_list("X-Duplicate"), [b"one", b"two"])
        self.assertEqual(response.text(), "status body")
        self.assertEqual(parsed.json(), {"value": "caf\u00e9"})
        self.assertEqual(empty.content, b"")
        with self.assertRaises(HTTPStatusError) as caught:
            response.raise_for_status()
        self.assertIs(caught.exception.response, response)
        with self.assertRaises(FrozenInstanceError):
            response.status = 200
        self.assertEqual(pickle.loads(pickle.dumps(response)), response)
        self.assertNotIn("status body", repr(response))
        self.assertNotIn(url, repr(response))

    def test_redirects_and_response_limit_use_the_ordinary_request_path(self):
        with server() as (peer, url), Client(**OPTIONS) as client:
            budget = AttemptBudget(2)
            with self.assertRaisesRegex(ValueError, "max_bytes"):
                client.request_buffered("GET", url, max_bytes=-1, budget=budget)
            self.assertEqual(budget.remaining, 2)
            self.assertEqual(peer.requests, [])
            response = client.request_buffered(
                "GET",
                url + "/redirect?fixture",
                max_bytes=5,
                budget=budget,
                redirect_policy=RedirectPolicy.limited(1),
                redirect_history_limit=1,
            )
            self.assertEqual(
                (response.url, response.content),
                (url + "/must-not-be-followed", b"hello"),
            )
            self.assertEqual(response.redirects_followed, 1)
            self.assertEqual(response.redirect_history.entries[0].status, 302)
            self.assertEqual(response.connection_setup_retries, 0)
            self.assertEqual(budget.remaining, 0)
            with self.assertRaises(BodyLimitExceeded):
                client.request_buffered("GET", url + "/large", max_bytes=2)
            self.assertEqual(
                client.request_buffered("GET", url, max_bytes=5).content, b"hello"
            )
            client.close(timeout_ms=1000)


class AsyncBufferedResponseTests(unittest.IsolatedAsyncioTestCase):
    async def test_default_buffering_validates_and_preserves_the_caller_method(self):
        with server() as (peer, url):
            async with AsyncClient(**OPTIONS) as client:
                with self.assertRaises(Error) as caught:
                    await client.request_buffered("bad method", url, max_bytes=1)
                self.assertEqual(caught.exception.kind, "invalid_method")
                self.assertFalse(peer.entered.is_set())
                response = await client.request_buffered("PUT", url, max_bytes=0)
                self.assertTrue(peer.entered.is_set())
                self.assertEqual(response.content, b"")

    async def test_default_collection_honors_request_overrides_and_native_errors(self):
        class StatusClient(AsyncClient):
            async def request(self, method, url, **options):
                return await super().request(method, url + "/status", **options)

        with server() as (_, url):
            async with StatusClient(**OPTIONS) as custom:
                response = await custom.request_buffered("GET", url, max_bytes=11)
                self.assertEqual(response.status, 404)
            async with AsyncClient(**OPTIONS) as ordinary:
                self.assertEqual(
                    (await ordinary.request_buffered("GET", url, max_bytes=5)).status,
                    200,
                )
            with self.assertRaises(ClientClosed):
                await ordinary.request_buffered("GET", url, max_bytes=5)

    async def test_decoded_content_and_validated_trailers_are_retained(self):
        with trailer_server(TrailerHandler) as (_, url):
            async with AsyncClient(**OPTIONS) as client:
                options = {
                    "content_decoding": ContentDecoding.advertised(32),
                    "headers": (("Accept-Encoding", "gzip"),),
                }
                response = await client.request_buffered(
                    "GET", url + "/gzip", max_bytes=3, **options
                )
                with self.assertRaises(BodyLimitExceeded):
                    await client.request_buffered(
                        "GET", url + "/gzip", max_bytes=2, **options
                    )
                invalid = await client.request_buffered(
                    "GET", url + "/utf8", max_bytes=1
                )
            self.assertEqual(response.content, b"abc")
            self.assertEqual(response.text(), "abc")
            self.assertEqual(response.decoded_content_codings, ("gzip",))
            self.assertEqual(response.trailers, ResponseTrailers("complete", EXPECTED))
            with self.assertRaises(DecodeError):
                invalid.text()
            self.assertEqual(invalid.text(encoding="latin-1"), "\u00ff")
            self.assertEqual(invalid.trailers, ResponseTrailers("complete", EXPECTED))

    async def test_close_waits_for_buffered_body_and_abort_releases_it(self):
        with server() as (peer, url):
            async with AsyncClient(**OPTIONS) as client:
                pending = asyncio.create_task(
                    client.request_buffered("GET", url + "/stall", max_bytes=20)
                )
                self.assertTrue(await asyncio.to_thread(peer.entered.wait, 3))
                with self.assertRaises(TimeoutError):
                    await client.close(timeout_ms=10)
                self.assertFalse(pending.done())
                await client.abort(timeout_ms=1000)
                with self.assertRaises(Error) as caught:
                    await asyncio.wait_for(pending, 2)
                self.assertIn(caught.exception.kind, ("client_closed", "body_closed"))
                self.assertTrue(await asyncio.to_thread(peer.disconnected.wait, 3))

    async def test_cancellation_after_the_head_releases_the_response(self):
        with server() as (peer, url):
            async with AsyncClient(**OPTIONS) as client:
                pending = asyncio.create_task(
                    client.request_buffered("GET", url + "/stall", max_bytes=20)
                )
                self.assertTrue(await asyncio.to_thread(peer.entered.wait, 3))
                pending.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await pending
                self.assertTrue(await asyncio.to_thread(peer.disconnected.wait, 3))
                response = await client.request_buffered("GET", url, max_bytes=5)
                self.assertEqual(response.content, b"hello")
                await client.close(timeout_ms=1000)
