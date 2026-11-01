"""Source redirect policies against independent HTTP peers."""

import asyncio
import threading
import unittest

from phantom_http import (
    AsyncClient,
    Client,
    RedirectDecision,
    RedirectPolicy,
    SseError,
    TimeoutError,
    TimeoutOverrides,
)
from test_http2 import H2Peer
from test_uploads import Handler, server

PROFILE = "chrome-154-windows"


class RedirectSourceHandler(Handler):
    def do_GET(self):
        self.server.records.append((self.path, list(self.headers.raw_items())))
        destination = self.server.redirects.get(self.path)
        self.send_response(302 if destination is not None else 200)
        body = (
            b"unread redirect" if destination is not None else b"id: 7\ndata: ready\n\n"
        )
        if destination is not None:
            self.send_header("Location", destination)
        else:
            self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True


class SyncSourceRedirectTests(unittest.TestCase):
    def test_client_policy_survives_fork_restore_and_source_override(self):
        seen, threads, loops = [], [], []
        creating_thread = threading.get_ident()

        def decide(attempt):
            seen.append(attempt.hop)
            threads.append(threading.get_ident())
            loops.append(asyncio.get_running_loop())
            return RedirectDecision.FOLLOW

        with server(RedirectSourceHandler) as (peer, url):
            peer.redirects = {"/start": "/events"}
            with Client(
                profile=PROFILE,
                context="raw",
                redirect_policy=RedirectPolicy.custom(1, decide),
            ) as client:
                forked = client.fork()
                restored = client.restore_session(
                    client.export_session(b"k" * 32), b"k" * 32
                )
                try:
                    for owner in (client, forked, restored):
                        with owner.event_source(
                            url + "/start", protocol="h1"
                        ) as source:
                            self.assertEqual(next(source).data, "ready")
                        with self.assertRaises(SseError):
                            owner.event_source(
                                url + "/start",
                                protocol="h1",
                                redirect_policy=RedirectPolicy.none(),
                            )
                finally:
                    forked.close()
                    restored.close()
            self.assertEqual(seen, [1, 1, 1])
            self.assertEqual(threads, [creating_thread] * 3)
            self.assertEqual(loops, [client._loop, forked._loop, restored._loop])
            self.assertEqual(
                [path for path, _ in peer.records], ["/start", "/events", "/start"] * 3
            )

    def test_sync_source_rejects_awaitable_redirect_decisions(self):
        async def decide(_):
            return RedirectDecision.FOLLOW

        with server(RedirectSourceHandler) as (peer, url):
            peer.redirects = {"/start": "/events"}
            with Client(profile=PROFILE, context="raw") as client:
                with self.assertRaises(SseError) as caught:
                    client.event_source(
                        url + "/start",
                        protocol="h1",
                        redirect_policy=RedirectPolicy.custom(1, decide),
                    )
                self.assertEqual(caught.exception.original.kind, "redirect")
                self.assertIsInstance(caught.exception.original.original, TypeError)
            self.assertEqual([path for path, _ in peer.records], ["/start"])


class AsyncSourceRedirectTests(unittest.IsolatedAsyncioTestCase):
    async def test_each_reconnect_get_repeats_policy_and_keeps_managed_event_id(self):
        seen, headers = [], []
        loop = asyncio.get_running_loop()

        async def decide(attempt):
            self.assertIs(asyncio.get_running_loop(), loop)
            seen.append((attempt.from_url, attempt.to_url, attempt.hop))
            return RedirectDecision.FOLLOW

        def prepare(context):
            headers.append(context.url)
            context.append(("x-once", "yes"))

        with server(RedirectSourceHandler) as (peer, url):
            peer.redirects = {"/start": "/events"}
            async with (
                AsyncClient(
                    profile=PROFILE,
                    context="raw",
                    redirect_policy=RedirectPolicy.custom(1, decide),
                ) as client,
                client.event_source(
                    url + "/start",
                    protocol="h1",
                    header_hooks=(prepare,),
                    initial_retry=0,
                    max_reconnects=1,
                ) as source,
            ):
                self.assertEqual((await anext(source)).data, "ready")
                self.assertEqual((await anext(source)).data, "ready")
                self.assertEqual(source.reconnects, 1)
            self.assertEqual(seen, [(url + "/start", url + "/events", 1)] * 2)
            self.assertEqual(headers, [url + "/start"] * 2)
            self.assertEqual(
                [path for path, _ in peer.records], ["/start", "/events"] * 2
            )
            for _, fields in peer.records:
                self.assertEqual(fields.count(("x-once", "yes")), 1)
            for _, fields in peer.records[2:]:
                self.assertIn(
                    ("last-event-id", "7"), [(n.lower(), v) for n, v in fields]
                )

    async def test_custom_secret_is_not_restored_after_return_to_original_origin(self):
        seen = []

        def decide(attempt):
            seen.append(attempt.hop)
            return RedirectDecision.FOLLOW

        with (
            server(RedirectSourceHandler) as (origin, url),
            server(RedirectSourceHandler) as (other, other_url),
        ):
            origin.redirects = {"/start": other_url + "/middle"}
            other.redirects = {"/middle": url + "/events"}
            async with (
                AsyncClient(profile=PROFILE, context="raw") as client,
                client.event_source(
                    url + "/start",
                    protocol="h1",
                    headers=[("x-secret", "private")],
                    redirect_policy=RedirectPolicy.custom(
                        2, decide, credential_headers=("x-secret",)
                    ),
                ) as source,
            ):
                self.assertEqual((await anext(source)).data, "ready")
            self.assertEqual(seen, [1, 2])
            self.assertIn(("x-secret", "private"), origin.records[0][1])
            self.assertFalse(
                any(name.lower() == "x-secret" for name, _ in other.records[0][1])
            )
            self.assertFalse(
                any(name.lower() == "x-secret" for name, _ in origin.records[1][1])
            )

    async def test_stop_reject_and_python_failure_never_send_destination(self):
        original = ValueError("private callback failure")

        def fail(_):
            raise original

        for callback in (
            lambda _: RedirectDecision.STOP,
            lambda _: RedirectDecision.REJECT,
            fail,
        ):
            with (
                self.subTest(callback=callback),
                server(RedirectSourceHandler) as (peer, url),
            ):
                peer.redirects = {"/start": "/events"}
                async with AsyncClient(profile=PROFILE, context="raw") as client:
                    with self.assertRaises(SseError) as caught:
                        await client.event_source(
                            url + "/start",
                            protocol="h1",
                            redirect_policy=RedirectPolicy.custom(1, callback),
                        )
                    if callback is fail:
                        self.assertEqual(caught.exception.original.kind, "redirect")
                        self.assertIs(caught.exception.original.original, original)
                        self.assertIsNotNone(original.__traceback__)
                        self.assertNotIn("private", str(caught.exception))
                self.assertEqual([path for path, _ in peer.records], ["/start"])

    async def test_cancelled_read_retains_redirect_and_preserves_http2_sibling(self):
        entered, release, finished = (asyncio.Event() for _ in range(3))
        calls = []

        async def decide(attempt):
            calls.append(attempt.hop)
            if len(calls) == 2:
                entered.set()
                try:
                    await release.wait()
                finally:
                    finished.set()
            return RedirectDecision.FOLLOW

        with H2Peer(
            event_stream=True,
            redirects={b"/redirect": "/events"},
            release_stall_on=b"/second",
        ) as peer:
            async with AsyncClient(
                profile=PROFILE, protocol="h2", context="raw"
            ) as client:
                sibling = await client.get(
                    peer.url + "/stall", timeouts=TimeoutOverrides(total=None)
                )
                try:
                    self.assertEqual(await sibling.read_chunk(), b"data: first\n\n")
                    async with client.event_source(
                        peer.url + "/redirect",
                        protocol="h2",
                        redirect_policy=RedirectPolicy.custom(1, decide),
                        initial_retry=0,
                        max_reconnects=1,
                    ) as source:
                        self.assertEqual((await anext(source)).data, "hello")
                        reading = asyncio.create_task(anext(source))
                        try:
                            await asyncio.wait_for(entered.wait(), 5)
                            reading.cancel()
                            with self.assertRaises(asyncio.CancelledError):
                                await reading
                            self.assertFalse(finished.is_set())
                            self.assertFalse(source.closed)
                            release.set()
                            self.assertEqual(
                                (await asyncio.wait_for(anext(source), 5)).data, "hello"
                            )
                            self.assertTrue(finished.is_set())
                        finally:
                            release.set()
                            if not reading.done():
                                reading.cancel()
                            await asyncio.gather(reading, return_exceptions=True)
                    async with await client.get(peer.url + "/second") as response:
                        self.assertEqual(await response.read(max_bytes=5), b"hello")
                    self.assertEqual(await sibling.read(max_bytes=16), b"tail")
                    self.assertIsNone(await sibling.read_chunk())
                finally:
                    release.set()
                    await sibling.aclose()
            self.assertEqual(calls, [1, 1])

    async def test_source_close_waits_for_actual_redirect_cleanup(self):
        entered, cleaning, release, exited = (asyncio.Event() for _ in range(4))
        calls = []

        async def decide(_):
            calls.append(1)
            if len(calls) == 2:
                entered.set()
                try:
                    await asyncio.Future()
                finally:
                    cleaning.set()
                    await release.wait()
                    exited.set()
            return RedirectDecision.FOLLOW

        with server(RedirectSourceHandler) as (peer, url):
            peer.redirects = {"/start": "/events"}
            async with AsyncClient(profile=PROFILE, context="raw") as client:
                source = await client.event_source(
                    url + "/start",
                    protocol="h1",
                    redirect_policy=RedirectPolicy.custom(1, decide),
                    initial_retry=0,
                )
                reading = None
                try:
                    self.assertEqual((await anext(source)).data, "ready")
                    reading = asyncio.create_task(anext(source))
                    await asyncio.wait_for(entered.wait(), 5)
                    reading.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await reading
                    with self.assertRaises(TimeoutError):
                        await source.aclose(timeout_ms=20)
                    await asyncio.wait_for(cleaning.wait(), 2)
                    self.assertFalse(exited.is_set())
                    release.set()
                    await source.aclose()
                    self.assertTrue(exited.is_set())
                    self.assertEqual(
                        [path for path, _ in peer.records],
                        ["/start", "/events", "/start"],
                    )
                finally:
                    release.set()
                    if reading is not None:
                        if not reading.done():
                            reading.cancel()
                        await asyncio.gather(reading, return_exceptions=True)
                    await source.aclose()

    async def test_timed_out_redirect_finishes_cleanup_before_next_get_decision(self):
        cleaned = asyncio.Event()
        calls = []

        async def decide(_):
            calls.append(1)
            if len(calls) == 1:
                try:
                    await asyncio.Future()
                finally:
                    cleaned.set()
            self.assertTrue(cleaned.is_set())
            return RedirectDecision.FOLLOW

        with server(RedirectSourceHandler) as (peer, url):
            peer.redirects = {"/start": "/events"}
            async with (
                AsyncClient(profile=PROFILE, context="raw") as client,
                await asyncio.wait_for(
                    client.event_source(
                        url + "/start",
                        protocol="h1",
                        redirect_policy=RedirectPolicy.custom(1, decide),
                        timeouts=TimeoutOverrides(total=0.5),
                        initial_retry=0,
                        max_reconnects=1,
                    ),
                    5,
                ) as source,
            ):
                self.assertEqual((await anext(source)).data, "ready")
                self.assertEqual(source.reconnects, 1)
            self.assertEqual(calls, [1, 1])
            self.assertEqual(
                [path for path, _ in peer.records], ["/start", "/start", "/events"]
            )
