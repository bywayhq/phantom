"""Caller DNS against a loopback HTTP peer; no operating-system fallback."""

import asyncio
import contextvars
import threading
import unittest

from phantom_http import (
    AsyncClient,
    AsyncDnsResolver,
    Client,
    DnsAnswer,
    DnsResolver,
    Error,
    NetworkOptions,
    TimeoutError,
)
from test_settings_transport import peer

PROFILE = "chrome-154-windows"


class CallerDnsTests(unittest.TestCase):
    def test_sync_owner_is_shared_across_independent_clients_and_forks(self):
        calls = []
        contexts = []

        def resolve(host):
            calls.append(host)
            contexts.append(contextvars.copy_context())
            return DnsAnswer.positive(("127.0.0.1",), ttl=0)

        with peer() as server, DnsResolver(resolve) as resolver:
            network = NetworkOptions(dns=resolver, dns_cache=None)
            with (
                Client(profile=PROFILE, network=network) as first,
                first.fork() as fork,
                fork.get(server.url.replace("127.0.0.1", "fork.test")) as response,
            ):
                self.assertEqual(response.read(max_bytes=16), b"hello")
            self.assertFalse(resolver.is_closed)
            with (
                Client(profile=PROFILE, network=network) as second,
                second.get(server.url.replace("127.0.0.1", "second.test")) as response,
            ):
                self.assertEqual(response.read(max_bytes=16), b"hello")
            self.assertEqual(calls, ["fork.test", "second.test"])
            # Copied callback metadata cannot keep admission or self-close active.
            contexts[0].run(resolver.close)

    def test_errors_keep_original_identity_and_do_not_become_negative_cache_entries(
        self,
    ):
        original = ValueError("private DNS detail")
        calls = []

        def resolve(host):
            calls.append(host)
            if len(calls) == 1:
                raise original
            return DnsAnswer.positive(("127.0.0.1",), ttl=1)

        with (
            peer() as server,
            DnsResolver(resolve) as resolver,
            Client(profile=PROFILE, network=NetworkOptions(dns=resolver)) as client,
        ):
            url = server.url.replace("127.0.0.1", "uncached.test")
            with self.assertRaises(Error) as caught:
                client.get(url)
            self.assertIs(caught.exception.original, original)
            self.assertNotIn("private", str(caught.exception))
            with client.get(url) as response:
                self.assertEqual(response.read(max_bytes=16), b"hello")
            self.assertEqual(len(calls), 2)

    def test_invalid_ip_literals_fail_without_leaking_the_input(self):
        for value in ("127.0.0.1:80", "[::1]", "secret.example"):
            with self.subTest(value=value):
                with self.assertRaises(Error) as caught:
                    DnsAnswer.positive((value,), ttl=1)
                self.assertEqual(caught.exception.kind, "invalid_dns_address")
                self.assertNotIn(value, str(caught.exception))


class CallerDnsCancellationTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_callback_uses_owning_loop_context_and_survives_client_close(
        self,
    ):
        context = contextvars.ContextVar("caller_dns_context", default="absent")
        context.set("provider")
        loop = asyncio.get_running_loop()
        calls = []

        async def resolve(host):
            self.assertIs(asyncio.get_running_loop(), loop)
            calls.append((host, context.get()))
            return DnsAnswer.positive(("127.0.0.1",), ttl=0)

        async with AsyncDnsResolver(resolve) as resolver:
            context.set("request")
            with peer() as server:
                network = NetworkOptions(dns=resolver, dns_cache=None)
                for host in ("first.test", "second.test"):
                    async with AsyncClient(profile=PROFILE, network=network) as client:
                        response = await client.get(
                            server.url.replace("127.0.0.1", host)
                        )
                        async with response:
                            self.assertEqual(
                                await response.read(max_bytes=16), b"hello"
                            )
                    self.assertFalse(resolver.is_closed)
        self.assertEqual(
            calls, [("first.test", "provider"), ("second.test", "provider")]
        )

    async def test_async_close_waits_for_real_finally_exit_and_cancels_once(self):
        entered = asyncio.Event()
        cleanup = asyncio.Event()
        release = asyncio.Event()
        exited = asyncio.Event()
        original = ValueError("late async DNS failure")

        async def resolve(host):
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                cleanup.set()
                await release.wait()
                exited.set()
                raise original

        resolver = AsyncDnsResolver(resolve)
        client = AsyncClient(profile=PROFILE, network=NetworkOptions(dns=resolver))
        request = asyncio.create_task(client.get("http://cleanup.test/"))
        try:
            await asyncio.wait_for(entered.wait(), 2)
            request.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await request
            await client.close()
            self.assertFalse(cleanup.is_set())
            with self.assertRaises(TimeoutError):
                await resolver.aclose(timeout_ms=20)
            await asyncio.wait_for(cleanup.wait(), 2)
            with self.assertRaises(TimeoutError):
                await resolver.aclose(timeout_ms=20)
            self.assertFalse(exited.is_set())
            release.set()
            with self.assertRaises(Error) as caught:
                await resolver.aclose(timeout_ms=2000)
            self.assertTrue(exited.is_set())
            self.assertIs(caught.exception.original, original)
            await resolver.aclose()
        finally:
            release.set()
            request.cancel()
            await client.close()
            await resolver.aclose()

    async def test_error_observer_peek_then_caller_cancel_keeps_original_for_close(
        self,
    ):
        from phantom_http import AsyncRequestHooks

        entered = asyncio.Event()
        original = ValueError("unreported DNS failure")
        seen = []

        async def resolve(_):
            raise original

        async def observe(context):
            self.assertIs(context.error.original, original)
            seen.append(context)
            entered.set()
            await asyncio.Future()

        resolver = AsyncDnsResolver(resolve)
        client = AsyncClient(
            profile=PROFILE,
            network=NetworkOptions(dns=resolver),
            request_hooks=AsyncRequestHooks(on_error=observe),
        )
        request = asyncio.create_task(client.get("http://unreported.test/"))
        try:
            await asyncio.wait_for(entered.wait(), 2)
            request.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await request
            await client.close()
            with self.assertRaises(Error) as caught:
                await resolver.aclose(timeout_ms=2000)
            self.assertIs(caught.exception.original, original)
            self.assertEqual(len(seen), 1)
            await resolver.aclose()
        finally:
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)
            await client.close()
            await resolver.aclose()

    async def test_async_timeout_keeps_admission_until_callback_cleanup_finishes(self):
        entered = asyncio.Event()
        cleanup = asyncio.Event()
        release = asyncio.Event()

        async def resolve(host):
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                cleanup.set()
                await release.wait()

        resolver = AsyncDnsResolver(resolve, timeout=0.02, max_concurrent=1)
        network = NetworkOptions(dns=resolver)
        first = AsyncClient(profile=PROFILE, network=network)
        second = AsyncClient(profile=PROFILE, network=network)
        request = asyncio.create_task(first.get("http://deadline.test/"))
        try:
            await asyncio.wait_for(entered.wait(), 2)
            with self.assertRaises(Error):
                await request
            await asyncio.wait_for(cleanup.wait(), 2)
            with self.assertRaises(Error):
                await second.get("http://admission.test/")
            with self.assertRaises(TimeoutError):
                await resolver.aclose(timeout_ms=20)
            release.set()
            await resolver.aclose(timeout_ms=2000)
        finally:
            release.set()
            request.cancel()
            await first.close()
            await second.close()
            await resolver.aclose()

    async def test_timed_out_callback_holds_shared_admission_and_close_waits_for_exit(
        self,
    ):
        entered = threading.Event()
        release = threading.Event()
        exited = threading.Event()
        original = ValueError("late private DNS failure")

        def resolve(host):
            entered.set()
            try:
                if not release.wait(5):
                    raise AssertionError("DNS callback was not released")
                raise original
            finally:
                exited.set()

        resolver = DnsResolver(resolve, timeout=0.02, max_concurrent=1)
        client = AsyncClient(profile=PROFILE, network=NetworkOptions(dns=resolver))
        sibling = AsyncClient(profile=PROFILE, network=NetworkOptions(dns=resolver))
        try:
            request = asyncio.create_task(client.get("http://first.test/"))
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            with self.assertRaises(Error):
                await request
            self.assertFalse(exited.is_set())
            with self.assertRaises(Error):
                await sibling.get("http://second.test/")
            with self.assertRaises(TimeoutError):
                await asyncio.to_thread(resolver.close, timeout_ms=20)
            self.assertFalse(exited.is_set())
            release.set()
            with self.assertRaises(Error) as caught:
                await asyncio.to_thread(resolver.close, timeout_ms=2000)
            self.assertEqual(caught.exception.kind, "dns_callback_cleanup")
            self.assertIs(caught.exception.original, original)
            self.assertTrue(exited.is_set())
            await asyncio.to_thread(resolver.close)
        finally:
            release.set()
            await client.close()
            await sibling.close()
            await asyncio.to_thread(resolver.close)
