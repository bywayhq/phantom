"""Caller DNS admission settings and callback contracts without native loading."""

import asyncio
import dataclasses
import importlib
import types
import unittest
from unittest.mock import patch

from test_upload_errors import FACADE

RESOLVER = importlib.import_module(FACADE.__name__ + "._resolver")


class CallerDnsFacadeTests(unittest.TestCase):
    def test_public_call_and_request_projection_report_the_dns_marker(self):
        errors = importlib.import_module(FACADE.__name__ + "._errors")

        class Marker:
            reports = 0

            def report(self):
                self.reports += 1

        for through_call in (False, True):
            with self.subTest(through_call=through_call):
                marker = Marker()
                original = ValueError("private DNS cause")
                native = FACADE._native.NativeError("request", "resolve", None, None)
                native.original = original
                native.dns_failure = marker

                def fail(error=native):
                    raise error

                with patch.object(
                    FACADE._native, "NativeDnsFailure", Marker, create=True
                ):
                    if through_call:
                        with self.assertRaises(FACADE.Error) as caught:
                            errors._call(fail)
                        public = caught.exception
                    else:
                        public = errors._primary_error(native)
                self.assertIs(public.original, original)
                self.assertEqual(marker.reports, 1)
                self.assertFalse(hasattr(public, "dns_failure"))

    def test_dns_cause_peek_does_not_acknowledge_but_public_projection_does(self):
        errors = importlib.import_module(FACADE.__name__ + "._errors")
        original = ValueError("private DNS cause")

        class Marker:
            def __init__(self):
                self.reports = 0

            def report(self):
                self.reports += 1

        marker = Marker()
        native = FACADE._native.NativeError("request", "resolve", None, None)
        native.original = original
        native.dns_failure = marker
        with patch.object(FACADE._native, "NativeDnsFailure", Marker, create=True):
            hooks = importlib.import_module(FACADE.__name__ + "._request_hooks")
            seen = []
            asyncio.run(
                hooks._dispatch(
                    (
                        FACADE.RequestHooks(
                            on_error=lambda context: seen.append(context)
                        ),
                    ),
                    (1, "error", "GET", "https://local/", native),
                    False,
                )
            )
            self.assertIs(seen[0].error.original, original)
            self.assertEqual(marker.reports, 0)
            observed = errors._error(native, report=False)
            self.assertIs(observed.original, original)
            self.assertEqual(marker.reports, 0)
            public = errors._error(native)
            self.assertIs(public.original, original)
            self.assertEqual(marker.reports, 1)
            self.assertFalse(hasattr(public, "dns_failure"))

    def test_answers_preserve_order_and_bound_iterable_materialization(self):
        values = ("::1", "127.0.0.1", "::1")
        calls = []
        native = types.SimpleNamespace(
            positive=lambda addresses, ttl: calls.append((addresses, ttl)),
            negative=lambda kind, ttl: calls.append((kind, ttl)),
        )
        with patch.object(FACADE._native, "NativeDnsAnswer", native, create=True):
            answer = FACADE.DnsAnswer.positive(iter(values), ttl=0.125)
            self.assertEqual(calls, [(values, 0.125)])
            with self.assertRaises(dataclasses.FrozenInstanceError):
                answer._native = object()
            self.assertNotIn("127", repr(answer))
            FACADE.DnsAnswer.negative("no_data", ttl=None)
            self.assertEqual(calls[-1], ("no_data", None))
            consumed = []

            def addresses():
                for index in range(1026):
                    consumed.append(index)
                    yield "127.0.0.1"

            with self.assertRaises(ValueError):
                FACADE.DnsAnswer.positive(addresses(), ttl=1)
            self.assertEqual(len(consumed), 1025)
            for entries in ((), ("secret\ud800",), ("x" * 65537,)):
                with self.subTest(entries=len(entries)):
                    with self.assertRaises(ValueError) as caught:
                        FACADE.DnsAnswer.positive(entries, ttl=1)
                    self.assertNotIn("secret", str(caught.exception))
        with self.assertRaises(TypeError):
            FACADE.DnsAnswer()

    def test_sync_callback_retains_original_failure_and_rejects_awaitables(self):
        original = ValueError("private")

        def fail(host):
            self.assertEqual(host, "example.test")
            raise original

        with self.assertRaises(ValueError) as caught:
            RESOLVER._invoke_sync(fail, object(), "example.test")
        self.assertIs(caught.exception, original)
        self.assertIsNone(RESOLVER._ACTIVE.get())

        async def asynchronous(host):
            return None

        with self.assertRaises(TypeError):
            RESOLVER._invoke_sync(asynchronous, object(), "example.test")
        self.assertIsNone(RESOLVER._ACTIVE.get())

    def test_owner_attach_and_close_use_existing_native_owner(self):
        calls = []

        class Native:
            is_closed = False

            def __init__(self, callback, invoke, timeout, maximum):
                calls.append((callback, invoke, timeout, maximum))

            def owns(self, lease):
                return lease is self

            def stop(self):
                self.is_closed = True

            def wait_closed(self, timeout):
                calls.append(("wait", timeout))

            def take_error(self):
                calls.append("errors")

        with patch.object(FACADE._native, "NativeDnsResolver", Native, create=True):
            owner = FACADE.DnsResolver(lambda host: None)
            self.assertEqual(calls[0][2:], (2, 8))
            self.assertIs(FACADE.NetworkOptions(dns=owner).dns, owner)
            token = RESOLVER._ACTIVE.set(owner._native)
            try:
                with self.assertRaisesRegex(RuntimeError, "from its callback"):
                    owner.close()
            finally:
                RESOLVER._ACTIVE.reset(token)
            self.assertFalse(owner.is_closed)
            owner.close(timeout_ms=42)
            self.assertEqual(calls[-2:], [("wait", 42), "errors"])
            self.assertTrue(owner.is_closed)
            with self.assertRaises(ValueError):
                FACADE.NetworkOptions(dns=owner)

    def test_invalid_bounds_and_async_callbacks_fail_before_native_construction(self):
        async def asynchronous(host):
            return None

        with patch.object(FACADE._native, "NativeDnsResolver", create=True) as native:
            for kwargs in (
                {"timeout": 0},
                {"timeout": float("nan")},
                {"max_concurrent": 0},
                {"max_concurrent": True},
            ):
                with self.assertRaises((TypeError, ValueError)):
                    FACADE.DnsResolver(lambda host: None, **kwargs)
            with self.assertRaises(TypeError):
                FACADE.DnsResolver(asynchronous)
            native.assert_not_called()
        with self.assertRaisesRegex(TypeError, "network must be NetworkOptions"):
            FACADE.Client(profile="exact", network={})


class CallerDnsLoopTests(unittest.IsolatedAsyncioTestCase):
    async def test_sync_close_does_not_block_an_event_loop(self):
        native = types.SimpleNamespace(is_closed=False, owns=lambda value: False)
        with patch.object(
            FACADE._native, "NativeDnsResolver", return_value=native, create=True
        ):
            owner = FACADE.DnsResolver(lambda host: None)
        with self.assertRaisesRegex(RuntimeError, "event loop"):
            owner.close()
        await asyncio.sleep(0)

    async def test_async_close_before_dispatch_does_not_call_user_code(self):
        owner = RESOLVER._AsyncOwner()
        owner.stop()
        called = []

        async def resolve(host):
            called.append(host)

        result = await RESOLVER._invoke_async(owner, resolve, object(), "test", 1)
        self.assertIsNone(result)
        self.assertEqual(called, [])
        self.assertEqual(owner.active, {})

    async def test_async_deadline_and_repeated_close_cancel_cleanup_only_once(self):
        owner = RESOLVER._AsyncOwner()
        timers = []
        timer = types.SimpleNamespace(cancel=lambda: None)
        owner.loop = types.SimpleNamespace(
            time=lambda: 0,
            call_at=lambda deadline, callback: timers.append(callback) or timer,
        )
        entered = asyncio.Event()
        cleanup = asyncio.Event()
        release = asyncio.Event()
        exited = asyncio.Event()

        async def resolve(host):
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                cleanup.set()
                await release.wait()
                exited.set()

        task = asyncio.create_task(
            RESOLVER._invoke_async(owner, resolve, object(), "test", 1)
        )
        await asyncio.wait_for(entered.wait(), 1)
        timers[0]()
        await asyncio.wait_for(cleanup.wait(), 1)
        owner.stop()
        owner.stop()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        self.assertFalse(exited.is_set())
        self.assertEqual(len(owner.active), 1)
        release.set()
        self.assertIsNone(await asyncio.wait_for(task, 1))
        self.assertTrue(exited.is_set())
        self.assertEqual(owner.active, {})

    async def test_unrequested_cancellation_and_late_errors_are_not_discarded(self):
        owner = RESOLVER._AsyncOwner()
        original = asyncio.CancelledError("caller failure")

        async def resolve(host):
            raise original

        with self.assertRaises(asyncio.CancelledError) as caught:
            await RESOLVER._invoke_async(owner, resolve, object(), "test", 1)
        self.assertIs(caught.exception, original)
        self.assertEqual(owner.active, {})

        original = ValueError("late callback failure")
        entered = asyncio.Event()

        async def late(host):
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                raise original

        task = asyncio.create_task(
            RESOLVER._invoke_async(owner, late, object(), "test", 1)
        )
        await asyncio.wait_for(entered.wait(), 1)
        owner.stop()
        with self.assertRaises(ValueError) as caught:
            await task
        self.assertIs(caught.exception, original)
        self.assertEqual(owner.active, {})

    async def test_sync_client_rejects_async_provider_before_allocating_a_loop(self):
        class Native:
            is_closed = False

            def __init__(self, *args):
                pass

        with patch.object(FACADE._native, "NativeDnsResolver", Native, create=True):
            provider = FACADE.AsyncDnsResolver(lambda host: None)
        with patch.object(asyncio, "new_event_loop") as make_loop:
            with self.assertRaisesRegex(TypeError, "synchronous DNS"):
                FACADE.Client(
                    profile="exact", network=FACADE.NetworkOptions(dns=provider)
                )
            make_loop.assert_not_called()
