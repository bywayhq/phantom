"""Source redirect decisions reuse the source-owned callback pump."""

import asyncio
import types
import unittest
from unittest.mock import patch

from test_event_source_facade import Source
from test_event_source_hooks_facade import SourceMailbox
from test_header_hooks_facade import hooks_module
from test_request_hooks_facade import LogicalMailbox
from test_upload_errors import FACADE


class RedirectMailbox(LogicalMailbox):
    def __init__(self, count, redirects=False, source=False, logical=0):
        SourceMailbox.__init__(self, count, source=source)
        self.redirects = redirects
        self.logical = logical

    def begin_redirect(self):
        if not self.redirects:
            raise AssertionError("redirect owner is missing")
        reply = self.begin()
        self.queue.get_nowait()
        self.queue.put_nowait(
            (
                self.serial,
                "redirect",
                "https://local/start",
                "https://local/events",
                302,
                "GET",
                "GET",
                1,
            )
        )
        return reply

    def complete_redirect(self, serial, decision):
        self.complete(serial, decision)

    def fail(self, serial, original):
        if not self.is_active(serial):
            raise FACADE._native.NativeError("input", "header_hook_closed", None, None)
        self.active = None
        failure = FACADE._native.NativeError("request", "redirect", "h1", None)
        failure.original = original
        self.reply.set_exception(failure)


class SourceRedirectTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        native = patch.object(
            FACADE._native, "NativeHeaderHooks", RedirectMailbox, create=True
        )
        native.start()
        self.addCleanup(native.stop)

    async def test_inherited_policy_and_reconnect_share_one_owner(self):
        calls, owners, options = [], [], []

        async def decide(attempt):
            calls.append((attempt.method, attempt.hop))
            return FACADE.RedirectDecision.FOLLOW

        async def connect(*_, header_hooks=None, **fields):
            owners.append(header_hooks)
            options.append(fields)
            self.assertEqual(await header_hooks.begin_redirect(), "follow")
            return Source()

        policy = FACADE.RedirectPolicy.custom(
            2, decide, credential_headers=("x-secret",)
        )
        client = FACADE.AsyncClient._from_native(
            types.SimpleNamespace(event_source=connect, cookies=object()),
            header_hooks=(lambda _: self.fail("inherited headers were disabled"),),
            redirect_policy=policy,
        )
        async with client.event_source(
            "https://local/start", protocol="h1", without_client_hooks=True
        ) as source:
            self.assertIs(source._hooks.native, owners[0])
            self.assertEqual(len(client._header_pumps), 1)
            self.assertEqual(await owners[0].begin_redirect(), "follow")
            self.assertEqual(calls, [("GET", 1), ("GET", 1)])
            self.assertEqual(options[0]["redirect_maximum_hops"], 2)
            self.assertEqual(options[0]["redirect_credential_headers"], ("x-secret",))
        self.assertFalse(client._header_pumps)

    async def test_headers_observers_and_redirects_use_one_source_owner(self):
        seen = []

        async def connect(*_, header_hooks, **fields):
            self.assertEqual(header_hooks.count, 1)
            self.assertEqual(header_hooks.logical, 1)
            await header_hooks.begin_logical("request")
            await header_hooks.invoke()
            self.assertEqual(await header_hooks.begin_redirect(), "follow")
            return Source()

        def decide(_):
            seen.append("redirect")
            return FACADE.RedirectDecision.FOLLOW

        client = FACADE.AsyncClient._from_native(
            types.SimpleNamespace(event_source=connect, cookies=object()),
            header_hooks=(lambda _: seen.append("headers"),),
            request_hooks=FACADE.RequestHooks(
                on_request=lambda _: seen.append("request")
            ),
            redirect_policy=FACADE.RedirectPolicy.custom(1, decide),
        )
        async with client.event_source("https://local/start", protocol="h1"):
            self.assertEqual(len(client._header_pumps), 1)
            self.assertEqual(seen, ["request", "headers", "redirect"])
        self.assertFalse(client._header_pumps)

    async def test_explicit_none_and_limited_policy_need_no_callback_owner(self):
        seen = []

        async def connect(*_, header_hooks=None, **fields):
            self.assertIsNone(header_hooks)
            seen.append(fields["redirect_maximum_hops"])
            return Source()

        client = FACADE.AsyncClient._from_native(
            types.SimpleNamespace(event_source=connect, cookies=object()),
            redirect_policy=FACADE.RedirectPolicy.custom(
                1, lambda _: self.fail("replaced callback was invoked")
            ),
        )
        for policy in (FACADE.RedirectPolicy.none(), FACADE.RedirectPolicy.limited(3)):
            async with client.event_source(
                "https://local/start", protocol="h1", redirect_policy=policy
            ):
                self.assertFalse(client._header_pumps)
        self.assertEqual(seen, [0, 3])

    async def test_reported_redirect_failure_is_not_repeated_by_close(self):
        original = ValueError("callback failed")

        def decide(_):
            raise original

        async def connect(*_, header_hooks, **fields):
            await header_hooks.begin_redirect()
            self.fail("failed decision cannot create a source")

        client = FACADE.AsyncClient._from_native(
            types.SimpleNamespace(event_source=connect, cookies=object()),
            redirect_policy=FACADE.RedirectPolicy.custom(1, decide),
        )
        with self.assertRaises(FACADE.Error) as caught:
            await client.event_source("https://local/start", protocol="h1")
        self.assertIs(caught.exception.original, original)
        self.assertEqual(caught.exception.kind, "redirect")
        self.assertFalse(client._header_pumps)

    async def test_dropped_redirect_waits_for_cleanup_before_next_decision(self):
        entered, cleaning, release = (asyncio.Event() for _ in range(3))
        calls = []

        async def decide(_):
            calls.append(1)
            if len(calls) == 1:
                entered.set()
                try:
                    await asyncio.Future()
                finally:
                    cleaning.set()
                    await release.wait()
            return FACADE.RedirectDecision.FOLLOW

        owner = hooks_module.Hooks((), False, decide, source=True)
        try:
            first = owner.native.begin_redirect()
            await asyncio.wait_for(entered.wait(), 1)
            owner.native.cancel_current()
            with self.assertRaises(asyncio.CancelledError):
                await first
            await asyncio.wait_for(cleaning.wait(), 1)
            second = owner.native.begin_redirect()
            self.assertEqual(calls, [1])
            release.set()
            self.assertEqual(await asyncio.wait_for(second, 1), "follow")
            self.assertEqual(calls, [1, 1])
        finally:
            release.set()
            owner.close()
            self.assertTrue(await owner.wait())

    async def test_close_waits_for_actual_redirect_callback_exit(self):
        entered, cleaning, release = (asyncio.Event() for _ in range(3))

        async def decide(_):
            entered.set()
            try:
                await asyncio.Future()
            finally:
                cleaning.set()
                await release.wait()
            return FACADE.RedirectDecision.FOLLOW

        owner = hooks_module.Hooks((), False, decide, source=True)
        reply = owner.native.begin_redirect()
        try:
            await asyncio.wait_for(entered.wait(), 1)
            owner.close()
            await asyncio.wait_for(cleaning.wait(), 1)
            self.assertFalse(await owner.wait(timeout_ms=20))
            owner.close()
            release.set()
            self.assertTrue(await owner.wait())
        finally:
            release.set()
            owner.close()
            await owner.wait()
            with self.assertRaises(asyncio.CancelledError):
                await reply

    async def test_successful_decision_losing_deadline_delivery_is_not_a_failure(self):
        owner = hooks_module.Hooks(
            (), False, lambda _: FACADE.RedirectDecision.FOLLOW, source=True
        )
        complete = owner.native.complete_redirect
        delivered = []

        def expire_first(serial, decision):
            delivered.append(serial)
            if len(delivered) == 1:
                owner.native.cancel_current()
                raise FACADE._native.NativeError(
                    "input", "header_hook_closed", None, None
                )
            complete(serial, decision)

        owner.native.complete_redirect = expire_first
        try:
            first = owner.native.begin_redirect()
            with self.assertRaises(asyncio.CancelledError):
                await first
            self.assertIsNone(owner.cleanup_error)
            self.assertEqual(
                await asyncio.wait_for(owner.native.begin_redirect(), 1), "follow"
            )
            self.assertIsNone(owner.cleanup_error)
        finally:
            owner.close()
            self.assertTrue(await owner.wait())
