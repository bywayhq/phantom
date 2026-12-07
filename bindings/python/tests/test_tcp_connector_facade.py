"""Ownership and backpressure at the Python TCP connector interface."""

import asyncio
import importlib
import unittest
from dataclasses import FrozenInstanceError
from unittest.mock import Mock, patch

from test_upload_errors import FACADE

connector = importlib.import_module(FACADE.__name__ + "._tcp_connector")


class Operation:
    def __init__(self):
        self.cancelled = False
        self._cancel = None
        self.result = asyncio.get_running_loop().create_future()

    def set_cancel(self, cancel):
        self._cancel = cancel
        if self.cancelled:
            cancel()

    def complete(self, result):
        self.result.set_result(result)

    def fail(self, error):
        self.result.set_exception(error)

    def cancel(self):
        self.cancelled = True
        if self._cancel is not None:
            self._cancel()


class Stream:
    def __init__(self):
        self.closed = 0
        self.shutdowns = 0
        self.writes = []
        self.reads = []

    async def read(self, maximum):
        self.reads.append(maximum)
        return b"reply"[:maximum]

    async def write(self, data):
        self.writes.append(data)

    async def write_eof(self):
        self.shutdowns += 1

    async def aclose(self):
        self.closed += 1


class AsyncTcpConnectorConstructionTests(unittest.TestCase):
    def test_constructs_without_an_event_loop(self):
        def callback(target):
            return asyncio.open_connection(target.host, target.port)

        with patch.object(FACADE._native, "NativeTcpConnector", create=True) as native:
            owner = connector.AsyncTcpConnector(callback, max_concurrent=3)
            self.assertIs(owner._native, native.return_value)
            dispatch, maximum = native.call_args.args
            self.assertTrue(callable(dispatch))
            self.assertEqual(maximum, 3)
            for value in (0, True, 1025):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    connector.AsyncTcpConnector(callback, max_concurrent=value)
            with self.assertRaises(TypeError):
                connector.AsyncTcpConnector(None)
            native.assert_called_once()


class AsyncTcpConnectorDispatchTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.stream = Stream()
        self.targets = []
        self.callbacks = connector._Callbacks(self.open)

    async def open(self, target):
        self.targets.append(target)
        return self.stream

    async def dispatch(self, kind, *args):
        op = Operation()
        self.callbacks.dispatch(op, kind, *args)
        return await op.result

    async def test_open_and_directional_shutdown_preserve_stream_identity(self):
        stream = await self.dispatch("open", "::1", 443)
        try:
            self.assertEqual(self.targets, [connector.ConnectTarget("::1", 443)])
            with self.assertRaises(FrozenInstanceError):
                self.targets[0].host = "localhost"
            self.assertEqual(self.stream.reads, [])
            self.assertEqual(self.stream.writes, [])
            await self.dispatch("write", stream, b"hello")
            self.assertEqual(self.stream.writes, [b"hello"])
            await self.dispatch("write_eof", stream)
            self.assertEqual(self.stream.shutdowns, 1)
            self.assertEqual(self.stream.closed, 0)
            self.assertEqual(await self.dispatch("read", stream, 3), b"rep")
            self.assertEqual(self.stream.reads, [3])
        finally:
            await self.dispatch("close", stream)
        await self.dispatch("close", stream)
        self.assertEqual(self.stream.closed, 1)

    async def test_duplicate_open_does_not_close_the_live_owner(self):
        stream = await self.dispatch("open", "origin.test", 80)
        try:
            with self.assertRaisesRegex(ValueError, "fresh stream"):
                await self.dispatch("open", "origin.test", 80)
            self.assertEqual(self.stream.closed, 0)
            self.assertEqual(await self.dispatch("read", stream, 5), b"reply")
        finally:
            await self.dispatch("close", stream)

    async def test_cancellation_before_callback_execution_settles_operation(self):
        op = Operation()
        self.callbacks.dispatch(op, "open", "origin.test", 80)
        op.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await op.result
        self.assertEqual(self.targets, [])

    async def test_late_stream_result_is_handed_to_native_for_cleanup(self):
        entered = asyncio.Event()

        async def open_stream(_):
            entered.set()
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                return self.stream

        self.callbacks = connector._Callbacks(open_stream)
        op = Operation()
        self.callbacks.dispatch(op, "open", "origin.test", 80)
        await entered.wait()
        op.cancel()
        stream = await op.result
        self.assertTrue(op.cancelled)
        self.assertEqual(self.stream.closed, 0)
        await self.dispatch("close", stream)
        self.assertEqual(self.stream.closed, 1)

    async def test_close_waits_for_cancelled_io_to_unwind(self):
        entered = asyncio.Event()
        cancelled = asyncio.Event()
        release = asyncio.Event()

        class SlowStream(Stream):
            async def read(self, maximum):
                entered.set()
                try:
                    await asyncio.Future()
                except asyncio.CancelledError:
                    cancelled.set()
                    await release.wait()
                    raise

        self.stream = SlowStream()
        stream = await self.dispatch("open", "origin.test", 80)
        read = Operation()
        self.callbacks.dispatch(read, "read", stream, 16)
        await entered.wait()
        read.cancel()
        await cancelled.wait()

        close = asyncio.create_task(self.dispatch("close", stream))
        try:
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            self.assertFalse(close.done())
            self.assertEqual(self.stream.closed, 0)
        finally:
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await read.result
            await close
        self.assertEqual(self.stream.closed, 1)

    async def test_read_checks_type_and_size_before_delivery(self):
        stream = await self.dispatch("open", "origin.test", 80)
        try:
            for result, error in ((bytearray(b"a"), TypeError), (b"ab", ValueError)):

                async def invalid_read(_, value=result):
                    return value

                self.stream.read = invalid_read
                with self.subTest(error=error), self.assertRaises(error):
                    await self.dispatch("read", stream, 1)
        finally:
            await self.dispatch("close", stream)

    async def test_asyncio_write_waits_for_flow_control(self):
        draining = asyncio.Event()
        released = asyncio.Event()

        async def drain():
            draining.set()
            await released.wait()

        writer = Mock(spec=asyncio.StreamWriter)
        writer.drain.side_effect = drain
        stream = connector._AsyncioStream(asyncio.StreamReader(), writer)
        sending = asyncio.create_task(stream.write(b"request"))
        try:
            await draining.wait()
            writer.write.assert_called_once_with(b"request")
            self.assertFalse(sending.done())
        finally:
            released.set()
            await sending

    async def test_asyncio_pair_can_read_after_writing_eof(self):
        received = asyncio.get_running_loop().create_future()

        async def handle(reader, writer):
            try:
                received.set_result(await reader.read())
                writer.write(b"reply")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]

            async def open_stream(target):
                return await asyncio.open_connection(target.host, target.port)

            self.callbacks = connector._Callbacks(open_stream)
            stream = await self.dispatch("open", "127.0.0.1", port)
            try:
                await self.dispatch("write", stream, b"request")
                self.assertFalse(received.done())
                await self.dispatch("write_eof", stream)
                self.assertEqual(await received, b"request")
                chunks = []
                while data := await self.dispatch("read", stream, 16):
                    chunks.append(data)
                self.assertEqual(b"".join(chunks), b"reply")
            finally:
                await self.dispatch("close", stream)
