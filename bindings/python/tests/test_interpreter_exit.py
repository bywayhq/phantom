"""Exercise interpreter teardown in a separate process with its own runtime."""

import subprocess
import sys
import unittest

from test_client import PROFILE, server

CHILD = """
import asyncio
import os
import sys

if hasattr(os, "sched_getaffinity"):
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})

from phantom_http import AsyncClient, Client

mode, profile, url = sys.argv[1:]
options = {"profile": profile, "protocol": "h1"}

async def completed():
    async with AsyncClient(**options) as client:
        assert (await client.request_buffered("GET", url, max_bytes=5)).content == b"hello"

async def pending():
    client = AsyncClient(**options)
    response = await client.request("GET", url + "/stall")
    assert await response.read_chunk(1) == b"a"
    return client, response, response._native.read(1000000)

if mode == "pending":
    loop = asyncio.new_event_loop()
    owners = loop.run_until_complete(pending())
elif mode == "async":
    asyncio.run(completed())
else:
    with Client(**options) as client:
        assert client.request_buffered("GET", url, max_bytes=5).content == b"hello"
"""


class InterpreterExitTests(unittest.TestCase):
    def test_exit_with_completed_and_pending_responses(self):
        with server() as (_, url):
            for mode in ("sync", "async", "pending"):
                with self.subTest(mode=mode):
                    child = subprocess.run(
                        [
                            sys.executable,
                            "-X",
                            "faulthandler",
                            "-c",
                            CHILD,
                            mode,
                            PROFILE,
                            url,
                        ],
                        timeout=15,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(child.returncode, 0, child.stderr)
