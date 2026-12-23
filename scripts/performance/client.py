import asyncio
import sys
from time import perf_counter_ns

from phantom_http import AsyncClient, Client

mode, url, size_arg, count_arg = sys.argv[1:]
size = int(size_arg)
count = int(count_arg)


def complete(start, response):
    if response.status != 200 or len(response.content) != size:
        raise ValueError("unexpected response")
    print(perf_counter_ns() - start, flush=True)


async def run_async():
    async with AsyncClient.browser("chrome-154-windows", protocol="h1") as client:
        for _ in range(count):
            start = perf_counter_ns()
            complete(start, await client.request_buffered("GET", url, max_bytes=size))


if mode == "async":
    asyncio.run(run_async())
else:
    with Client.browser("chrome-154-windows", protocol="h1") as client:
        for _ in range(count):
            start = perf_counter_ns()
            complete(start, client.request_buffered("GET", url, max_bytes=size))
