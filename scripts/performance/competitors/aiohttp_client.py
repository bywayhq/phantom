import asyncio
import sys
from time import perf_counter_ns

import aiohttp


async def main():
    url, length, count = sys.argv[1:]
    size = int(length)
    async with aiohttp.ClientSession() as client:
        for _ in range(int(count)):
            start = perf_counter_ns()
            async with client.get(url) as response:
                if response.status != 200 or len(await response.read()) != size:
                    raise ValueError("unexpected response")
            print(perf_counter_ns() - start, flush=True)


asyncio.run(main())
