import sys
from http.client import HTTPConnection
from time import perf_counter_ns
from urllib.parse import urlsplit

url, size_arg, count_arg = sys.argv[1:]
target = urlsplit(url)
size = int(size_arg)
client = HTTPConnection(target.netloc)
try:
    for _ in range(int(count_arg)):
        start = perf_counter_ns()
        client.request("GET", target.path)
        response = client.getresponse()
        if response.status != 200 or len(response.read(size + 1)) != size:
            raise ValueError("unexpected response")
        print(perf_counter_ns() - start, flush=True)
finally:
    client.close()
