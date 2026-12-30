# Safari 18.5 HTTP/2 write records

Safari 18.5 on macOS 15.5 (24F74), arm64, three runs, driven through
`safaridriver`. `write-records.txt` lists the TLS records Safari wrote while
it loaded a page, uploaded 100,000 bytes, and requested `/done` and
`/favicon.ico`. Each run used one connection.

- The connection preface, SETTINGS and WINDOW_UPDATE are always written
  together. In runs 0 and 2 they are the whole first record, 70 bytes, and
  the page's HEADERS frame follows the SETTINGS acknowledgement in a record
  of its own. In run 1 that HEADERS frame is in the first record too, which
  is then 367 bytes.
- The SETTINGS acknowledgement is a record by itself.
- Every later HEADERS frame is a record by itself. Safari sent no
  WINDOW_UPDATE for a stream and no PRIORITY frame.
- The upload is six DATA frames of 16,374 bytes and one of 1,756. Safari
  wrote them as one run of bytes, cut into records of 16,384 bytes with the
  last 1,759 bytes in a seventh. Each record after the first therefore
  starts with the end of one frame and ends with the start of the next.

The first record held the HEADERS frame in 19 of 28 runs made with this
tool on the same host, and did not in 9. The DATA records were the same in
all 28. The page's HEADERS frame is three bytes longer when it follows the
SETTINGS acknowledgement, and the upload's is then three bytes shorter.
Other lengths differ by one byte with the run's random token.

Safari opened the listener as `https://127.0.0.1:<port>`, because it has no
per-launch way to map a name to it. Its ClientHello therefore carries no
server name. The WebDriver session accepted the run's certificate through
`acceptInsecureCerts`; no keychain or Safari setting was changed.

Run from the repository root, with **Allow remote automation** enabled in
Safari:

```sh
uv run --no-project --python 3.12 --with h2==4.4.1 --with hpack==4.2.0 \
  --with cryptography==50.0.1 python -m scripts.capture.http2_write_records \
  --browser safari --client-version 18.5 \
  --operating-system 'macOS 15.5 24F74 arm64' \
  --output-dir target/write-records/safari
```

## Next

- [Read the fixture](../../../../../scripts/capture/README.md#read-the-fixture).
