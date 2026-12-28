# Firefox 161 HTTP/2 write records

Headed Firefox 161.0.1 on macOS 15.5 (24F74), arm64, three runs.
`write-records.txt` lists the TLS records Firefox wrote while it loaded a
page, uploaded 100,000 bytes, and requested `/done`. Each run used one
connection. The three runs wrote the same records, apart from one byte in
the `/done` HEADERS frame, whose path holds the run's random token.

- The first record is 70 bytes: the connection preface, SETTINGS and
  WINDOW_UPDATE together.
- The SETTINGS acknowledgement is a record by itself.
- Each request is one record that holds its HEADERS frame and a
  WINDOW_UPDATE for the same stream.
- Each DATA frame is its own record. The upload is twelve frames of 1,489,
  16,000, 14,720, 1,296, 16,000, 15,472, 544, 16,000, 16,000, 16, 208 and
  2,255 bytes.

Run from the repository root:

```sh
uv run --no-project --python 3.12 --with h2==4.4.1 --with hpack==4.2.0 \
  --with cryptography==50.0.1 python -m scripts.capture.http2_write_records \
  --browser firefox \
  --browser-path '/Applications/Firefox.app/Contents/MacOS/firefox' \
  --headful --client-version 161.0.1 \
  --operating-system 'macOS 15.5 24F74 arm64' \
  --output-dir target/write-records/firefox
```

## Next

- [Read the fixture](../../../../../scripts/capture/README.md#read-the-fixture).
