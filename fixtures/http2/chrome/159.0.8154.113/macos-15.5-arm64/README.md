# Chrome 159 HTTP/2 write records

Headed Chrome 159.0.8154.113 on macOS 15.5 (24F74), arm64, three runs.
`write-records.txt` lists the TLS records Chrome wrote while it loaded a
page, uploaded 100,000 bytes, and requested `/done`.

- The first record of every connection is 70 bytes: the connection preface,
  SETTINGS and WINDOW_UPDATE together.
- Every later frame is written as its own record: HEADERS, the SETTINGS
  acknowledgement, and each DATA frame.
- In runs 0 and 1 the upload followed the page on one connection as six
  DATA frames of 16,375 bytes, each a 16,384-byte record, and one of 1,750.
- In run 2 Chrome sent the upload on a second connection before it had read
  the server's SETTINGS. It wrote 65,535 bytes (four frames of 16,375 and
  one of 35), acknowledged SETTINGS, then wrote 16,340, 16,375 and 1,750.
- Chrome opened one connection in run 1, two in run 2 and three in run 0,
  where one stayed unused and another carried only `/done`.

Run from the repository root:

```sh
uv run --no-project --python 3.12 --with h2==4.4.1 --with hpack==4.2.0 \
  --with cryptography==50.0.1 python -m scripts.capture.http2_write_records \
  --browser chrome \
  --browser-path '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' \
  --headful --client-version 159.0.8154.113 \
  --operating-system 'macOS 15.5 24F74 arm64' \
  --output-dir target/write-records/chrome
```

## Next

- [Read the fixture](../../../../../scripts/capture/README.md#read-the-fixture).
