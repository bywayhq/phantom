# Chrome 159 Initial frames on macOS

`snapshot-1.txt` to `snapshot-3.txt` are three headed runs of Google Chrome
159.0.8154.113 on macOS 15.5 (build 24F74) arm64, each with a temporary profile
and `--use-mock-keychain`, against the loopback capture server. No browser
setting was changed. The command was:

```sh
uv run --no-project --python 3.12 --with-requirements scripts/requirements.txt \
  python -m scripts.capture.snapshot --browser chrome --headful \
  --browser-path "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --client-version 159.0.8154.113 --operating-system "macOS 15.5 arm64" \
  --repeat 3 --output-dir <scratch-directory>
```

The `quic_connection_0_initial_frames_<n>` lines show:

- The ClientHello (1928 to 1991 bytes) spans two packets. The first carries its
  first 55, 68 or 82 bytes and its end, and the second the middle. In each run
  the first packet carries `ceil((length + 5) / 2) - 5` bytes of it, 5 being
  the size of one CRYPTO frame header.
- Each packet's data is split by 2 to 8 further CRYPTO frames, with 2 to 10
  PING frames, scattered PADDING and no fixed frame order.
- A retransmission (datagram 3 of the third run) is rearranged again.

`QuicTransportSettings::scramble_initials` reproduces this for the Chromium
recipes. Datagrams without a frames line held something the capture reader does
not list, such as an ACK.

## Packet numbers

`packet-numbers-answered.txt` and `packet-numbers-silent.txt` list the first
packets of the same Chrome build, headless, as a loopback server decrypted
them. The second file is from a server that sent nothing back. The command was:

```sh
uv run --no-project --python 3.12 --with-requirements scripts/requirements.txt \
  python -m scripts.capture.quic_packet_numbers \
  --browser-path "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --client-version 159.0.8154.113 --operating-system "macOS 15.5 arm64" \
  --output <file>
```

and `--silent` for the second file. The files show:

- The first Initial packet is number 1 with a 1-byte number, and the second is
  number 2 with 2 bytes.
- Initial, Handshake and 1-RTT packets take numbers from one sequence. A
  number missing from the answered run is a packet the server did not decrypt.
- When nothing answers, one number is left unused before each retransmission.

`QuicTransportSettings::quiche_packet_numbers` reproduces this for the
Chromium recipes.
