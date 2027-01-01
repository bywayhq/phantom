# Phantom vendor notes: h3

**Audience:** maintainers auditing or refreshing Phantom's HTTP/3 dependency.
This file records provenance, local behavior changes, the refresh procedure,
and focused checks. It is not integration documentation.

The files listed in `patches/series` are the canonical local changes, in
application order. Change those patches and replay them; do not make an
unrecorded edit to the vendored snapshot.

This directory is a complete source snapshot of the exact Hyperium H3 commit
recorded below. The `h3` and `h3-quinn` packages are the dependency boundary
used by Phantom; the other workspace packages remain so the upstream manifests
and focused package tests work without packaging rewrites.

- Upstream commit: `059daa9706a43fed7d2d940b5c64403d0a19eb03`
- Upstream repository: <https://github.com/hyperium/h3>
- Source archive:
  <https://codeload.github.com/hyperium/h3/tar.gz/059daa9706a43fed7d2d940b5c64403d0a19eb03>
- Complete source archive SHA-256:
  `de0fad8ce73b26db1b920268273183532320406675b6445bfb7ca82c11f833e7`
- Package versions: `h3 0.0.9`, `h3-datagram 0.0.3`, `h3-quinn 0.0.12`
- The upstream MIT license remains in `LICENSE`.

## QPACK string encoding

`direct-qpack-strings.patch` counts Huffman bits before encoding and writes
the selected representation directly into the destination. The original
encoder remains a test oracle for byte order, code lengths and padding.

## Supported Rust version

`supported-rust-version.patch` sets the standalone workspace packages to
Rust 1.88, matching their selected Phantom Quinn dependencies and the root
workspace. This includes the engine's tests, the Quinn adapter, the datagram
and WebTransport members, and examples. It preserves all features and Rust
source. Apply it immediately before `publish-identity.patch`.

This is the supported fork workspace minimum, not the independent upstream
engine minimum or proof that every isolated core feature needs Rust 1.88.

## Publish identity

`publish-identity.patch` is always the last entry in `patches/series`. It
renames the package (`h3` becomes `phantom-h3` at `0.0.9-phantom.5`,
`h3-datagram` becomes `phantom-h3-datagram` at `0.0.3-phantom.5`, `h3-quinn`
becomes `phantom-h3-quinn` at `0.0.12-phantom.5`), keeps the upstream library
name so source, tests, and examples are unchanged, and points the repository
metadata at Phantom. It removes the upstream documentation link, keeps Cargo's
reserved archive files out of the packaged crate, and records the upstream
package, version, and source archive under `[package.metadata.phantom]`.
Internal `h3`, `h3-datagram`, `quinn`, and `quinn-proto` dependencies,
including those of the unpublished `h3-webtransport` and `examples` members and
`h3`'s test dependencies, point at the renamed packages so the standalone
workspace exercises the same QUIC stack as Phantom. The core package keeps
its h3-datagram test dependency path-only, so publication has no dependency
cycle. Cargo omits that development dependency from its archive manifest.
It changes no Rust source.

Phantom depends on this package only through the renamed package with an exact
version and a path, so the stock package cannot be selected in its place and no
root `[patch]` table is required. When refreshing, regenerate this patch after
the source patches. Increase the `-phantom.N` suffix whenever the fork's
content changes without an upstream version change, restart it at `.1` when
the upstream version changes, and update the exact pins in the root
`Cargo.toml` and in every renamed dependent.

## Why this patch exists

The current identity pins the Quinn forks at `0.11.12-phantom.9` and
`0.11.18-phantom.9`.

Upstream builds the outbound SETTINGS frame from individual builder fields in
library-defined order. It also generates its own GREASE entry and always emits
several zero-valued settings. That API cannot reproduce an observed ordered
SETTINGS frame containing concrete extension and GREASE values.

The patch adds `h3::client::Builder::ordered_settings`. It accepts a borrowed
slice of `(identifier, value)` pairs, validates the complete list, and copies it
into the existing fixed-size SETTINGS representation. When present, that list
is emitted in the supplied order with canonical QUIC varint widths. It is the
complete wire list: upstream automatic GREASE and ordinary settings assembly
are bypassed. When absent, the upstream conversion path is unchanged.

Validation rejects:

- duplicate identifiers;
- identifiers or values outside the QUIC varint range, and a locally
  advertised QPACK table capacity above the engine's implementation limit;
- HTTP/2-only reserved identifiers `0x2` through `0x5`, plus upstream's
  existing invalid identifier `0x0`;
- values other than zero or one for the supported boolean CONNECT, datagram,
  and WebTransport settings; and
- more than the upstream representation's eight entries.

Supplied settings that already have a connection-level semantic field also
update that existing view. This keeps header limits and extension flags
consistent with the emitted frame without introducing browser-family policy
into the engine. The semantic view now also retains the QPACK table-capacity
and blocked-stream settings and defaults both to zero when omitted. Blocked
streams preserve every HTTP/3 QUIC variable-length integer. Locally advertised
table capacity is validated against the engine's `2^30 - 1` implementation
limit before runtime construction; peer settings retain the full QUIC varint
range. WebTransport enforcement remains separate from QPACK runtime support.

## Dynamic HEADERS runtime

The client response and trailer paths share the decoder owned by the connection
driver. Dynamic sections park until encoder-stream inserts satisfy their
required insert count. A dropped receive future preserves its section; stream
drop, reset, and `stop_sending` queue one cancellation instruction. Successful
dynamic decoding queues a header acknowledgement. The request-lifetime
cancellation reservation remains active after response headers, covering
abandonment before unseen trailers.

Resource ownership is explicit:

- declared HEADERS lengths reserve capacity before payload buffering;
- individual encoded sections are limited to 1 MiB; sections and reserved
  blocked read-ahead share an 8 MiB connection ceiling;
- later response bytes buffered while blocked are limited to 64 KiB per
  stream, including a pre-buffer check for oversized transport chunks; the
  reservation follows those buffered bytes until consumption or stream drop;
  and
- queued, reserved, and in-flight decoder feedback share a 64 KiB ceiling.

The codec reconstructs required insert counts from the locally advertised
maximum capacity, even before the peer's capacity update arrives. Distinct
blocked streams obey `SETTINGS_QPACK_BLOCKED_STREAMS`; fragmented instructions,
partial feedback writes, invalid instructions, critical-stream closure, future
cancellation, and reset wakeups have focused regressions.

The Chrome profile uses its captured nonzero inbound QPACK limits after a live
raw control-stream differential. Its explicit dynamic request policy waits for
peer SETTINGS, then uses a connection-owned encoder. Stateless request encoding
remains the default for other profiles.

## Exact frame payload lengths

Upstream rejects a complete frame payload whose inner identifier is
truncated. CANCEL_PUSH, GOAWAY and MAX_PUSH_ID also reject bytes after their
single identifier. These failures produce `H3_FRAME_ERROR` before the decoded
frame reaches its caller. The fork made this change before upstream did.
Since upstream commit `059daa9`, `patches/frame-payload-length.patch` holds
only its regression tests.

A fragmented outer frame still waits for its remaining bytes. All legal
variable-length identifier encodings remain accepted. PUSH_PROMISE retains
its QPACK field section after the identifier, and unknown frames retain the
incremental skip behavior below. Tests cover each identifier width, partial
outer frames and complete malformed payloads. A controlled QUIC peer test
checks the local error and the peer's connection-close code.

## Receive-frame buffering

Upstream bounds the work of its frame decoder. The fork made its own decoder
changes before upstream did and dropped them at upstream commit `059daa9`, so
`patches/receive-bounds.patch` holds only regression tests. Upstream's
decoder:

- skips unknown frame payloads incrementally. It retains their remaining
  length as a full QUIC varint, discards completed chunks, and preserves any
  following frame bytes. A partial skip survives cancellation; EOF during the
  payload remains `H3_FRAME_ERROR`;
- fails a control stream whose first frame is not SETTINGS, an unknown frame
  included, with `H3_MISSING_SETTINGS` from the frame header;
- limits a complete HEADERS or PUSH_PROMISE payload to 1 MiB and a SETTINGS
  payload to 64 KiB, checked from the declaration before accumulating payload
  chunks. A larger declaration returns `H3_EXCESSIVE_LOAD`. DATA stays
  streaming;
- fails forbidden HTTP/2 frame types from their header with
  `H3_FRAME_UNEXPECTED`;
- yields after 64 decoder steps or 256 KiB of discarded payload in one poll,
  waking itself to continue; and
- charges each ignored frame's declared length, when its header arrives, to a
  budget that all streams of the connection share: 16 MiB and 4096 frames per
  second. A frame over the budget closes the connection with
  `H3_EXCESSIVE_LOAD`.

Three of these limits differ from the fork's earlier ones. The fork limited a
SETTINGS payload to 1 MiB, yielded after 64 KiB of work per poll, and had no
connection budget for ignored frames, so it skipped an unknown frame of any
declared length.

`patches/qpack-dynamic-client.patch` changes that decoder in one way: it
returns to the frame stream after each unknown frame. The stream can then
reserve QPACK capacity for a following HEADERS frame before the frame is
decoded. Request HEADERS retain their existing QPACK reservations and
connection limits.

Tests measure retained bytes with a paused receive stream, preserve GOAWAY
after a fragmented 2 MiB unknown payload, and cover cancellation, forbidden
frames, the inclusive HEADERS payload limit, and an unknown payload that the
discard budget splits just before bytes that resemble a HEADERS declaration.
QUIC peer tests check the next frame and connection error codes without
sending oversized known payloads.

## Ordered request fields

`h3::ext::RequestPseudoHeaderOrder` and `h3::ext::OrderedHeaders` carry an
outgoing request's declared pseudo-header and ordinary-field order without
changing its semantic `http::Request`. The request encoder validates that each
pseudo-header exists exactly once and that the ordinary sidecar matches the
request `HeaderMap` by name, duplicate value order, and sensitivity marker.
Invalid sidecars return a local request error before a QUIC request stream is
opened; they do not close the HTTP/3 connection.

The header iterator emits every pseudo-header first in the declared order,
followed by ordinary fields in exact sidecar order. The focused QPACK regression
fixes the resulting stateless field-section bytes for an interleaved duplicate.
Sensitivity participates in sidecar agreement and round-trips through decoded
headers. Sensitive values use QPACK's N bit and are never inserted or indexed.

## Received request fields

`patches/ordered-received-request-headers.patch` carries decoded ordinary
fields through request conversion into `h3::ext::OrderedHeaders` on the
received request. It preserves global order, interleaved duplicates and
an empty sequence. Pseudo-headers remain in the method, URI and protocol.
The semantic `HeaderMap` is unchanged.

With the backend opt-in feature, `Header::into_request_parts` now returns
named `RequestParts` instead of a tuple. Custom backends must adopt its
`ordered_headers` field when constructing the received request.

## Ordered response fields

QPACK decoding retains ordinary response fields in their original global
order, including interleaved duplicates and sensitivity markers. The client
attaches that order as `h3::ext::OrderedHeaders` in the response extensions
without changing the semantic `HeaderMap`. Pseudo-headers remain represented
by the existing response status and are excluded from the ordered sidecar.

`patches/ordered-response-headers.patch` is deliberately separate from the
outbound request-order patch so upgrades can review the inbound API and decoder
changes independently.

`patches/ordered-response-send.patch` extends the same sidecar to server
responses. Phantom uses that narrow seam in end-to-end tests to prove the
public client retains interleaved QPACK response fields instead of observing a
`HeaderMap`-normalized test fixture.

`h3-quinn` now polls Quinn's cancel-safe chunk read directly instead of moving
the receive stream into a stored future. This keeps `stop_sending` immediately
available while a read is pending, so cancellation retains its chosen HTTP/3
error code instead of falling through to Quinn's implicit code zero. The read
remains zero-copy and does not allocate a boxed future per poll.

## Received trailers

`patches/received-trailers.patch` retains the existing QPACK decoder's ordinary
field sequence when `recv_trailers` / `poll_recv_trailers` returns `Some` after
stream EOF. Client and server `RequestStream::take_ordered_trailers` move this
sequence once; call it immediately after that successful receive. The next
data/trailer receive poll or local stream cancellation clears it. An observed
connection failure or failed receive prevents publication. Splitting a stream
moves the sidecar with its receive half.

The semantic `HeaderMap` remains unchanged. The sidecar preserves lowercase
names, interleaved duplicates, value bytes and decoded never-indexed markers;
it reuses the already validated, bounded field sequence. Pseudo-headers in
trailers now fail with `H3_MESSAGE_ERROR`. Existing decoded-size, encoded-section
and connection QPACK limits and their error paths remain unchanged. Raw QUIC
peer controls encode independent QPACK literals, including fragmented fields,
empty sections, cancellation, sibling isolation, malformed sections and the
inclusive decoded-size boundary. Core consumers still own final body/integrity
validation before exposing successful response trailers.

## HTTP/3 application settings

`h3::client::Builder::peer_application_settings` accepts authenticated peer
application settings copied from the completed TLS handshake. An empty value
remains distinct from an absent value and retains the control-stream SETTINGS
requirement. A nonempty value may contain unknown frames and at most one valid
HTTP/3 SETTINGS frame; known-forbidden frames are rejected.

Those settings initialize the peer semantic view and QPACK limits before a
request can start. A SETTINGS frame sent first on the control stream may repeat
compatible values or increase limits; reductions and conflicts close with
`H3_SETTINGS_ERROR`.
Malformed payloads, forbidden frames, multiple SETTINGS frames, and invalid or
repeated settings fail before HTTP/3 opens streams. Local ordered SETTINGS
remain independent and unchanged. Upstream's frame decoder consumes only the
header of an unknown frame, so the application-settings parser skips the
declared payload itself and rejects a payload that ends inside it.

`patches/application-settings.patch` contains the engine and regression-test
delta for this seam.

A client that sends early (0-RTT) data builds its connection before the
handshake delivers the peer's application settings.
`h3::client::Connection::apply_peer_application_settings` applies them to the
running connection with the same payload validation. When control-stream
SETTINGS arrived first, the two are reconciled under the rules above, so the
result matches a connection built with the same application settings. A
malformed payload, a conflict, or a second application closes the connection
with `H3_SETTINGS_ERROR`. `patches/late-application-settings.patch` contains
this delta and its regression tests.

Likewise, do not advertise a nonzero `WEBTRANSPORT_MAX_SESSIONS` until the
connection path enforces that limit and has bounded lifecycle tests. Exact
serialization is not sufficient evidence that the advertised capability is
implemented.

The retained Chrome fixture is recorded at
`fixtures/http3/chrome/154.0.8037.58/windows-11-26200/client-startup.txt` in
the Phantom repository. A unit regression fixes its complete control-stream prefix,
including setting order and the concrete GREASE identifier/value widths.

The stateful QPACK encoder can be configured from peer table-capacity and
blocked-stream settings. It stages inserts before encoding a field section, so
new entries use the final Base and relative references. Encoder-stream strings
use Huffman coding only when it shortens the value. The default stateless field
section encoder retains its existing byte representation.

The optional live path reserves a bounded command slot before opening a
request stream. The connection driver owns the encoder, caps its table and
instruction buffers, writes instructions before releasing dependent HEADERS,
and uses a publication lease to cancel references only before HEADERS enqueue.
Peer limits above local strategy ceilings are clamped rather than allocated.

The local QPACK decoder stream has an opt-in deferred-visibility policy. The
stream handle is still reserved during connection setup and retains the same
critical-stream lifecycle, but its type byte is written only when decoder
feedback exists. Header and feedback bytes share one bounded poll budget, and
only feedback bytes advance QPACK accounting. The default remains upstream's
eager stream type.

Ordered request trailers retain duplicate and cross-name field order plus
sensitivity markers. Their trailing HEADERS section uses the same bounded,
connection-owned outbound QPACK command path as the initial request section,
including publication and cancellation accounting for multiple sections on one
request stream. Stateless configurations keep their existing encoder path.

## QPACK stream order

Upstream opens the control stream, then the QPACK encoder stream, then the
decoder stream, so on QUIC they are client streams 2, 6, and 10, and it writes
each stream type when the connection starts. Chromium opens the decoder stream
before the encoder stream, so its encoder is stream 10, and writes a QPACK
stream's type only with its first instruction (quiche
`http/quic_spdy_session.cc` lines 1629-1676 and `qpack/qpack_send_stream.cc`
lines 32-51 at the revision Chromium 154 pins).

`h3::client::Builder::qpack_decoder_stream_first` opens the decoder stream
second and the encoder stream third. `defer_qpack_encoder_stream` reserves the
encoder stream but holds its type in the outbound QPACK driver. Instructions
queued before any field section, such as the table capacity from peer or
remembered SETTINGS, are held too. With the first field section that is
prepared while instructions are queued, the type and every queued
instruction, its own inserts included, are written ahead of its HEADERS. A
connection that prepares no field section, or never queues an instruction,
never writes to the stream. Both default to
upstream's behavior. `patches/qpack-chromium-stream-order.patch` contains this
delta and its regression tests.

## Reserved frame after SETTINGS

Firefox's HTTP/3 stack, neqo, writes one reserved frame on its control
stream directly after SETTINGS. Firefox 157.0 vendors neqo 0.31.1, where
`Http3Connection::send_settings` queues it (`neqo-http3/src/connection.rs`,
lines 366 to 372) and `HFrame::Grease` encodes it
(`neqo-http3/src/frames/hframe.rs`, lines 97 to 101 and 124 to 128). Its type is `0x1f * N + 0x21` with `N` a
random 64-bit value shifted right by 7, and its payload is zero to seven
random bytes. Upstream h3 can send a reserved frame only as part of
`send_grease`, which also adds a reserved setting, a reserved stream, and
reserved frames on request streams, and its frame always carries the six
bytes `grease`.

`h3::client::Builder::reserved_frame_after_settings` writes that one frame,
drawn as neqo draws it, in the same write as the control stream type and
SETTINGS. It changes nothing else, and it is off by default. The fixed-size
write buffer grows by the frame's largest encoding, 16 bytes, to hold it.
Tests check the encoded prefix over many draws, the Firefox 157.0 control
stream retained in `fixtures/http3/firefox/157.0/windows-11-26200/snapshot-1.txt`
in the Phantom repository (type, the six ordered settings byte for byte,
then the reserved frame) over QUIC, and a request to an h3 server that ignores
the frame. `patches/control-stream-reserved-frame.patch` contains this
delta.

## PRIORITY_UPDATE for a new request

`priority-update.patch` adds `h3::ext::PriorityUpdate`. A request that
carries it in its extensions gets one RFC 9218 `PRIORITY_UPDATE` frame (type
`0xf0700`) on the client's control stream: the request stream's ID, then the
value, 1 to 32 visible ASCII bytes. A request without the extension gets no
frame, so existing callers are unchanged. The engine does not parse the value
and does not read the request's `priority` field.

`send_request` hands the frame to the transport right after the request's
HEADERS frame, so the request stream's bytes are queued first. In captures of
Firefox 162.0.2 the request stream precedes the control stream in one
datagram. No test pins the order in which Quinn packs the two streams.

The control stream's sending side moved into `ControlSend`, which the
connection driver and every `SendRequest` share. The driver still writes
SETTINGS and GOAWAY through it. A frame that the stream cannot take at once
stays queued, the driver is woken, and `poll_close` writes it. A failed
control-stream write there closes the connection with
`H3_CLOSED_CRITICAL_STREAM`.

`client::Builder::build` and `client::new` now state
`O: OpenStreams<B, SendStream = C::SendStream>`. `quic::Connection` already
requires that of its opener, so no implementation changes.

## QUICHE control frames

QUICHE draws its control-stream reserved frame from a 32-bit `N` with `N % 4`
payload bytes, and writes a request's `PRIORITY_UPDATE` before the HEADERS
frame (`HttpEncoder::SerializeGreasingFrame` and
`QuicStream::SetPriority`, QUICHE revision
`ac027f3065b8dcdf268386040785a5dc759f79a9`, the one Chrome 159.0.8154.59
pins). `patches/quiche-control-frames.patch` adds
`h3::client::Builder::reserved_frame_shape` and
`h3::ext::PriorityUpdate::before_headers` for both, and a regression test.
Without them the fork behaves as before.

## Unmatched-names QPACK encoding

The stateful request encoder inserts every field without an exact static
match, with a name reference when one exists, and chooses Huffman coding on
the encoder stream only when it is shorter. neqo 0.31.1, the version
Firefox 157.0 vendors, encodes differently (`Encoder::encode_header_block`
in `neqo-qpack/src/encoder.rs`, lines 404 to 513, and `HeaderTable::lookup`
in `neqo-qpack/src/table.rs`, lines 231 to 261).
In one pass over the fields it uses, in this order, an exact static match,
an exact dynamic match, a literal with a static name reference, a literal
with a dynamic name reference, and only then an Insert With Literal Name
instruction for a name that matches no entry, referenced with a post-base
index because the section's Base is the insert count when it starts. A
section that may not block uses only acknowledged entries and inserts
nothing. After a failed insert the section inserts nothing more. An insert
may evict only acknowledged, unreferenced entries. Every encoder-stream
string is Huffman-coded.

`h3::client::Builder::qpack_insert_policy` takes
`QpackInsertPolicy::EveryField`, the existing encoding and the default, or
`QpackInsertPolicy::UnmatchedNames`. `h3::client::Builder::qpack_huffman`
takes `QpackHuffman::WhenShorter`, the default, or `QpackHuffman::Always`.
Both apply only with `enable_dynamic_qpack`; field lines in HEADERS stay
Huffman-coded as before. Sensitive fields keep their never-indexed
literals under either policy.

A unit test encodes the two HTTP/3 requests of the retained Firefox 157.0
snapshot, `fixtures/http3/firefox/157.0/windows-11-26200/snapshot-1.txt`
in the Phantom repository, against a 4096-byte table and 16 blocked streams
with no feedback between them. The encoder stream bytes (capacity and four
inserts) and both field sections equal the capture byte for byte. Other
tests cover the blocked-stream budget, the stop after a failed insert, the
eviction rule, and forced Huffman coding, and eight requests decode through
h3's own decoder while its acknowledgements return and a 160-byte table
evicts entries. An integration test shows that
with the default stream order and eager stream types the Set Dynamic Table
Capacity instruction is written as soon as peer SETTINGS arrive, before any
request, as neqo writes it. Once 1000 streams have unacknowledged
sections, neqo encodes further sections from the static table alone; this
patch has no such limit. `patches/qpack-neqo-encoder.patch` contains this delta.

## Remembered SETTINGS for early data

RFC 9114 section 7.2.4.2 lets a client that sends 0-RTT data start from the
server SETTINGS of the connection that issued its session ticket, and
Chromium does. Upstream has no way to seed peer SETTINGS before the control
stream delivers them, or to read the control-stream frame back.

`h3::client::Connection::peer_settings_to_remember` returns the SETTINGS
frame received on the peer's control stream, encoded, once the connection
has applied it. It holds only the settings the engine understands.
`h3::client::Builder::remembered_peer_settings` accepts that frame, with the
payload validation of `peer_application_settings`, on a later connection.
The remembered values initialize the peer semantic view and the dynamic
QPACK encoder's table capacity and blocked-stream limit, and mark peer
SETTINGS ready, so a dynamic request encodes at once and its encoder
instructions precede its HEADERS. They do not count as the control stream's
SETTINGS: a control stream whose first frame is not SETTINGS still fails
with `H3_MISSING_SETTINGS`.

SETTINGS that arrive later, on the control stream or through late
application settings, must stay compatible with the remembered ones. A
remembered nonzero QPACK table capacity must be repeated exactly (RFC 9204,
section 3.2.3); a remembered blocked-stream limit, field-section limit, or
WebTransport session limit must be neither omitted nor reduced; and a
remembered enabled extended CONNECT, HTTP Datagram, or WebTransport setting
must be neither omitted nor disabled. A violation closes the connection with
`H3_SETTINGS_ERROR` and nothing is offered to remember. For the QPACK table
capacity this departs from RFC 9204 section 3.2.3, which names
`QPACK_DECODER_STREAM_ERROR`; Chromium's quiche closes with
`H3_SETTINGS_ERROR` for every remembered setting, and the engine matches it
so the close looks the same on the wire. Chromium's quiche
checks the first three and not the extension settings. The engine does not
know whether the server accepted the early data, so it applies these checks
either way. Phantom discards the session whose early data was rejected and
starts a new session on the same QUIC connection without remembered
SETTINGS, so in practice the checks bind only a session whose early data was
accepted.

`patches/remembered-settings.patch` contains this delta and its regression
tests.

## Extended CONNECT readiness

RFC 9220 section 3 reuses RFC 8441's `SETTINGS_ENABLE_CONNECT_PROTOCOL`
(`0x08`). A client may send `:protocol` only after receiving that setting with
value one. Upstream records whether peer SETTINGS arrived but exposes no way to
wait for them, and a control-stream zero could silently replace an ALPS-seeded
one.

`h3::client::SendRequest::peer_settings` returns an owned `PeerSettings`
handle. `PeerSettings::ready` resolves as soon as peer SETTINGS are known,
either from nonempty ALPS application settings or from the control stream, and
wakes every waiter. A connection error resolves each waiter with that error
instead of leaving it pending. The handle does not borrow the sender, so a
caller can wait without serializing unrelated requests.

RFC 8441 section 3 forbids sending zero after one. A control-stream
`SETTINGS_ENABLE_CONNECT_PROTOCOL = 0` after an ALPS-seeded one therefore closes
with `H3_SETTINGS_ERROR`, matching the existing rule that control-stream
settings may not reduce ALPS values. Enabling the setting on the control stream
after ALPS omitted it remains accepted. Default builder behavior is unchanged.

`patches/extended-connect-readiness.patch` contains the engine and
regression-test delta for this seam.

## Buffered writes and graceful FIN

Upstream commit
[`14a14224242862de31e780a7907fe8839b893fd6`](https://github.com/hyperium/h3/commit/14a14224242862de31e780a7907fe8839b893fd6)
is part of the vendored snapshot. A new frame first drains bytes retained by a
cancelled write. The Quinn adapter also drains queued bytes before sending
FIN. Neither change rolls back bytes already written or changes explicit
stream resets. The fork carried this commit as `buffered-write-finish.patch`
until upstream commit `059daa9` included it.

`buffered-write-tests.patch` covers cancellation before and after byte
progress, typed readiness errors, literal queued frame bytes before FIN, and
an explicit reset with a healthy sibling on the same QUIC connection.

## Poll-driven request DATA

Upstream sends request DATA only through `async fn send_data`, which borrows
the stream for the whole write. A byte-stream adapter implementing
`AsyncWrite` would have to own that future and could no longer reset the
stream when it is dropped mid-write.

The client send half now also exposes `poll_ready`, `start_send_data`, and
`poll_finish`. They are thin wrappers over the QUIC send stream: one DATA frame
is queued only after the previous frame has been written, so at most one frame
is buffered. `poll_finish` ends the stream without the GREASE frame that
`finish` may send first. The async methods are unchanged.

`patches/poll-send-data.patch` contains the engine and regression-test delta
for this seam.

## Cancelled request HEADERS

`SendRequest::send_request` opens the request stream before it writes the
HEADERS frame, and the stream is local to the future until it returns. Quinn
finishes a send stream that is dropped, so dropping the future while the
frame waits for flow-control credit ended the stream after a truncated frame,
which RFC 9114 section 7.1 makes a connection error of type `H3_FRAME_ERROR`;
the h3 server closes the connection for it.

The opened stream now sits in a guard while its HEADERS frame is encoded and
written. Dropping the future in that window resets the stream and stops its
receive side with `H3_REQUEST_CANCELLED`, the code RFC 9114 section 8.1 gives
a cancelled request and the one Phantom's request guard sends once
`send_request` has returned, so only that stream ends. A write that completes
or fails keeps upstream's behavior, as does an error found before the write,
such as a field section above the peer's limit. Phantom's
`http3::tests::connection::cancelling_a_request_mid_headers_resets_only_that_stream`
holds the HEADERS frame behind a 1024-byte stream window, cancels the
request, and checks that the server sees the reset and answers a later
request on the same connection. `patches/reset-unsent-request.patch`
contains this delta.

The canonical source and test deltas are stored in the exact application order
listed by `patches/series`. `PHANTOM.md`, the series file, the patch files, and
the tracked standalone-workspace `Cargo.lock` are packaging metadata and are
deliberately excluded from those patches. The lockfile is force-added because
the upstream snapshot ignores workspace lockfiles; vendor CI still requires it
with `--locked` so dependency resolution remains reproducible.

## Received field validation

`received-field-validation.patch` rejects pseudo-headers in the wrong request
or response context and connection-specific fields. Upstream rejects
duplicate pseudo-headers; the patch keeps its regression tests for them.
TE is accepted only in request headers with the trailers value. These checks
apply to decoded peer field sections under RFC 9114 sections 4.2 and 4.3.
Failures follow the existing `H3_MESSAGE_ERROR` stream-error path. Ordinary
field order, duplicate values and sensitivity markers remain unchanged.

Parser regressions cover both identical and conflicting duplicate pseudo-headers,
all supported pseudo-header contexts, prohibited names and TE restrictions.
A bounded raw QPACK exchange checks malformed response errors, cancellation of
only that response stream, and successful ordered trailers on an active sibling.

## Refreshing the vendor copy

1. Choose a reviewed upstream commit and download its source archive into an
   isolated directory. Verify its SHA-256 before extracting it:

   ```sh
   h3_revision=059daa9706a43fed7d2d940b5c64403d0a19eb03
   expected_checksum=de0fad8ce73b26db1b920268273183532320406675b6445bfb7ca82c11f833e7
   refresh_dir=$(mktemp -d "${TMPDIR:-/tmp}/phantom-h3.XXXXXX")
   archive="$refresh_dir/h3-$h3_revision.tar.gz"

   curl --fail --location --output "$archive" \
     "https://codeload.github.com/hyperium/h3/tar.gz/$h3_revision"

   if command -v shasum >/dev/null 2>&1; then
     actual_checksum=$(shasum -a 256 "$archive" | awk '{print $1}')
   else
     actual_checksum=$(sha256sum "$archive" | awk '{print $1}')
   fi
   test "$actual_checksum" = "$expected_checksum"
   tar -xzf "$archive" -C "$refresh_dir"
   candidate="$refresh_dir/h3-$h3_revision"
   ```

2. Dry-apply the canonical patch series to the pristine source. A failure means
   an upstream boundary changed and needs review; do not accept fuzz or
   rejected hunks.

   ```sh
   patch_root="$PWD/vendor/h3/patches"
   while IFS= read -r patch; do
     if test "$patch" = ordered-response-headers.patch; then
       git -C "$candidate" apply --check --unidiff-zero "$patch_root/$patch"
       git -C "$candidate" apply --unidiff-zero "$patch_root/$patch"
     else
       git -C "$candidate" apply --check "$patch_root/$patch"
       git -C "$candidate" apply "$patch_root/$patch"
     fi
   done < "$patch_root/series"
   ```

3. Copy the patched candidate to `vendor/h3.next`, copy this file, the patch
   series, and the canonical patches into it, then swap it with `vendor/h3`
   while retaining the previous directory until all checks pass. Update the
   commit, archive URL, checksum, and package versions above.

4. Run the focused checks below. After workspace integration, also prove the
   lockfile selects `phantom-h3` and `phantom-h3-quinn` from this directory and inspect the
   lockfile diff before committing.

## Focused checks

```sh
scripts/ci/check-vendor.sh h3
cargo fmt --manifest-path vendor/h3/Cargo.toml -p phantom-h3 -p phantom-h3-datagram -p phantom-h3-quinn -p h3-webtransport -p examples --check
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 config::tests
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 client::builder::tests
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 proto::frame::tests
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 qpack::
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 qpack_
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 remembered_settings
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 reserved_frame
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 priority_update
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 control_send::tests
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 proto::headers::tests
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 header_too_big_server_error
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 peer_field_section_limit
cargo test --manifest-path vendor/h3/Cargo.toml -p phantom-h3 tests::socket
cargo clippy --manifest-path vendor/h3/Cargo.toml --workspace --all-targets --all-features -- -D warnings -A clippy::items_after_test_module -A clippy::needless_range_loop
cargo check --manifest-path vendor/h3/Cargo.toml -p phantom-h3-quinn --all-features
cargo check --manifest-path vendor/h3/Cargo.toml -p h3-webtransport --all-features
```

The integration checkout owns workspace-wide checks and lockfile verification.

Clippy allows `items_after_test_module` because upstream's
`h3-quinn/src/lib.rs` defines its test module before later items.

`peer-field-section-tests.patch` corrects two upstream server tests that
installed simulated peer limits before receiving real client SETTINGS.
The application-settings patch makes peer settings replaceable, so real
SETTINGS overwrite those simulated values. The server's response and trailer
checks remain present.

The corrected tests advertise limits through the client, verify their receipt,
and keep both peers alive through their assertions. They reject response and
trailer sections above the peer limit and accept sections exactly at it.
The vendor check runs both rejection tests and both inclusive-boundary tests.

`test-sockets.patch` binds both endpoints of the shared `Pair` fixture to
IPv6 loopback. It retries socket binding only for Windows error 10055, up to
four attempts. Every other bind error is returned unchanged, and endpoint
configuration errors are not retried. The local helper keeps the standalone
vendor tests independent of first-party workspace packages. Seven controls
check actual bound addresses, retry limits and error preservation.
