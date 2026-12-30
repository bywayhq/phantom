# Phantom vendor notes: http2

**Audience:** maintainers auditing or refreshing Phantom's HTTP/2 dependency.
This file records provenance, local behavior changes, the refresh procedure,
and required checks. It is not integration documentation.

The files listed in `patches/series` are the canonical local changes, in
application order. Change those patches and replay them; do not make an
unrecorded edit to the vendored crate.

This directory is the complete crates.io source for `http2` version `0.5.20`.

- Crates.io archive SHA-256: `92d3114be2f413b2e491e686b93a28cda30c355cffc8d091a57f8be4b1342896`
- Upstream repository: <https://github.com/0x676e67/http2>
- Upstream crate license and readme remain in `LICENSE` and `README.md`.

## Publish identity

`publish-identity.patch` is always the last entry in `patches/series`. It
renames the package (`http2` becomes `phantom-http2` at `0.5.20-phantom.28`),
keeps the upstream library name so source, tests, and examples are unchanged,
and points the repository metadata at Phantom. It removes the upstream
documentation link, keeps Cargo's reserved archive files out of the packaged
crate, and records the upstream package, version, and source archive under
`[package.metadata.phantom]`. The standalone `Cargo.lock` is packaging metadata
outside the patches and follows the renamed package. It changes no Rust source.

Phantom depends on this package only through the renamed package with an exact
version and a path, so the stock package cannot be selected in its place and no
root `[patch]` table is required. When refreshing, regenerate this patch after
the source patches. Increase the `-phantom.N` suffix whenever the fork's
content changes without an upstream version change, and update the exact pins
in the root `Cargo.toml` and in every renamed dependent.

## Why this patch exists

`completed-response-reset.patch` preserves a client's completed response when
the peer follows `END_STREAM` with `RST_STREAM(NO_ERROR)`, as RFC 9113 section
8.1 requires. Buffered DATA and trailers remain readable; the send side still
observes the reset and stops its upload. Incomplete responses, other reset
codes, and server request bodies retain their existing error behavior. The
adjacent test patch exercises these cases over real HTTP/2 frames.

`io-error-causes.patch` retains one original transport error across the
connection and its failed streams. The private fanout shares an
`Arc<io::Error>` instead of reconstructing errors from a kind and string.
`Error::get_io()` borrows that original error and `Error::source()` exposes
it. `Error::into_io()` returns the shared owner. Direct fork users must
handle `Option<Arc<io::Error>>` instead of `Option<io::Error>`.
This preserves typed payloads and native error codes. EOF handling and
connection-close policy are unchanged.

`http::HeaderMap` preserves duplicate values for a field name but cannot retain
the global interleaving of different field names. That prevents an HTTP/2
client from reproducing an observed browser order such as `x-a: a1`, `x-b: b1`,
`x-a: a2`.

The patch adds `http2::ext::OrderedHeaders`, consumes it when a client request
is converted into its initial HEADERS frame, and emits the supplied ordinary
fields after the configured pseudo-headers. The additive
`SendStream::send_ordered_trailers` path applies the same representation to
trailing HEADERS, including interleaved duplicates and never-indexed sensitive
values. Before encoding, a reconstructed
`HeaderMap` must equal the request's post-middleware semantic map. This checks
names, values, duplicate counts, and per-name value order while intentionally
ignoring global name order that `HeaderMap` cannot represent. A mismatch uses
the existing `UserError::MalformedHeaders` path. Requests without the extension
and trailers sent through the original method retain the upstream `HeaderMap`
iterator.

The ordinary `SendRequest` path clears request extensions before converting
the request into a frame. It now retains `OrderedHeaders` across that cleanup;
the real client-handshake regression proves the public sender preserves the
interleaved order on the wire, rather than testing only the lower conversion.

Inbound HPACK decoding also records ordinary fields in their original global
order, including interleaved duplicates, and attaches `OrderedHeaders` to
received requests and responses. Informational responses retain the same
sidecar. Pseudo-headers remain represented by the existing semantic fields and
are not included in the ordered ordinary-field list.

`received-trailers.patch` moves the same decoded order through the trailer
receive queue. `RecvStream::take_ordered_trailers` takes the metadata matching
the last successfully delivered trailer map; the next DATA or trailer poll
clears it. Receive failures and cancellation do not expose it, while the
existing completed-response `NO_ERROR` exception remains intact. The list
retains lowercase names, duplicate interleaving and byte values; the decoder
does not retain inbound HPACK never-indexed flags. This handoff does not assert
higher-level response completion or integrity.

The receive handle boxes this metadata to stay within the body handle size
budget; allocation occurs only when a trailer list arrives.

The patch also rejects a trailer block marked over the existing decoded
header-list limit before queueing it. Previously the receive path could
publish the decoder's retained prefix as a successful trailer map. The
existing `>=` ceiling and `PROTOCOL_ERROR` reset remain the policy, and body
polls preserve the same typed header-list-limit cause as response-head polls.
Raw HPACK regressions cover split blocks, duplicate order, byte values,
stream-local lifetime, limit boundaries, reset/cancel and malformed or
truncated input, without changing the ordinary trailer-map API.

The real-client regression also exposed an upstream idle-close race: dropping
the final stream can queue an implicit reset while removing the last stream
reference. The connection now polls the open state before starting its idle
close so that queued reset is flushed. A duplex client/server regression proves
the peer observes the reset before connection shutdown.

The same patch contains the complete idle-close correction discovered by the
real-connection regressions. The client polls the open connection before
requesting idle close, and the transition becomes one-shot. This preserves a
queued final reset and avoids a repeated self-wake when GOAWAY cannot yet be
buffered.

Inbound SETTINGS decoding retains both the minimum and final
`SETTINGS_HEADER_TABLE_SIZE` values when an ordered frame repeats that setting.
Applying both values lets the existing HPACK encoder emit the required
minimum-then-final dynamic-table-size updates at the start of its next field
block instead of silently collapsing the transition to the last value.

Inbound header blocks use separate encoded-byte, fragment-count, empty-fragment,
and decoded-size bounds. The encoded budget allows the maximum HPACK Huffman
expansion without relying on the peer to fill every frame. Decoded size remains
cumulative after the ordinary response limit is crossed, so splitting fields
across CONTINUATION frames cannot reset the connection-abuse threshold. Total
fragments use a quarter-minimum-frame work estimate with a fixed 16,384-frame
CPU ceiling; tiny-fragment chains beyond that ceiling are treated as abuse.

The `unstable` client builder also accepts peer HTTP/2 SETTINGS learned through
a transport parameter, such as TLS ALPS, before any HTTP/2 bytes are received.
The seed is applied before the first request can be opened and counts as the
peer's initial SETTINGS, but it is not acknowledged on the HTTP/2 wire. Without
a seed, the first peer frame must remain a non-ACK SETTINGS frame. Seeded and
wire SETTINGS share the same validation and application path: client-side
`SETTINGS_ENABLE_PUSH = 1` is rejected, extended CONNECT cannot be disabled
after it becomes enabled, and `SETTINGS_NO_RFC7540_PRIORITIES` cannot change
after the peer's initial settings. A peer that disables RFC 7540 priorities
suppresses both PRIORITY frames and the priority fields on HEADERS from the
first request onward.

The client sender also exposes a race-free readiness future for RFC 8441. It
distinguishes an initial peer setting that disables extended CONNECT from a
peer whose initial settings have not arrived yet, resolves immediately for an
ALPS seed, and wakes every waiter when wire settings are applied or the
connection fails. The existing synchronous setting snapshot remains available
for callers that do not need that lifecycle guarantee.

Upstream discards every frame type it does not know, including the RFC 7838
section 4 ALTSVC frame (type `0xa`). `altsvc-frames.patch` decodes that frame
and exposes it to clients without changing connection behavior. A malformed
ALTSVC frame is ignored, never a connection or stream error: a payload shorter
than `Origin-Len`, an `Origin-Len` beyond the payload, a stream-0 frame with an
empty origin, a request-stream frame with a non-empty origin, or an origin or
field value larger than 16 KiB. The ordinary frame-size limit still applies
first, exactly as it did to the previously unknown type. Servers ignore ALTSVC.
A client ignores a request-stream frame unless that stream is open and still
awaiting final response headers, and ignores ALTSVC before the peer's initial
SETTINGS, where upstream never observed it.

Upstream configures the request pseudo-header order and RFC 7540 HEADERS
priority only on the client builder, so every stream on a connection shares
them. An RFC 8441 extended CONNECT captured from a browser uses its own
pseudo-header order and priority on the same session as ordinary requests.
`headers-frame-overrides.patch` adds `http2::ext::HeadersFrameOverrides`, an
optional per-request pseudo-header order and stream dependency. The ordinary
`SendRequest` path removes it before clearing request extensions and uses each
set value in place of the connection default for that request's HEADERS frame
only. A peer that disabled RFC 7540 priorities still suppresses the priority
fields. Requests without the extension keep the connection defaults, and HPACK
state remains connection-wide.

Accepted client frames wait in one connection-owned queue bounded to 16 frames;
the oldest frame is dropped first. When final response headers arrive, the
queue's stream-0 frames and that stream's frames are removed in arrival order
and attached to the response as `http2::ext::AltSvcFrames`. Each frame is
therefore delivered with exactly one response. The extension carries the
origin only for stream-0 frames and the raw field value; interpreting either is
the caller's responsibility.

The canonical patch changes these files:

- `.cargo-ok`: preserves the marker in the active Cargo-vendored snapshot.
- `Cargo.toml` and `Cargo.toml.orig`: enable Tokio's test-only `time` feature.
- `src/ext.rs`: define the owned ordered-header extension used by outbound and
  inbound messages, plus the outbound semantic check, and the per-request
  HEADERS overrides.
- `src/client.rs`: configure and await initial peer settings, preserve ordered
  headers, and start idle close only after polling the open connection.
- `src/client/tests.rs`: contain focused semantic, wire, and lifecycle
  regressions for ordered headers and trailers, idle close, peer SETTINGS
  transitions, and extended-CONNECT readiness.
- `src/codec/framed_read.rs`: preserve RFC connection error codes for malformed
  frame lengths and HPACK decoding failures, and bound complete header-block
  work without rejecting maximum-expansion Huffman values that fit the decoded
  limit.
- `src/codec/framed_write.rs` and `src/codec/mod.rs`: provide test-only hooks
  that model a full codec write buffer.
- `src/frame/headers.rs`: select the exact outbound iterator, retain exact
  inbound ordinary-field order, and preserve cumulative decoded-size
  accounting across HPACK fragments.
- `src/frame/settings.rs`: expose the parsed no-RFC-7540-priorities value and
  retain minimum/final header-table-size transitions.
- `src/proto/connection.rs`: make idle close one-shot, seed peer settings, and
  enforce the first-frame SETTINGS rule when no seed is present.
- `src/proto/settings.rs`: validate and apply seeded and wire peer settings
  through the same transition rules without ACKing a seed, including ordered
  HPACK minimum/final size changes.
- `src/proto/streams/recv.rs`: attach decoded ordinary-field order to received
  requests, final responses, and informational responses.
- `src/proto/streams/streams.rs`: retain ordered headers across extension
  cleanup, apply per-request pseudo-header order and priority overrides, enqueue verified ordered request trailers, apply seeded limits before
  stream 1, wake initial-peer-settings waiters, and suppress RFC 7540 priority
  output when directed by the peer.
- `src/share.rs`: expose the additive ordered-trailer send operation.

The canonical source, manifest, and test deltas are listed in
`patches/series`. `ordered-headers.patch` contains the observable-order and
lifecycle work. `rfc-error-codes.patch` maps invalid SETTINGS and PING lengths
to `FRAME_SIZE_ERROR` and HPACK decoding failures to `COMPRESSION_ERROR`, as
required by RFC 9113. The patches remain separate from the complete vendor
snapshot so a candidate release can be tested without reconstructing changes
by hand. `extended-connect-readiness.patch` adds the initial-peer-settings
waiter used to gate RFC 8441 requests. `ordered-header-table-updates.patch`
preserves repeated peer table limits through the next HPACK field block. `continuation-bounds.patch`
separates header-block resource ceilings and fixes cumulative decoded-size
accounting across CONTINUATION frames. `altsvc-frames.patch` adds
`src/frame/altsvc.rs` and the `Kind::AltSvc`/`Frame::AltSvc` decode and encode
arms (`src/frame/{head,mod}.rs`, `src/codec/framed_{read,write}.rs`), the
public `ext::AltSvc`/`ext::AltSvcFrames` types (`src/ext.rs`), connection
dispatch (`src/proto/connection.rs`), client-only queueing
(`src/proto/streams/streams.rs`), response attachment
(`src/proto/streams/recv.rs`), and its regressions in `src/client/tests.rs`.
`headers-frame-overrides.patch` adds the per-request HEADERS overrides
(`src/ext.rs`, `src/proto/streams/streams.rs`) and a wire regression proving
they apply to one request while the next keeps the connection defaults
(`src/client/tests.rs`).

## Security backports

Three later upstream hardening fixes are retained without upgrading the
baseline:

- `duplicate-content-length.patch` rejects conflicting or invalid duplicate
  Content-Length values, including HEAD responses and promised requests.
  Equal numeric values remain valid.
- `reserved-push-concurrency.patch` counts reserved push streams against the
  local receive limit. Informational and final response headers do not count
  them again; closing or rejecting a stream releases its slot.
- `refused-stream-reset-budget.patch` charges buffered REFUSED_STREAM resets
  against the local error-reset limit. Exhaustion sends
  `GOAWAY(ENHANCE_YOUR_CALM, "too_many_internal_resets")`; an unlimited budget
  stays unlimited. The backport retains this baseline's poll-based codec.

These backport upstream commits
[`d96d347`](https://github.com/0x676e67/http2/commit/d96d34751d79a19f8caa44b4565ceb451c719052),
[`a26b427`](https://github.com/0x676e67/http2/commit/a26b42746ae5c69fa32bb9411de3b5e7440cd165)
and [`8e9655f`](https://github.com/0x676e67/http2/commit/8e9655f8d7fd9fe7bf0ceb7ed61acdcbdf5ab984).
`receive-security-tests.patch` adapts their regressions to the packaged
crate's raw peer controls in `src/client/tests/security_hardening.rs`.

The fork is based on h2 0.4.15 and does not carry later upstream fixes on its
own. `empty-data-frame-budget.patch` backports the fix for RUSTSEC-2026-0258
(GHSA-q83h-524g-xf6h, unbounded small and empty DATA frames), combining
hyperium/h2 #935 (h2 0.4.16), #940 (0.4.17), #945 and #946 (0.4.19):

- <https://rustsec.org/advisories/RUSTSEC-2026-0258.html>
- <https://github.com/hyperium/h2/pull/935> (`193833e`)
- <https://github.com/hyperium/h2/pull/940> (`c12d782`)
- <https://github.com/hyperium/h2/pull/945> (`3850acd`)
- <https://github.com/hyperium/h2/pull/946> (`c7e89e9`)

A non-final DATA frame with an empty decoded payload, including a padded one,
is released for flow control and discarded instead of queued. At most 100 such
frames are accepted over the connection's lifetime. Other non-final frames
smaller than 256 bytes charge `256 - len` against a connection budget, larger
frames replenish it, and reading or discarding a buffered small frame returns
its charge. The budget is half the initial target connection window, with a
minimum of 25,600 bytes. Exhausting either limit sends
`GOAWAY(ENHANCE_YOUR_CALM, "too_many_data_frames")`. Final DATA frames are never
charged. The configurable `data_frame_budget` builder option from #942 is not
ported because Phantom does not expose it. The patch changes
`src/proto/{mod,connection}.rs`, `src/proto/streams/{counts,mod,recv,streams}.rs`,
and the builders in `src/{client,server}.rs`, and carries upstream's unit tests.
Upstream's own dropped-`RecvStream` flow-control release (#930) is not part of
this backport.

The patch also ports #940's connection regressions from
`tests/h2-tests/tests/stream_states.rs` into `src/client/tests.rs`, with a
raw-frame peer in place of upstream's mock, because the published crate omits
upstream's integration-test crate. Both run under the default 65,535-byte
connection window, so the budget is 32,767 bytes and each charged one-byte
frame costs 255. `many_small_final_data_frames_do_not_exhaust_budget` buffers
one final DATA frame on each of 200 streams without reading them, and
`dropping_buffered_data_frames_releases_budget` drops 200 bodies that still
hold a buffered non-final frame. Each then requires the client to answer a
PING without having sent GOAWAY. Charging final frames, or keeping a dropped
body's charges, exhausts the budget and fails the corresponding test with
`GOAWAY(ENHANCE_YOUR_CALM)`.

## Local receive limits

`hpack-size-arithmetic.patch` preserves the encoder's three-quarter indexing
threshold without multiplying peer-controlled table sizes. Legal u32 table
limits therefore work on 32-bit targets in debug and release builds.
`hpack-size-arithmetic-tests.patch` checks the emitted HPACK bytes at the
large-size overflow boundaries and around all four remainder cases of the
threshold. The paired patches leave the table policy unchanged.

Upstream decodes up to 16 MiB of response header list when the local SETTINGS
omit `SETTINGS_MAX_HEADER_LIST_SIZE`, which browser profiles such as Firefox
and Safari do. `local-header-list-limit.patch` adds the client builder option
`local_max_header_list_size`. It is never advertised, so the SETTINGS frame is
unchanged. The codec keeps the advertised value (or the 16 MiB default) and
the local value separately and applies the lower one, including when the
local SETTINGS are acknowledged, so a peer cannot raise it. The header-block
byte, CONTINUATION, and fourfold connection-abuse bounds derive from that
effective limit exactly as they do from the advertised setting.

The advertised and local limits both count RFC 9113 section 6.5.2 decoded size:
name plus value plus 32 bytes per field. Phantom sets the local limit to
393,216, the default of Firefox's `network.http.max_response_header_size`, but
Firefox applies that value to other quantities. `Http2Session::RecvHeaders` sums
the encoded HPACK bytes of a HEADERS frame and its CONTINUATION frames,
excluding padding and priority, and answers an excess with
`GOAWAY(PROTOCOL_ERROR)` for the whole connection.
`nsHttpTransaction::ProcessData` fails the request once its decoded head,
serialized as a status line and `name: value\r\n` lines, exceeds the value. The
ceilings therefore match only approximately: a list of many small fields reaches
Phantom's first, because 32 bytes per field exceeds Firefox's 4. Sources, at
mozilla-central `4d5216592535`:

- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Session.cpp#l1577>
- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/nsHttpTransaction.cpp#l2823>

A client response over the effective limit still resets the stream with
`PROTOCOL_ERROR`, as before. The stream records the cause, and the error
returned from the response future reports
`http2::Error::is_header_list_too_large()`, so callers can classify it without
any change to the frames sent. The patch changes `src/client.rs`,
`src/codec/{framed_read,mod}.rs`, `src/error.rs`, and
`src/proto/streams/{recv,stream,streams}.rs`, and adds a codec unit test
proving the advertised setting cannot raise the local ceiling.

Upstream queues every informational (1xx) response on its stream until the
caller polls, with no count. `informational-response-limit.patch` adds the
client builder option `max_informational_responses`, unlimited by default.
Each client stream counts informational heads as they are received, so the
queue is bounded even while the response future is not polled. The first head
over the limit resets the stream with `ENHANCE_YOUR_CALM` and the error
reports `http2::Error::is_too_many_informational_responses()`. The patch
changes `src/client.rs`, `src/server.rs` (which leaves the limit unset),
`src/error.rs`, `src/proto/connection.rs`, and
`src/proto/streams/{counts,mod,recv,stream}.rs`, and adds client regressions
for the limit and one head beyond it in `src/client/tests.rs`.

Upstream h2 0.4.17 also caps the HPACK encoder table at 4 KiB whatever the
peer's `SETTINGS_HEADER_TABLE_SIZE` (hyperium/h2 #941, `67734f8`,
<https://github.com/hyperium/h2/pull/941>). That change is deliberately not
ported, because it would change request bytes. Chromium's
`SpdySession::HandleSetting` passes the peer value through
`BufferedSpdyFramer` and `SpdyFramer::UpdateHeaderEncoderTableSize` to quiche
`HpackEncoder::ApplyHeaderTableSizeSetting`. That encoder's upper bound is
`SIZE_MAX` unless `HpackEncoder::SetHeaderTableSizeBound` is called, and
neither `net/spdy/spdy_session.cc` nor `net/spdy/buffered_spdy_framer.cc`
calls it. Firefox's `Http2Session` passes the value to
`Http2Compressor::SetMaxBufferSize`, which also adopts it unchanged. Both
announce the new size in a dynamic-table-size update at the start of the next
field block and then index against the larger table. Sources, at Chromium
`d4f1d250d580`, quiche `535a2730e77d`, and mozilla-central `4d5216592535`:

- <https://github.com/chromium/chromium/blob/d4f1d250d580d9f9c801148b870b997e9e7ccc25/net/spdy/spdy_session.cc#L2347-L2350>
- <https://github.com/google/quiche/blob/535a2730e77d47e0dc03746555cc9c34b17bc9e9/quiche/http2/core/spdy_framer.cc#L1355-L1357>
- <https://github.com/google/quiche/blob/535a2730e77d47e0dc03746555cc9c34b17bc9e9/quiche/http2/hpack/hpack_encoder.cc#L124-L138>
- <https://github.com/google/quiche/blob/535a2730e77d47e0dc03746555cc9c34b17bc9e9/quiche/http2/hpack/hpack_encoder.cc#L163-L173>
- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Session.cpp#l1870>
- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Compression.cpp#l1428>

With the cap, a peer advertising 65,536 would get no update, and later blocks
would diverge once the client's own entries exceed 4 KiB. The exposure is
small. The table allocates nothing in proportion to its maximum and holds only
fields the client itself encodes. Phantom limits each request to 100 fields
and 32 KiB, and a field larger than the table is never inserted. Phantom's
regressions pin the uncapped update for 65,536 and 2^32 - 1.

## HPACK encoder identity

RFC 7541 leaves three encoder choices open that every decoder resolves the same
way but that are visible on the wire, and the retained WebSocket captures under
`fixtures/websocket/` show observed clients making them differently:

- Whether a field is inserted into the dynamic table. Chrome 154 and Edge 153
  send `:method: CONNECT` and `:protocol: websocket` as literals without
  indexing on every run; Firefox 157 indexes both incrementally.
- Which entry names a field whose name appears twice in the static table.
  Chrome and Edge name `:method` with entry 2 and `:path` with entry 4;
  Firefox names them with entries 3 and 5, on every request rather than only
  on extended CONNECT.
- Whether a literal string is Huffman-coded. Over all 27 retained captures,
  Chrome's and Edge's 774 coding decisions are exactly the cases where the
  coded form is strictly shorter, and Firefox codes all 831 of its strings.
  Ties are common: `CONNECT`, `13`, `*/*`, `?0`, `?1`, and `1` all code to
  their own raw length. Upstream always codes, so it matches Chromium on no
  tie.

`hpack-encoder-profile.patch` adds `http2::ext::HpackEncoderProfile` and the
client builder option `hpack_encoder_profile`. It states the three choices for
the whole connection, which is where they live in an HPACK encoder, and the
handshake adopts the profile before the initial SETTINGS frame is buffered so
that no entry can reach the dynamic table under a different choice. Each choice
defaults to the upstream behavior, so a connection that sets nothing encodes
byte-for-byte as before.

A listed pseudo-header joins the nghttp2-derived list that already keeps
`:path` and `cookie` out of the dynamic table, so it is sent as an index when
its name and value both match a static entry, and otherwise as a literal
without indexing naming the static entry when one matches. Unlike that list, a
listed pseudo-header need not have a static name: `:protocol` has none and is
then sent with a literal name. The static-name choice moves only the name-only
fallbacks for `:method`, `:path`, and `:scheme`; a full value match is still
sent as its own index, so `:method: GET` stays entry 2 under both choices.
Only the `:method` and `:path` fallbacks are observed; `:scheme` follows the
same rule because it is the same static-table shape, not because a capture
shows it.

The patch changes `src/ext.rs`, `src/hpack/{encoder,table}.rs`,
`src/hpack/huffman/mod.rs` (an encoded-length helper the length rules need),
`src/codec/{framed_write,mod}.rs`, and `src/client.rs`, and adds encoder unit
tests plus a client regression proving the builder option reaches the first
HEADERS block on the wire.

## Cookie crumbs

RFC 9113 section 8.2.3 lets a client split the `cookie` field into one field
per cookie so that each can be indexed on its own. Upstream sends `cookie`
whole and, following nghttp2, never inserts it into the dynamic table. The
retained two-request captures under `fixtures/cookies/` show both observed
encoders splitting it, with different rules:

- Chrome 154 and Edge 153 send each crumb as a literal with incremental
  indexing naming static entry 32, and as an index on the next request. This
  is quiche `HpackEncoder::CookieToCrumbs`, which trims spaces and tabs at
  both ends, splits at every `;`, and skips one space after it, followed by
  its default indexing policy, which indexes every ordinary field.
- Firefox 157 sends a crumb shorter than 20 bytes as a never-indexed literal
  and indexes a longer one; the captures straddle the boundary with crumbs
  of 19 and 20 bytes. `Http2Compressor::EncodeHeaderBlock` splits at every
  `"; "` and passes `neverIndex` for a crumb shorter than 20 bytes.

Sources, at quiche `535a2730e77d` and mozilla-central `4d5216592535`:

- <https://github.com/google/quiche/blob/535a2730e77d47e0dc03746555cc9c34b17bc9e9/quiche/http2/hpack/hpack_encoder.cc#L253-L283>
- <https://github.com/google/quiche/blob/535a2730e77d47e0dc03746555cc9c34b17bc9e9/quiche/http2/hpack/hpack_encoder.cc#L72-L83>
- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Compression.cpp#l1140>

`cookie-crumbs.patch` adds `http2::ext::CookieCrumbs` (`Whole`, `IndexAll`,
`NeverIndexShort`) and `HpackEncoderProfile::cookie_crumbs`. The encoder
splits each `cookie` value, including a further nameless value of the same
field, and encodes the crumbs in order at the field's position. For a crumb,
the `cookie` entry on the nghttp2-derived never-index list is lifted, and the
crumb's sensitivity comes from the rule rather than from the field: `IndexAll`
never marks a crumb sensitive, and `NeverIndexShort` marks exactly the crumbs
shorter than 20 bytes. A slice of a valid field value is always a valid
value; should a crumb still fail to convert, a debug assertion fires and the
field is sent once, whole. The default `Whole` encodes byte for byte as
before.

The name index a crumb carries once a `cookie` entry is in the dynamic table,
and the size above which a crumb is not indexed, belong to the encoder as a
whole; [HPACK indexing rules](#hpack-indexing-rules) covers them.

The patch changes `src/ext.rs` and `src/hpack/{encoder,table}.rs`, and adds
encoder unit tests for both split rules, the indexing of each crumb, the
sensitivity override, a nameless further value, and the unchanged default.

`cookie-diagnostic-tests.patch` and `cookie-diagnostic-marks.patch` preserve
the caller's diagnostic sensitivity separately from the crumb's wire rule.
After encoding, an inserted or reused dynamic entry is marked sensitive so
Encoder and Table Debug omit its value. The tests use runtime canaries,
retained decoding, and exact initial and repeated wire-byte controls under
both split rules. This protects encoder-cache diagnostics; it does not
establish redaction of every connection buffer.

## HPACK indexing rules

The encoder profile above leaves the rest of the indexing policy upstream's:
which ordinary fields enter the dynamic table, which entry names a literal,
how large an indexed field may be, and when a table size setting is
announced. Each browser decides some of these differently from upstream,
and the Firefox captures show it: replaying every retained Firefox HTTP/2
session with only the profile above reproduces 3 of 27 connections, and at
least one HEADERS block of each other connection differs. The Chromium-family
captures hold no field that separates the Chromium rules from upstream's, so
those rules rest on source.

The rules come from the browsers' encoders:

- Firefox 157 (`Http2Compressor::ProcessHeader` and `EncodeHeaderBlock`,
  mozilla-central `4d5216592535`) scans the static table and then the dynamic
  table from newest to oldest. The first entry that matches name and value is
  sent as an index; otherwise a literal names the last entry with the name,
  which is the oldest dynamic entry when one exists. `:path` is always a
  literal without indexing, even `/`, named by the matching entry.
  `authorization` and a crumb under 20 bytes are never-indexed literals.
  Every other field is inserted unless its entry size exceeds half the table,
  or the table is under 128 bytes. `HuffmanAppend` codes every string, an
  empty one as `0x80`. `SetMaxBufferSize` queues a size update for every
  received `SETTINGS_HEADER_TABLE_SIZE`, even one equal to the current size,
  and announces the lowest value first when it is below the last one.
- Chromium 154 pins quiche `80bf9559d3a4` in `DEPS`; its `hpack_encoder.cc`
  and `hpack_header_table.cc` are identical to those at `535a2730e77d`, cited
  above. `HpackEncoder::EncodeRepresentations` sends a match of name and
  value as an index, and its default policy indexes every ordinary field and
  `:authority`; it has no never-indexed form. `HpackHeaderTable::GetByName`
  prefers the static entry and then the newest dynamic one, and
  `TryAddEntry` evicts to make room for a field of any size, emptying the
  table for one larger than it. `ApplyHeaderTableSizeSetting` ignores a
  setting equal to the current one. Chromium's `net/spdy` sets no indexing
  policy.

Sources:

- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Compression.cpp#l1037>
- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Compression.cpp#l1365>
- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Compression.cpp#l1428>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/DEPS#L452>
- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/hpack/hpack_encoder.cc#L72-L83>
- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/hpack/hpack_encoder.cc#L140-L160>
- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/hpack/hpack_header_table.cc#L27-L41>
- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/hpack/hpack_header_table.cc#L140-L153>

`hpack-indexing-rules.patch` adds five profile choices and one Huffman rule to
`http2::ext`, each defaulting to the upstream behavior:

- `FieldIndexing`: `Nghttp2` keeps upstream's list (`age`, `authorization`,
  `content-length`, `etag`, `if-modified-since`, `if-none-match`,
  `location`, `set-cookie`) out of the table; `All` indexes every ordinary
  field; `NeverIndexAuthorization` marks `authorization`, and any nameless
  further value of it, sensitive and indexes the rest. `:path`, and a
  `cookie` sent whole, stay out under every rule.
- `NameReference`: `Upstream`; `StaticThenNewest`; `OldestDynamic`, the
  oldest dynamic entry with the name, otherwise the static entry that
  `StaticNameIndex` picks. A non-upstream rule resolves every reference
  against the table as it stands before the field changes it, which is the
  table the peer resolves it against (RFC 7541 section 4.4), so a literal
  may name an entry its own insertion evicts.
- `UnindexedMatch`: `Index` sends a field kept out of the table that matches
  an entry as that index; `Literal` sends it as a literal naming the entry.
- `IndexingLimit`: `ThreeQuarters` (upstream), `Half`, or `Unlimited`. An
  `Unlimited` field larger than the table is sent with incremental indexing,
  empties the table, and is not inserted.
- `SizeUpdates`: `WhenChanged` (upstream) or `EverySetting`.
- `HuffmanCoding::AlwaysIncludingEmpty`: codes every string and flags an
  empty one.

Except for the split-cookie rules and the explicit
`SensitiveProxyAuthorization::FieldRule` override, a caller's sensitive field
is a never-indexed literal under every field-indexing rule. Upstream sent a
sensitive field that matched a static entry, or an entry inserted before the field was marked, as
that entry's index; the patch sends a never-indexed literal naming the entry
instead, under the default profile too. After an oversized field, a nameless
further value names a static entry again and spells out a dynamic name, which
no longer resolves.

The patch changes `src/ext.rs` and `src/hpack/{encoder,table}.rs`, and
extends `src/hpack/test/fuzz.rs`. Its encoder unit tests decode every block
they check with the crate's own decoder. They cover both name references,
including the Firefox cookie sequence and a literal that names the entry its
own insertion evicts; the literal match of `:path: /`; both size limits and
the oversized field with its further values; each field rule; a sensitive
field matching a static and a dynamic entry; repeated and unchanged size
settings; and the flagged empty string. The default-profile identity test
still passes. The fuzz test also runs under a random profile, with `cookie`
values of several crumbs, and requires the decoder to read back every field,
each crumb as its own field. `crates/phantom-net/src/http2/tests/hpack_replay.rs` replays
every retained Chromium-family and Firefox HTTP/2 session and compares each
HEADERS block with the capture byte for byte.

## Sensitive proxy-authorization

By default, a caller marks a credential sensitive so that the encoder sends
it as a never-indexed literal (RFC 7541 section 7.1.3) and so that `HeaderValue`'s
`Debug` output hides it. Neither browser treats `proxy-authorization` that
way. The retained `https-proxy-auth-*` captures under `fixtures/proxy/` show
Chrome 154, Edge 154, Brave 154, Opera 135, and Firefox 157 sending it on an
HTTP/2 proxy connection as a literal with incremental indexing on static name
49 the first time, and as the dynamic entry's index after that, on CONNECT
and forwarded requests alike.

- Chromium's quiche `HpackEncoder::EncodeRepresentations` sends a field that
  matches no entry as an indexed literal whenever `should_index_` allows,
  and the default policy allows every ordinary field. The encoder writes
  only the incremental-indexing and without-indexing literal opcodes, never
  the never-indexed one.
- Firefox's `Http2Compressor::EncodeHeaderBlock` passes `neverIndex` only for
  `authorization` and for a cookie crumb under 20 bytes, and CONNECT
  requests take the same path.

Sources, at quiche `80bf9559d3a4` and tag `FIREFOX_157_0_RELEASE`:

- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/hpack/hpack_encoder.cc#L72-L83>
- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/hpack/hpack_encoder.cc#L140-L160>
- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/hpack/hpack_encoder.cc#L181-L195>
- <https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/netwerk/protocol/http/Http2Compression.cpp#L1066-L1070>
- <https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/netwerk/protocol/http/Http2Compression.cpp#L1157-L1161>

`sensitive-proxy-authorization.patch` adds
`http2::ext::SensitiveProxyAuthorization` and
`HpackEncoderProfile::sensitive_proxy_authorization`. The default,
`NeverIndexed`, keeps the upstream treatment. Under `FieldRule` the encoder
clears the mark on a `proxy-authorization` value, and on each nameless
further value of that field, before indexing it, so the field indexing rule
decides its representation as it would for an unmarked value. The value keeps
its mark everywhere outside the encoder, so a request's `Debug` output still
hides it. Once the encoder has written an inserted or reused field, it marks
the retained table entry sensitive again, so the table's `Debug` output hides it.
Only the insertion reads an entry's sensitivity, when `encode_header` writes
it; lookups compare values alone, and a later match is decided by the
incoming field's mark. Other sensitive fields are unaffected.

The patch changes `src/ext.rs`, `src/hpack/encoder.rs`, and
`src/hpack/table.rs`, and adds the choice to the random profile in
`src/hpack/test/fuzz.rs`. Its encoder unit test checks, under both the `All`
and `NeverIndexAuthorization` field rules, an incremental literal on static
name 49 and then index 62, a nameless further value sent without indexing,
another sensitive field that stays never-indexed, an encoder whose `Debug`
output shows the entry as sensitive and not the credential, and the default,
which sends the field never-indexed on every request.
`crates/phantom-net/src/http2/tests/hpack_replay.rs` replays the retained
proxy sessions through the browser recipes, which set `FieldRule`.

## Stream limit before SETTINGS

Upstream's client builder already sets the first stream ID
(`Builder::initial_stream_id`, under the `unstable` feature) and the number
of streams opened before the peer's SETTINGS arrive
(`Builder::initial_max_send_streams`). Phantom uses both: Firefox 157 starts
each connection at stream 3, and both Chromium and Firefox open at most 100
streams until the peer states `SETTINGS_MAX_CONCURRENT_STREAMS`.

Upstream lifts the initial limit to `usize::MAX` when the peer's initial
SETTINGS omit the setting, because RFC 9113 section 5.1.2 leaves the peer's
limit unbounded until it states one. Neither browser does. Chromium's
`SpdySession` starts at `kInitialMaxConcurrentStreams`, 100, and changes the
limit only in `HandleSetting` for `SETTINGS_MAX_CONCURRENT_STREAMS`, which it
also lowers to at most 256. Firefox's `Http2Session` starts at
`network.http.http2.default-concurrent`, 100, and changes it only on the same
setting. Sources, at Chromium tag `154.0.8037.58` and mozilla-central
`4d5216592535`:

- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.h#L82-L84>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L837>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2355-L2358>
- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Session.cpp#l236>
- <https://hg.mozilla.org/mozilla-central/file/4d5216592535badef64a33022512c562e3d4f946/netwerk/protocol/http/Http2Session.cpp#l1880>

`retained-stream-limit.patch` adds the client builder option
`retain_initial_max_send_streams`. When set, initial SETTINGS without the
setting leave the initial limit in place; a stated value, initial or later,
replaces it as before, and seeded peer settings count as the initial
SETTINGS. The default leaves upstream's behavior unchanged, and servers never
set it. The patch changes `src/client.rs`,
`src/server.rs`, `src/proto/connection.rs`, and
`src/proto/streams/{counts,mod}.rs`. Its regressions in `src/client/tests.rs`
hold a raw peer's SETTINGS back: two requests open and the third waits,
SETTINGS without the setting keep it waiting, and a stated limit of three
opens it; without the option, the same SETTINGS open it. Another seeds
peer settings without the setting, as the ALPS path does, and checks that
the limit holds through a PING round trip until the peer states a limit. A
last regression pins upstream's `initial_stream_id` numbering from 3, which
Phantom relies on.

`stream-limit-cap.patch` adds the client builder option
`max_send_streams_cap`. A `SETTINGS_MAX_CONCURRENT_STREAMS` value the peer
states is lowered to the cap before it becomes the send limit, as Chromium's
`kMaxConcurrentStreamLimit` of 256 lowers it (source links above). Initial
peer SETTINGS that omit the setting, which upstream answers by lifting the
limit to `usize::MAX`, lift it only to the cap. The initial limit is not
capped, and nothing on the wire changes. The default, `usize::MAX`, applies
every stated value unchanged, and servers never set it.
Firefox's `Http2Session` has no such cap: it applies the stated value as is
(`netwerk/protocol/http/Http2Session.cpp:1877-1878` at tag
`FIREFOX_157_0_RELEASE`,
<https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/netwerk/protocol/http/Http2Session.cpp#L1877-L1878>).
The patch changes `src/client.rs`, `src/server.rs`, `src/proto/connection.rs`,
and `src/proto/streams/{counts,mod}.rs`. Its regressions in
`src/client/tests.rs` cap at 2 a peer that states 1,000: two requests open,
the third waits through a PING round trip, and a later stated 1 applies
unchanged. Initial SETTINGS without the setting lift the limit to 2.

## Preface PING

Chromium sends a PING with a request on a session that has read nothing for a
while, to learn early that a pooled connection has died.
`SpdySession::MaybeSendPrefacePing` runs from `CreateHeaders` and from
`CreateDataFrame` for a DATA frame with a non-empty payload. It queues a PING
when `enable_ping_based_connection_checking_` is set (the
`HttpNetworkSessionParams` default), no PING of its own is in flight or
awaiting its status check, and the time since `last_read_time_` exceeds
`connection_at_risk_of_loss_time_`, 10 seconds
(`kSpdyDefaultConnectionAtRiskOfLossSeconds`). `last_read_time_` moves on
every socket read. The payload is `next_ping_id_`, which starts at 1 and
counts up with each PING sent, written by quiche's `SpdyFramer::SerializePing`
as a 64-bit big-endian value.

The PING follows the frame that caused it. `SpdySession::DoWrite` dequeues a
stream's write and only then asks its producer for the frame, so
`CreateHeaders` runs inside the write loop, after the HEADERS write was chosen.
The PING, queued at the highest priority, is the next write. Sources, at
Chromium tag `154.0.8037.58` and the quiche revision it pins,
`80bf9559d3a4`:

- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.h#L111>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.h#L1308-L1321>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L1088>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L1205-L1207>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2060>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2143-L2186>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2446-L2456>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2479-L2499>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_stream.cc#L68-L84>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/http/http_network_session.h#L88>
- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/core/spdy_framer.cc#L505-L515>

A loopback capture of Chrome 154.0.8037.58 on Windows 11, retained as
`fixtures/http2/chrome/154.0.8037.58/windows-11-26200/preface-ping.txt`,
shows the same order. After 11.5 seconds without a read, a `fetch` on the
page's connection sent HEADERS and then a PING with payload
`0000000000000001`. A `fetch` 9 seconds after that PING's ACK sent none. A
`POST` after a further 11.5 seconds sent HEADERS, a PING with payload
`0000000000000002`, and then its DATA frame. The
[validation record](../../docs/explanation/validation.md#http2-preface-ping-evidence)
has the frames.

`preface-ping.patch` adds the client builder option `preface_ping(idle)`. The
client records the time of every frame it reads. When the send path buffers a
request HEADERS frame (one that carries `:method`, so not trailers) or a DATA
frame with a non-empty payload, and the last read is more than `idle` ago and
no earlier preface PING awaits its ACK, a PING becomes due. Every path that
writes a frame calls the preface PING first: the send loop before it pops
another frame, `Streams::poll_complete` before its WINDOW_UPDATE and
RST_STREAM frames, and the connection before its PING and SETTINGS
acknowledgements. The PING is buffered once the codec is ready, which a DATA
payload written after its frame head holds back until the whole frame is out,
so the PING directly follows its request frame. Payloads count up from 1. An
ACK with the in-flight payload clears it and is not passed on to the ordinary
PING handling, which would log it as unsolicited.

One part of Chromium's behavior is not modeled. Chromium also waits for the
status check it schedules 10 seconds after each PING before it sends another;
with `idle` at 10 seconds that wait ends before the idle time can pass again,
because the ACK is itself a read. Without the timeout below, an unanswered
PING leaves the connection open and no further preface PING is sent on it.
The default sends no PING, and servers never set it. The patch adds
`src/proto/streams/preface_ping.rs` and changes `src/client.rs`,
`src/server.rs`, `src/proto/connection.rs`, and
`src/proto/streams/{counts,mod,prioritize,send,streams}.rs`. Its regressions
in `src/client/tests.rs` use a 1 s idle time against a raw peer: no PING after
the first request, PING 1 right after HEADERS once 1.5 s pass without a read,
none right after its ACK, PING 2 after the next idle period, none while PING 1
is unanswered, and PING 1 right after a 4,096-byte DATA frame but none after
an empty END_STREAM DATA frame.

## PING timeout

Chromium closes a session whose PING goes unanswered. `WritePingFrame` calls
`PlanToCheckPingStatus`, which posts `CheckPingStatus` to run after
`hung_interval_`, `kHungIntervalSeconds` or 10 seconds. The check does nothing
once the ACK has arrived. Otherwise it drains the session with
`ERR_HTTP2_PING_FAILED` when nothing has been read since the check was
scheduled or for `hung_interval_`, and else runs again `hung_interval_` after
the last read. Any read therefore restarts the time, and only the ACK stops
it. `last_read_time_` moves on every socket read, not only on a whole frame.

`DoDrainSession` sends `GOAWAY` with last stream ID 0, the error code
`MapNetErrorToGoAwayStatus` gives, `PROTOCOL_ERROR`, and the description
`Failed ping.` as debug data. `StartGoingAway(0, ...)` fails every pending,
active, and created stream with `ERR_HTTP2_PING_FAILED`, without RST_STREAM,
and drops their queued frames. `MakeUnavailable` takes the session out of the
pool first, and once the GOAWAY is written, `RemoveUnavailableSession`
destroys it and `~SpdySession` disconnects the socket. Sources, at Chromium
tag `154.0.8037.58` and the quiche revision it pins:

- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L102>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L547-L564>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L893>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L1360-L1417>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2060>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2082-L2093>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2479-L2538>
- <https://github.com/chromium/chromium/blob/154.0.8037.58/net/spdy/spdy_session.cc#L2701-L2757>
- <https://github.com/google/quiche/blob/80bf9559d3a4c08dde4b85abc46d190a88ffef64/quiche/http2/core/spdy_framer.cc#L517-L541>

`ping-timeout.patch` adds the client builder option
`preface_ping_timeout(timeout, timer)` and the public `client::PingTimer`,
which pairs a clock reading with a sleep on that same clock. It applies only
to the preface PING, and only the timer measures it; the idle time keeps the
system clock. The timer's time is recorded when the PING is queued and on
every frame read. The deadline is the later of the two plus `timeout`, which
is `CheckPingStatus`'s rule: when the connection is polled, the PING fails if
the timer's time has reached the deadline, and otherwise the connection
sleeps until it. A sleep that ends early, including after a read moved the
deadline, only starts another for the time that remains. A new sleep that
ends at once before the deadline makes the connection wake itself and
return rather than loop, so a timer whose sleeps end immediately cannot hold
the connection. Reads are counted per frame, not per socket read.

When the PING fails, the connection sends
`GOAWAY(0, PROTOCOL_ERROR, "Failed ping.")`, fails every stream with that
library error, and closes, and later requests fail with it too.
`http2::Error::is_ping_timeout` identifies it. The connection checks the
timeout only when it can read no further frame, so a frame already received
counts as a read. It does not check, or start a sleep, while writing is
blocked, because the connection then reads nothing either; a peer that stops
reading is not treated as one that stopped answering. The connection future
still ends with the error without debug data, as it does for every library
GOAWAY.

The patch changes `src/client.rs`, `src/error.rs`, `src/server.rs`,
`src/proto/{connection,error,mod}.rs`, and
`src/proto/streams/{counts,mod,preface_ping,prioritize,send,streams}.rs`.
Its regressions in `src/client/tests.rs` use a 1 s idle time and a Tokio
sleep: a PING unanswered for 2 s brings that GOAWAY and the end of the byte
stream between 1 s and 4 s after the peer reads the PING, and the open
request, a later request, and the connection report the error; a WINDOW_UPDATE
2 s into a 4 s timeout delays the GOAWAY to between 5 s and 7 s, around the
6 s the rule gives; an
acknowledged PING leaves the connection working 2 s past a 1 s timeout; and a
peer that reads nothing for 3 s while a 60,000-byte body fills the pipe, then
drains it and sends the ACK, sees no GOAWAY under a 1 s timeout. Unit tests in
`src/proto/streams/preface_ping.rs` drive the state with a fake clock whose
sleeps end at once or never: the failure follows the timer's clock, not the
system clock, a read moves the deadline to a timeout after it, sleeps that
end at once neither spin nor fail the PING early, and the ACK disarms the
timeout.

## Idle PING

Firefox sends a PING on an HTTP/2 connection that has read nothing for a
while, whether or not streams are open, and closes the connection when it goes
unanswered. The connection manager's one-second tick runs
`Http2Session::ReadTimeoutTick`. Once `network.http.http2.ping-threshold`, 58
seconds, has passed since `mLastReadEpoch`, the tick sends a PING with an
all-zero payload and records the time in `mPingSentEpoch`. Any read before the
threshold passes again clears `mPingSentEpoch`. Otherwise, once
`network.http.http2.ping-timeout`, 8 seconds, has passed since the PING, the
tick closes the session with `NS_ERROR_NET_TIMEOUT`, and `Http2Session::Close`
sends `GOAWAY` with `INTERNAL_ERROR`, last stream ID 0 (`mOutgoingGoAwayID`,
which nothing changes), and no debug data. Sources, at tag `FIREFOX_157_0_RELEASE`:

- <https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/netwerk/protocol/http/Http2Session.cpp#L436-L503>
- <https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/netwerk/protocol/http/Http2Session.cpp#L977-L995>
- <https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/netwerk/protocol/http/Http2Session.cpp#L1033-L1051>
- <https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/netwerk/protocol/http/Http2Session.cpp#L3597-L3610>
- <https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/modules/libpref/init/StaticPrefList.yaml#L16497-L16505>

`idle-ping.patch` adds the client builder option
`idle_ping(after, timeout, timer)`, timed by `client::PingTimer`. The client
records the timer's time of every frame it reads. Once `after` has passed
since the last read and no idle PING is outstanding, it buffers a PING with a
zero payload after any pending PING acknowledgement. Any frame read clears the
outstanding PING, and a zero-payload ACK while one is outstanding is consumed
rather than passed to the ordinary PING handling. With a `timeout`, a PING that
goes `timeout` with nothing read closes the connection with
`GOAWAY(0, INTERNAL_ERROR)`, fails every stream with that library error, and
later requests fail with it too. `http2::Error::is_ping_timeout` identifies
it as well as the preface PING's failure; nothing else in the crate closes a
connection with a library `INTERNAL_ERROR`.

Four differences from Firefox remain. The PING goes out at `after`, not on
the next one-second tick, so a capture shows Firefox about two seconds later.
A read is a whole frame that reaches the connection, where Firefox counts any
bytes read: a frame of an unknown type the codec drops, a CONTINUATION before
its header block ends, and a large frame still arriving do not count.
As for the preface PING timeout, neither the PING nor its timeout is checked
while writing is blocked, because the connection then reads nothing either;
Firefox keeps reading while its writes wait. Firefox also restores a
threshold changed for a network change and sends a PING of its own on one,
which is not modeled.

The default sends no idle PING, and servers never set it. The patch adds
`src/proto/idle_ping.rs` and changes `src/client.rs`, `src/error.rs`,
`src/server.rs`, and `src/proto/{connection,mod}.rs`. Unit tests in
`src/proto/idle_ping.rs` drive the state with a fake clock: the PING is due at
the idle time and a read moves it back, only one is outstanding, the timeout
fails it and any read before then keeps the connection, there is no failure
without a timeout, an ACK with another payload is not consumed, and sleeps
that end at once do not spin. Its regressions in `src/client/tests.rs` use a
1 s idle time and a Tokio sleep against a raw peer: a zero PING goes out with
no stream open and again 1 s after its ACK; a PING unanswered for 2 s brings
`GOAWAY(0, INTERNAL_ERROR)` with no debug data and the end of the byte stream
between 1 s and 4 s after the peer reads it, and the open request, a later
request, and the connection report the error; and a peer that reads nothing
for 3 s while a 60,000-byte body fills the pipe sees no GOAWAY under a 1 s
timeout.

## Idle PING during client retirement

`idle-ping-retirement.patch` stops polling the idle PING timer after the final
stream and sender references are gone. The open connection still flushes
queued resets before the client starts its one-shot idle close. A retained
sender with no open streams continues to send idle PINGs.

The patch changes `src/proto/connection.rs` and adds two manual-clock controls
in `src/client/tests.rs`. They check that a due PING cannot precede the final
`NO_ERROR` GOAWAY after the last sender is dropped, and that an idle connection
with a retained sender still probes its peer. Existing reset, blocked-write,
PING timeout and connection-close controls keep their assertions.

## Reset after connection closure

`late-reset-expiration.patch` keeps explicit resets idempotent after a stream
has already failed. The send path previously skipped another reset but still
put a stream with an I/O failure back in the reset-expiration queue. After the
connection driver finished, that queue could no longer be cleared. Dropping
the final sender then retained the stream and failed the `unstable` store
cleanup assertion.

The patch returns before duplicate reset accounting and queue insertion in
`src/proto/streams/streams.rs`. It preserves the original stream failure and
leaves resets of active streams unchanged. The package regression in
`src/client/tests.rs` drives a non-final POST through an actual connection,
joins the client and server drivers after closure, then sends CANCEL and
requires the original I/O error. The existing reset-before-close regression
continues to check that a live peer receives CANCEL.

`completed-eof-reset.patch` records when connection EOF clears the stream
queues. A completed stream keeps its `END_STREAM` state through teardown.
Skipping reset insertion after EOF lets the existing stream transition release
the completed stream once its final handles drop. Buffered response data and
existing error causes remain available. The adjacent regression joins the driver
before cancelling headers-only and final-DATA responses, then checks stream
release. The graceful GOAWAY regression requires `RST_STREAM(CANCEL)` for an
accepted stream with an unfinished response and for one with a completed
response and final request DATA still blocked by flow control.

## Default-feature compilation

`default-feature-compilation.patch` limits peer-settings seed and custom
initial-stream-ID tests to `unstable`, matching their builder methods. Their
operation bodies and assertions remain unchanged. Ordinary client tests keep
their existing feature availability.

The handshake needs a mutable connection only when it applies a peer-settings
seed. The patch also limits four frame and settings members to `unstable`:
their public exposure or sole internal caller already requires that feature.
It preserves the default receive and send paths.

Check both feature selections when changing these guards:

```sh
cargo check --manifest-path vendor/http2/Cargo.toml --all-targets --locked
cargo test --manifest-path vendor/http2/Cargo.toml --locked --lib -- --skip hpack::test::fixture
```

## Opening request receive window

`initial-stream-window.patch` adds the optional client builder policy
`initial_stream_window_target`. Its default is `None`. A configured target
raises each locally initiated request stream from its advertised initial
receive window with one WINDOW_UPDATE. It follows the complete opening
HEADERS/CONTINUATION block and precedes DATA or another stream's frames.
Trailers and remotely initiated push streams receive no opening update.
If a preface PING is owed, the existing immediate-PING contract takes
precedence: HEADERS/CONTINUATION, PING, WINDOW_UPDATE, then DATA.

The policy is value-driven; it does not inspect a browser identity. A target
below the advertised initial stream window or above 2^31 - 1 returns an
invalid-input I/O error from the handshake before writing the preface.
An equal target emits no update. Clearing the policy with `None` restores
the original behavior. Subsequent local SETTINGS still adjust active
windows; the one-time increment is calculated against the stream's baseline
when its opening HEADERS are scheduled and is omitted if that baseline
already reaches the target.

The opening update uses a scheduler fence, rather than the receive-side
replenishment queue, which may run before request HEADERS. Receive credit is
committed to both accounting counters when the codec accepts the update.
The local request tracks the initial SETTINGS baseline already applied:
its peer processes those SETTINGS before its HEADERS, so their later ACK
must not grant the baseline twice. Remotely initiated streams keep the
upstream ACK-based baseline. A queued or write-blocked stream does not get
opening credit early; cancellation or response completion suppresses an outstanding
opening update.

Firefox's ordinary request path appends the opening update after generating
HEADERS and before transmitting the buffer. Its defaults are a 131072-byte
initial window and a 12582912-byte pull target, yielding an increment of
12451840. The reviewed source is pinned at
[`Http2StreamBase.cpp:540-584`](https://github.com/mozilla-firefox/firefox/blob/64cfaf34e56f4c82eea77d032ec592c083b5b161/netwerk/protocol/http/Http2StreamBase.cpp#L540-L584)
and [the preference definitions](https://github.com/mozilla-firefox/firefox/blob/64cfaf34e56f4c82eea77d032ec592c083b5b161/modules/libpref/init/StaticPrefList.yaml#L16708-L16716).
This backend policy covers the opening update only. It does not reproduce
Firefox's continuing DATA acknowledgment thresholds or transaction-specific
receive-window overrides. Profile selection and transport translation belong
to Phantom's dependent crates.

The `client::tests::initial_stream_window` controls exercise repeated GETs,
POST DATA and trailers, split header blocks and tiny write pipes, custom
preface-PING composition, default/cleared/equal targets, recoverable invalid
configuration, zero and maximum bounds before initial SETTINGS ACK, actual
receive-credit exhaustion without release before and after initial SETTINGS
ACK (with a processed-PING barrier), and without double ACK credit,
a response larger than 131072 bytes followed by capacity release, and
concurrency admission with queued cancellation. The tests retain the existing
HEADERS-before-RST cancellation behavior while asserting no boost for the
cancelled stream. These are local wire controls, not browser or remote-server
acceptance evidence.

A separate later-SETTINGS control calls the real
`Connection::set_initial_window_size` after the initial ACK, keeps an existing
boosted stream with unreleased DATA, and processes the later ACK through a
PING barrier. Changes below and above the opening target check the old
stream's single baseline adjustment, the next stream's changed increment
(or no boost), and exact credit exhaustion followed by FLOW_CONTROL_ERROR.
Extended CONNECT still requires the root-owned profile translation and
real-peer coverage; this backend packet does not establish that integration.

## Full-table insertion limit

`full-table-indexing.patch` adds `IndexingLimit::FullTable`. A field whose
RFC 7541 entry size exceeds the current table capacity is sent without
indexing and leaves existing entries available. Fields that fit may enter.
The other insertion limits retain their behavior. Encoder controls cover
3,073/4,096/4,097-byte entries, marker reuse, zero capacity and table changes.
This choice reproduces the pinned httpcloak v1.7.3 peer's observed boundary
behavior; profile selection belongs to the dependent crates.

## Queued priority suppression

`queued-priority-suppression.patch` checks the peer's
SETTINGS_NO_RFC7540_PRIORITIES when selecting queued frames for the codec.
A received value of 1 discards unsent PRIORITY frames and removes the priority
fields from unsent HEADERS. END_STREAM and header-block fragmentation remain
unchanged. Frames already accepted by the codec are not retracted.

The adjacent test patch queues requests before the first peer SETTINGS is read.
It covers connection defaults, request overrides, the initial priority tree,
fragmented headers, zero/absent settings and already-emitted priority fields.

## Live weight-band dependencies

`live-weight-bands.patch` adds `HeadersFrameOverrides::weight_band`. It selects
an initial HEADERS parent when the codec is ready: the newest live stream in
the same weight band, otherwise the newest in the nearest higher band, otherwise
stream 0. Weights use the same encoded 0..=255 values as `StreamDependency`.
Fixed overrides keep their exact values and do not enter the bands.

The session owns these records and removes them on reset or flushed close.
Half-closed streams remain candidates. Pending cancellation keeps the legal
HEADERS-before-RST sequence without registering a parent. Peer priority
suppression, END_STREAM, fragmentation and trailers keep their existing rules.
This does not reorder activation, delay stream IDs or send later reprioritization.

## Frame writes

`frame-writes.patch`, `joined-stream-window-update.patch` and
`continuous-data-writes.patch` add four client builder options. All are off
by default, and the default writes are the upstream ones.

`Builder::frame_writes(true)` buffers the client preface instead of writing
it first. The preface, the initial SETTINGS frame and the WINDOW_UPDATE frames
that precede the first other frame then leave in one write. The handshake
sends that write before it returns, as the default handshake sends the
preface, so the peer's SETTINGS are not held back until the first request.
The connection is built in a plain function and waits on the heap during the
write, which keeps the handshake future as small as the default one. Every later frame
leaves in a write of its own, head and payload together; a DATA payload is
copied into the write buffer instead of following its head in a second write.
The buffer takes one frame when it is empty and more while they fit without
growing it. A TLS transport puts a write of at most 16,384 bytes in one
record, so these writes are the records an observer sees.

`Builder::max_send_data_frame_size(n)` bounds the payload of a DATA frame the
client sends. The peer's SETTINGS_MAX_FRAME_SIZE still applies.

Chromium writes this way: `SpdySession` hands its socket one frame at a time
after an opening that holds the preface, SETTINGS and WINDOW_UPDATE, and
`kMaxSpdyFrameChunkSize` in `net/spdy/spdy_session.cc` is 16 KiB less the
nine-byte frame head. A loopback TLS peer that logged every record of headed
Chrome 159.0.8154.113 on macOS arm64 read 70 bytes of opening, then one frame
per record, with a 100,000-byte upload in six DATA frames of 16,375 bytes and
one of 1,750. `client::tests::frame_writes` checks the same boundaries against
a transport that records each write.

`joined-stream-window-update.patch` adds
`Builder::join_stream_window_update(true)`, which refines `frame_writes` and
does nothing without it. It is off by default. The WINDOW_UPDATE that
`initial_stream_window_target` sends after a request's HEADERS frame then
shares that frame's write instead of leaving in a write of its own. The frame
writer recognizes it as a WINDOW_UPDATE for the stream whose complete HEADERS
frame is the last frame buffered, and does not flush that HEADERS frame to
make room while the update may still follow. It is a separate patch because
`frame-writes.patch` is the write model measured for Chromium, and this is a
second, opt-in model on top of it.

Firefox writes this way. A stream builds its HEADERS frame and the
WINDOW_UPDATE for its own receive window in one buffer and passes the buffer
on in one piece
([`Http2StreamBase.cpp:540-584`](https://github.com/mozilla-firefox/firefox/blob/64cfaf34e56f4c82eea77d032ec592c083b5b161/netwerk/protocol/http/Http2StreamBase.cpp#L540-L584)),
and `TransmitFrame` in the same file adds a DATA payload to its buffered
frame head "to form a single TLS Application Data Record". A DATA payload is
the smallest of the body bytes available, the `network.http.http2.chunk-size`
preference (16,000 by default), `Http2Session::kMaxFrameData` (16,384) and
the two send windows. A loopback TLS peer that logged every record of headed
Firefox 161.0.1 on macOS arm64 read 70 bytes of opening, the SETTINGS
acknowledgment alone, each request as one record holding HEADERS and the
WINDOW_UPDATE for its stream, and each DATA frame as one record of at most
16,000 payload bytes
(`fixtures/http2/firefox/161.0.1/macos-15.5-arm64/write-records.txt`).

This option does not reproduce the rest of what Firefox does:

- Firefox ends a DATA frame where the body bytes it has read so far end. The
  capture's 100,000-byte upload left as frames of 1,489, 16,000, 14,720,
  1,296, 16,000, 15,472, 544, 16,000, 16,000, 16, 208 and 2,255 bytes in all
  three runs. Those sizes come from how the page's body reached the socket
  thread, not from a framing rule, so the fork sends full frames of the
  configured limit and a remainder.
- A header block that needs CONTINUATION frames leaves each of its frames in
  a write of its own, and the WINDOW_UPDATE in another. Firefox builds the
  whole block and the update in one buffer. No capture covers this case.
- A preface PING between HEADERS and the WINDOW_UPDATE keeps all three frames
  in separate writes.

`client::tests::frame_writes` checks the joined write for one request, for 24
requests queued together that overflow the write buffer, for a request with
no WINDOW_UPDATE, and that `frame_writes` alone keeps the update in a write
of its own.

`continuous-data-writes.patch` adds `Builder::continuous_data_writes(true)`,
which also refines `frame_writes` and does nothing without it. It is off by
default. A DATA frame that follows another DATA frame then continues that
frame's write instead of starting one, and no write is longer than 16,384
bytes, the most plaintext one TLS record holds. A run of DATA frames
therefore leaves as full writes that end inside a frame, with the rest of
the run in a last, shorter write. Every other frame is still a write of its
own.

The write buffer holds about four frames, so a long run empties it part way.
`FramedWrite::poll_ready` empties it to make room, and then keeps the bytes
at the end of a run that do not fill a write. It moves them to the front of
the buffer, and the next DATA frame continues them. `FramedWrite::flush`,
which the connection calls when no further frame is ready, writes
everything. A short write therefore appears only where the run stops: at
the end of the body, when a flow-control window is spent, or when a body
has no more bytes yet. The kept bytes are written at once when the buffer
would have no room for a frame with them in it, which happens only when the
peer allows frames larger than the buffer.

Safari writes this way. A loopback TLS peer that logged every record of
Safari 18.5 on macOS 15.5 arm64, driven through `safaridriver`, read the
SETTINGS acknowledgment alone, each HEADERS frame after the first alone, and
a 100,000-byte upload as six DATA frames of 16,374 bytes and one of 1,756 in
six records of 16,384 bytes and one of 1,759
(`fixtures/http2/safari/18.5/macos-15.5-arm64/write-records.txt`). The DATA
records were the same in all 28 runs made.

This option does not reproduce the rest of what Safari does:

- In 19 of those 28 runs Safari's first record held the preface, SETTINGS,
  WINDOW_UPDATE and the first request's HEADERS frame. In the other 9 it
  held the first three, and the HEADERS frame followed the SETTINGS
  acknowledgment in a record of its own. Which one Safari wrote varied from
  run to run on one host. The fork always writes the second: `frame_writes`
  sends the opening during the handshake, before a request exists. A first
  request that is ready before the peer's SETTINGS arrive is then written
  ahead of the acknowledgment, where Safari wrote the acknowledgment first.
- The capture's body was ready before the upload began and no window
  interrupted it. Where Safari ends a write when a body arrives in pieces or
  a window is spent was not measured.
- A run holds consecutive DATA frames of any streams. No capture covers two
  uploads at once.

`client::tests::frame_writes` checks the full writes for a 100,000-byte
upload, that a WINDOW_UPDATE between HEADERS and DATA stays a write of its
own, the short write when the peer's window is spent, and that the option
does nothing without `frame_writes`.

## Refreshing the vendor copy

Phantom resolves this directory as `phantom-http2`, so `cargo fetch` never
downloads the upstream registry source. Download the exact crates.io archive
directly.

1. Choose the reviewed version and its checksum from the crates.io index. For
   the currently vendored release, create an isolated staging directory and
   verify the archive with the platform's standard SHA-256 command:

   ```sh
   http2_version=0.5.20
   expected_checksum=92d3114be2f413b2e491e686b93a28cda30c355cffc8d091a57f8be4b1342896
   refresh_dir=$(mktemp -d "${TMPDIR:-/tmp}/phantom-http2.XXXXXX")
   archive="$refresh_dir/http2-$http2_version.crate"

   curl --fail --location \
     --output "$archive" \
     "https://static.crates.io/crates/http2/http2-$http2_version.crate"

   if command -v shasum >/dev/null 2>&1; then
     actual_checksum=$(shasum -a 256 "$archive" | awk '{print $1}')
   else
     actual_checksum=$(sha256sum "$archive" | awk '{print $1}')
   fi
   test "$actual_checksum" = "$expected_checksum"

   tar -xzf "$archive" -C "$refresh_dir"
   candidate="$refresh_dir/http2-$http2_version"
   ```

   `shasum` covers macOS and `sha256sum` covers typical Linux environments.
   Stop if neither command exists or if the checksum comparison fails.

2. Check and apply the canonical patch series in order:

   ```sh
   while IFS= read -r patch; do
     if [ "$patch" = ordered-headers.patch ]; then
       git -C "$candidate" apply --check --unidiff-zero \
         "$PWD/vendor/http2/patches/$patch"
       git -C "$candidate" apply --unidiff-zero \
         "$PWD/vendor/http2/patches/$patch"
     else
       git -C "$candidate" apply --check \
         "$PWD/vendor/http2/patches/$patch"
       git -C "$candidate" apply \
         "$PWD/vendor/http2/patches/$patch"
     fi
   done < "$PWD/vendor/http2/patches/series"
   ```

   A failed dry application is expected evidence that the upstream source
   changed around the patch. Review and regenerate the patch; do not apply it
   with rejected hunks or fuzz.

3. Copy the patched candidate to `vendor/http2.next`, and update the version
   and checksum in this file. Keep the current directory as a rollback copy
   while testing:

   ```sh
   test ! -e vendor/http2.next
   cp -R "$candidate" vendor/http2.next
   cp vendor/http2/PHANTOM.md vendor/http2.next/PHANTOM.md
   mkdir -p vendor/http2.next/patches
   cp vendor/http2/patches/series vendor/http2/patches/*.patch \
     vendor/http2.next/patches/
   mv vendor/http2 "$refresh_dir/http2.previous"
   mv vendor/http2.next vendor/http2
   ```

4. Update the exact `phantom-http2` pins in the root `Cargo.toml` and in
   `vendor/wreq-proto`'s identity patch, refresh the lockfiles, prove the
   selected source, and run the required checks:

   ```sh
   cargo metadata --format-version 1 >/dev/null
   cargo tree -i phantom-http2 --locked
   ```

   `cargo tree` must show `phantom-http2 v$http2_version-phantom.N` at
   `vendor/http2`, below `phantom-wreq-proto`. Confirm that the `Cargo.lock`
   diff updates the fork's version and dependent package references without
   unrelated changes. If any check fails, move the failed
   `vendor/http2` directory aside, move `$refresh_dir/http2.previous` back to
   `vendor/http2`, and restore the reviewed lockfile change before retrying.

## Required checks

```sh
scripts/ci/check-vendor.sh http2
cargo fmt --manifest-path vendor/http2/Cargo.toml --package phantom-http2 --check
cargo check --manifest-path vendor/http2/Cargo.toml --all-targets --all-features --locked
cargo test --manifest-path vendor/http2/Cargo.toml --all-features client::tests
cargo test --manifest-path vendor/http2/Cargo.toml --all-features --lib -- --skip hpack::test::fixture
cargo tree -i phantom-http2 --locked
cargo +1.88.0 check --workspace --all-targets --locked
```

The published crate excludes `fixtures/**`, although its generated fixture test
functions remain in `src/hpack/test`. Running the unfiltered library suite from
the crates.io source therefore reports those missing files as failures. The
second test command above runs every packaged non-fixture unit test.
