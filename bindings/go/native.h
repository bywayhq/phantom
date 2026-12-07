#include <stddef.h>
#include <stdint.h>
/* Buffers remain caller owned for the entire call and must not overlap.
 * dispatch output requires 256 KiB. No function retains borrowed pointers.
 */
size_t phantom_go_dispatch(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t);
/* Private ABI 2 typed layout is mirrored by internal/native/abi.go and
 * native/src/ffi/hot.rs.
 * Request nested spans are borrowed only until request returns. Completion
 * fields and hops use offsets into the caller-owned byte arena. wait_event is
 * called by one completion pump and requires a 256 KiB arena and 64 KiB body,
 * 256 KiB / sizeof(field) fields, and 256 KiB / sizeof(hop) hops.
 * A successful call returns 1; semantic errors are carried by the typed reply.
 * Request flag bits 5..8 select context: 0 inherit, 1 raw, 2 navigation,
 * 3 fetch, 4 fetchNoStore, 5 fetchUpload, 6 script, 7 stylesheet, 8 image,
 * 9 font. Other codes and flag bits are invalid. This extends ABI 2 flags
 * without changing its layout; older payloads reject nonzero context flags.
 */
struct phantom_go_request;
struct phantom_go_reply;
struct phantom_go_event;
struct phantom_go_field;
struct phantom_go_hop;
uint64_t phantom_go_request(const struct phantom_go_request *, const uint8_t *, size_t, struct phantom_go_reply *);
uint64_t phantom_go_operation(uint64_t, uint64_t, uint64_t, const uint8_t *, size_t, struct phantom_go_reply *);
uint64_t phantom_go_wait_event(struct phantom_go_event *, struct phantom_go_field *, size_t, struct phantom_go_hop *, size_t, uint8_t *, size_t, uint8_t *, size_t);
/* Optional request-options ABI 1. Protocol codes are 0 inherit, 1 h1,
 * 2 h2, 3 h3, 4 negotiated. Route codes are 0 inherit, 1 direct, 2 proxy,
 * and 3/4/5 CONNECT-UDP with outer H3/H2/H1 respectively.
 * Flags are 1 proxy credentials, 2 SSE, 4 redirect callback, 8 HTTPS proxy H2,
 * 16 Digest credentials, 32 legacy Digest MD5 opt-in, 64 CONNECT headers,
 * 128 speculative CONNECT TLS, and 256 HTTPS proxy client certificate.
 * The proxy span holds a URI for route 2 or a URI template for routes 3/4/5,
 * except when flag 64 or 256 selects a proxy route envelope on route 2.
 * Credentials require a proxy route and flag 1. Flag 8 requires route 2.
 * Header hooks (up to 256),
 * logical hook phase bits (1/2/4), SSE limits and redirects use the existing
 * callback and completion contracts. SSE limits must be zero without flag 2.
 * All input is call-scoped; proxy spans share the request's 64 KiB text bound.
 * On 64-bit targets, the options descriptor is 104 bytes with alignment 8.
 */
struct phantom_go_request_option_span { const uint8_t *pointer; size_t length; };
struct phantom_go_request_options {
    uint64_t protocol, route, flags, header_hooks, hook_phases, sse_line, sse_event;
    struct phantom_go_request_option_span proxy, username, password;
};
uint64_t phantom_go_request_options_version(void);
uint64_t phantom_go_request_with_options(const struct phantom_go_request *, const uint8_t *, size_t, const struct phantom_go_request_options *, struct phantom_go_reply *);
/* Optional HTTPS proxy protocol ABI 1. Query this capability before using
 * the H2 flags or the proxy_protocol "h2" field in Config or checkpoint
 * receiving-route JSON. H2 requires an explicitly selected https:// proxy.
 * Existing descriptors, symbols and capability versions are unchanged.
 */
uint64_t phantom_go_proxy_protocol_version(void);
/* Optional CONNECT-UDP ABI 1. Query this capability before using the above
 * CONNECT-UDP route codes or the extension flags below.  Where a transport
 * code occupies two bits, 0 means ordinary routing, and 1/2/3 mean CONNECT-UDP
 * with outer H3/H2/H1. The proxy span holds an HTTPS URI template. Credentials
 * use each descriptor's existing Basic credential bit and username/password
 * spans. Combining CONNECT-UDP with the ordinary HTTPS proxy H2 bit is invalid.
 * For Config and checkpoint receiving-route JSON, supply optional connect_udp
 * with template, transport ("h1", "h2", "h3" or omitted/empty for H3), and
 * credentials. It is mutually exclusive with proxy, proxy_protocol,
 * proxy_credentials, proxy_digest_credentials, connect_headers,
 * proxy_client_certificate, and nonempty connect_strategy. Existing
 * descriptor layouts and versions are unchanged.
 */
uint64_t phantom_go_connect_udp_version(void);
/* Optional Digest proxy ABI 1. Query this capability before using the Digest
 * flags or the proxy_digest_credentials object in Config or checkpoint
 * receiving-route JSON. The object has username, password and an optional
 * allow_legacy_md5 (default false). Digest requires explicit http:// or
 * https:// proxy routing and excludes Basic credentials and CONNECT-UDP.
 * The descriptor credential bit must accompany Digest. The legacy MD5 bit
 * requires Digest. Existing username and password spans, bounds, layouts
 * and versions are unchanged. */
uint64_t phantom_go_proxy_digest_version(void);
/* Optional CONNECT header ABI 1. Query this capability before using templates.
 * Cold Config and checkpoint receiving-route JSON accept an optional
 * connect_headers list for an explicit HTTP(S) proxy.
 * Hot descriptors put {"proxy": "<uri>", "connect_headers": [...]} in the
 * existing proxy span when the CONNECT headers flag is set. The full span
 * shares the existing 64 KiB input bound. Layouts and versions are unchanged.
 * Lists have at most 100 ordered rows with kind, name, optional value (standard
 * base64), and optional sensitive boolean. Kind 1 holds literal bytes, kind 2
 * denotes the single Host authority slot, and kind 3 denotes a generated
 * Proxy-Authorization slot present exactly once when Basic or Digest is set.
 * Slots carry no literal value or sensitivity. CONNECT-UDP is incompatible.
 */
uint64_t phantom_go_connect_headers_version(void);
/* Optional CONNECT strategy ABI 1. Query this capability before selecting
 * speculative TLS. Cold Config and checkpoint receiving-route JSON accept
 * connect_strategy "speculative_tls". Omitted or empty uses sequential
 * CONNECT. Speculative TLS requires an explicit HTTP(S) proxy with HTTP/1.1
 * transport and applies to HTTPS and WSS tunnels. It sends configured Basic
 * credentials on the first CONNECT without challenge retry. CONNECT headers
 * are supported. Digest and CONNECT-UDP are incompatible.
 * Descriptors retain their layouts, versions, spans, and text bounds.
 */
uint64_t phantom_go_connect_strategy_version(void);
/* Optional HTTPS proxy client certificate ABI 1. Query this capability before
 * using a proxy client certificate. Cold Config and checkpoint receiving-route
 * JSON accept a numeric proxy_client_certificate from the existing client
 * certificate registry. The handle selects the outer TLS identity of an
 * explicit ordinary https:// proxy. With the hot certificate or CONNECT header
 * flag set, the proxy span holds a JSON object with proxy and each flagged
 * field (proxy_client_certificate and/or connect_headers). Fields must match
 * the flags exactly. The full envelope shares the existing text bound.
 * Layouts and capability versions for the underlying descriptors are unchanged.
 */
uint64_t phantom_go_proxy_client_certificate_version(void);
/* Optional environment proxy ABI 1. Config accepts proxy_from_environment.
 * When true, new_client takes a caller snapshot in the dispatch body as
 * NUL-separated name=value entries. An empty body is an empty snapshot.
 * Omitted or false ignores the environment. Explicit routes take precedence.
 */
uint64_t phantom_go_environment_proxy_version(void);
/* Synchronous profile authoring: command <=64 KiB, raw input/output <=16 MiB,
 * metadata >=256 KiB. A zero output capacity probes the exact export length.
 * No pointers are retained; no HTTP operation or body handle is allocated.
 */
size_t phantom_go_profile(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t, uint8_t *, size_t);
/* Synchronous encrypted checkpoints: command <=64 KiB, key exactly 32 bytes
 * for export/restore (empty for copy), ciphertext input/output <=32 MiB,
 * metadata >=256 KiB. Export prepares one bounded operation; copy consumes it.
 * cancel releases a prepared export. No buffers/pointers survive the call.
 */
size_t phantom_go_session(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t, uint8_t *, size_t);
/* Optional SSE ABI 1, negotiated before any request. ABI 2 layouts and its
 * completion kinds are unchanged. sse_request borrows the ordinary descriptor
 * and body for this call only, with explicit line/event limits (<=1/8 MiB).
 * sse_next completes through the ordinary pump. Its result remains owned by
 * that operation until ack/cancel. sse_result probes exact lengths at capacity
 * zero, then copies UTF-8 data/type/committed-ID bytes to disjoint caller output.
 * It retains no foreign pointer and supports events above the pump's buffers.
 */
struct phantom_go_sse_event;
uint64_t phantom_go_sse_version(void);
uint64_t phantom_go_sse_request(const struct phantom_go_request *, const uint8_t *, size_t, uint64_t, uint64_t, struct phantom_go_reply *);
uint64_t phantom_go_sse_next(uint64_t, struct phantom_go_reply *);
uint64_t phantom_go_sse_result(uint64_t, struct phantom_go_sse_event *, uint8_t *, size_t);
/* Optional WebSocket ABI 1. Negotiate before opening; HTTP/SSE layouts stay
 * unchanged. Opening fields and write bytes are copied before async admission.
 * Read/write operations use the completion pump. websocket_result probes the
 * exact payload length at capacity zero, then copies operation-owned bytes.
 * Ack/cancel releases the result. No foreign pointer survives a call.
 */
struct phantom_go_websocket_opening;
struct phantom_go_websocket_message;
uint64_t phantom_go_websocket_version(void);
uint64_t phantom_go_websocket_open(const struct phantom_go_websocket_opening *, struct phantom_go_reply *);
uint64_t phantom_go_websocket_operation(uint64_t, uint64_t, uint64_t, uint64_t, const uint8_t *, size_t, struct phantom_go_reply *);
uint64_t phantom_go_websocket_result(uint64_t, struct phantom_go_websocket_message *, uint8_t *, size_t);
/* Optional WebSocket route ABI 1. The original opening layout stays unchanged.
 * The separate route descriptor borrows proxy and credentials during the call;
 * all bytes are bounded and copied before opening admission. Its credentials
 * word uses flag 1 for credentials, flag 2 for HTTPS proxy H2, and bits
 * 2 and 3 (zero-based) for the CONNECT-UDP transport code, flag 16 for Digest,
 * flag 32 for legacy Digest MD5 opt-in, flag 64 for CONNECT headers, and
 * flag 128 for speculative CONNECT TLS, and flag 256 for an HTTPS proxy
 * client certificate. */
struct phantom_go_websocket_route;
uint64_t phantom_go_websocket_route_version(void);
uint64_t phantom_go_websocket_open_with_route(const struct phantom_go_websocket_opening *, const struct phantom_go_websocket_route *, struct phantom_go_reply *);
/* Optional reconnecting EventSource ABI 1. Open copies all bounded options
 * synchronously. next/close/cancel-next use separate scalar verbs 1/2/3.
 * cancel-next preserves completion until the Rust read lease is restored;
 * callers wait for it before starting another next. result reuses SSE payload
 * lengths and carries effective retry/reconnect/closed state. Probe at zero
 * capacity, copy before ack. The opening flags use flag 64 for HTTPS proxy H2,
 * bits 7 and 8 (zero-based) for the CONNECT-UDP transport code, flag 512 for
 * Digest, flag 1024 for legacy Digest MD5 opt-in, flag 2048 for CONNECT
 * headers, flag 4096 for speculative CONNECT TLS, and flag 8192 for an HTTPS
 * proxy client certificate. Each requires the explicit route flag 16.
 * No foreign pointer survives any call.
 */
struct phantom_go_event_source_opening;
struct phantom_go_event_source_result;
uint64_t phantom_go_event_source_version(void);
uint64_t phantom_go_event_source_open(const struct phantom_go_event_source_opening *, struct phantom_go_reply *);
uint64_t phantom_go_event_source_operation(uint64_t, uint64_t, struct phantom_go_reply *);
uint64_t phantom_go_event_source_result(uint64_t, struct phantom_go_event_source_result *, uint8_t *, size_t);
/* Optional EventSource header-hook ABI 1; requires complete EventSource and
 * header-hook capabilities before opening. Open borrows the unchanged opening
 * descriptor and returns separate operation/owner handles plus the Error record.
 * Owner verbs 1/2/3 wait for one callback/close/release. Wait operations reuse
 * completion kind 6 and its single-use reply/custody contract; they do not read
 * or prefetch events. A dropped GET cancels only its invocation. Source close
 * waits for actual host handback, and failure returns the matching callback
 * operation until the EventSource result is acknowledged. No pointer is retained.
 */
struct phantom_go_event_source_hooks_reply;
uint64_t phantom_go_event_source_hooks_version(void);
uint64_t phantom_go_event_source_hooks_open(const struct phantom_go_event_source_opening *, uint64_t, struct phantom_go_event_source_hooks_reply *);
uint64_t phantom_go_event_source_hooks_operation(uint64_t, uint64_t, struct phantom_go_reply *);
uint64_t phantom_go_event_source_hooks_failure(uint64_t, uint64_t *, struct phantom_go_reply *);
uint64_t phantom_go_event_source_hooks_active(uint64_t, uint64_t, struct phantom_go_reply *);
/* Optional header-hook ABI 1, ordinary HTTP requests only. Negotiate all five
 * symbols before admission. request borrows the unchanged request/body layout
 * and registers 1..256 ordered hooks. Completion kind 6 is intermediate: its
 * part is a single-use ticket, not terminal delivery. copy uses the ordinary
 * field/arena capacities and returns owned offsets. reply borrows <=256 edits
 * (kind 1 append, 2 set, 3 remove), <=64 KiB total name/value bytes. Outcome
 * 0 applies edits; 1 fails; 2 discards. cancel signals without abandoning the
 * terminal completion. Host custody lasts until reply, even after cancellation;
 * ack and shutdown cannot release it early. No Go pointer survives a call.
 */
struct phantom_go_header_hook_invocation;
struct phantom_go_header_hook_edit;
uint64_t phantom_go_header_hook_version(void);
uint64_t phantom_go_header_hook_request(const struct phantom_go_request *, const uint8_t *, size_t, uint64_t, struct phantom_go_reply *);
/* Combined header-hook ABI 1 and SSE ABI 1 submission; negotiate both and this
 * symbol before admission. Extra values are line/event byte limits and hook count.
 * Request layout, callback custody and SSE result/next contracts are unchanged.
 */
uint64_t phantom_go_header_hook_sse_request(const struct phantom_go_request *, const uint8_t *, size_t, uint64_t, uint64_t, uint64_t, struct phantom_go_reply *);
uint64_t phantom_go_header_hook_copy(uint64_t, uint64_t, struct phantom_go_header_hook_invocation *, struct phantom_go_field *, size_t, uint8_t *, size_t);
uint64_t phantom_go_header_hook_reply(uint64_t, uint64_t, uint64_t, const struct phantom_go_header_hook_edit *, size_t, struct phantom_go_reply *);
uint64_t phantom_go_header_hook_cancel(uint64_t, struct phantom_go_reply *);
/* Optional redirect-hook ABI 1; also requires the complete header-hook ABI 1.
 * The unchanged request descriptor supplies maximum hops and credential names.
 * count is 0..256 header hooks. A nonnull limits pair selects raw SSE decoding;
 * otherwise the result is an ordinary response. Negotiate before admission.
 * Completion kind 7 is intermediate and uses the same host custody as kind 6.
 * copy returns four owned UTF-8 spans, status and one-based hop in a 256 KiB
 * arena. Outcome 0 accepts decision 1 Follow, 2 Stop, 3 Reject; outcome 1 fails
 * and outcome 2 discards, both with decision 0. No foreign pointer is retained.
 */
struct phantom_go_redirect_hook_invocation;
struct phantom_go_callback_sse_limits;
uint64_t phantom_go_redirect_hook_version(void);
uint64_t phantom_go_redirect_hook_request(const struct phantom_go_request *, const uint8_t *, size_t, uint64_t, const struct phantom_go_callback_sse_limits *, struct phantom_go_reply *);
uint64_t phantom_go_redirect_hook_copy(uint64_t, uint64_t, struct phantom_go_redirect_hook_invocation *, uint8_t *, size_t);
uint64_t phantom_go_redirect_hook_reply(uint64_t, uint64_t, uint64_t, uint64_t, struct phantom_go_reply *);
/* Optional state-transfer ABI 1. Negotiate all three symbols before admission.
 * Cookie/Alt-Svc rows use UTF-8 offsets into a separate <=32 MiB arena, with
 * <=16384 cookies or <=32768 alternatives. Expiry is signed Unix seconds plus
 * nanoseconds. Tickets are opaque <=16 MiB and require an exact 32-byte key.
 * Import accepts <=256 receiving routes, sharing 64 KiB of route text.
 * A receiving route's credentials word uses flag 1 for credentials, flag 2
 * for HTTPS proxy H2, bits 2 and 3 (zero-based) for the CONNECT-UDP
 * transport code, flag 16 for Digest, flag 32 for legacy Digest MD5 opt-in,
 * flag 64 for CONNECT headers, flag 128 for speculative CONNECT TLS, and
 * flag 256 for an HTTPS proxy client certificate.
 * Input pointers are borrowed only during submit. Result probes/copies precede
 * ack; cancellation drops late results after the blocking work actually exits.
 */
struct phantom_go_state_transfer;
struct phantom_go_state_result;
struct phantom_go_state_cookie;
struct phantom_go_state_alternative;
uint64_t phantom_go_state_transfer_version(void);
uint64_t phantom_go_state_transfer_submit(const struct phantom_go_state_transfer *, struct phantom_go_reply *);
uint64_t phantom_go_state_transfer_result(uint64_t, struct phantom_go_state_result *, struct phantom_go_state_cookie *, size_t, struct phantom_go_state_alternative *, size_t, uint8_t *, size_t);

/* Optional logical-hook ABI 1 shares callback custody with header/redirect hooks.
 * Completion kind 8 is intermediate; request/response/error phase bits are 1/2/4.
 * Copy uses bounded fields and a 256 KiB byte arena, without body access.
 * Reply outcomes 0/1/2 mean success/failure/discard. Source open uses the same
 * source owner and per-GET rendezvous, preserving cancelled reads and cleanup.
 */
struct phantom_go_logical_hook_options;
struct phantom_go_logical_hook_invocation;
uint64_t phantom_go_logical_hook_version(void);
uint64_t phantom_go_logical_hook_request(const struct phantom_go_request *, const uint8_t *, size_t, const struct phantom_go_logical_hook_options *, struct phantom_go_reply *);
uint64_t phantom_go_logical_hook_copy(uint64_t, uint64_t, struct phantom_go_logical_hook_invocation *, struct phantom_go_field *, size_t, uint8_t *, size_t);
uint64_t phantom_go_logical_hook_reply(uint64_t, uint64_t, uint64_t, struct phantom_go_reply *);
uint64_t phantom_go_logical_hook_source_open(const struct phantom_go_event_source_opening *, uint64_t, uint64_t, struct phantom_go_event_source_hooks_reply *);

/* Optional caller-DNS ABI 2. Negotiate all symbols before creating a provider.
 * Completion kind 9 is an intermediate coalesced wakeup. Poll drains provider-
 * local start/cancel/cause-release/host-drained notices, then returns kind zero.
 * A reply transfers actual host custody once; kind zero discards an invocation.
 * Address records preserve IPv4/IPv6 identity; inputs are call-scoped only.
 * Monotonic stamps use this loaded library's clock, never Unix timestamps.
 * Request cause leases remain pinned through operation acknowledgement.
 * Cause report=0 peeks; report=1 acknowledges public delivery of that cause.
 */
struct phantom_go_dns_notice { uint64_t kind, ticket, host_length, observed, remaining; };
struct phantom_go_dns_address { uint64_t family; uint8_t bytes[16]; };
struct phantom_go_dns_answer {
    uint64_t kind, stamp, ttl, has_ttl;
    const struct phantom_go_dns_address *addresses;
    size_t count;
};
struct phantom_go_dns_cause { uint64_t owner, ticket; };
uint64_t phantom_go_caller_dns_version(void);
uint64_t phantom_go_caller_dns_clock(struct phantom_go_reply *);
uint64_t phantom_go_caller_dns_new(uint64_t, uint64_t, struct phantom_go_reply *);
uint64_t phantom_go_caller_dns_control(uint64_t, uint64_t, uint64_t, struct phantom_go_reply *);
uint64_t phantom_go_caller_dns_poll(uint64_t, struct phantom_go_dns_notice *, uint8_t *, size_t, struct phantom_go_reply *);
uint64_t phantom_go_caller_dns_reply(uint64_t, uint64_t, uint64_t, const struct phantom_go_dns_answer *, struct phantom_go_reply *);
uint64_t phantom_go_caller_dns_cause(uint64_t operation, uint64_t report, struct phantom_go_dns_cause *cause, struct phantom_go_reply *status);

/* Optional plaintext TCP ABI 1. Negotiate all symbols before client creation.
 * Completion kind 10 is an intermediate coalesced wakeup. Poll copies at most
 * 64 KiB each of host and data, then kind zero rearms the wakeup. Notice kinds:
 * 1 dial, 2 cancel dial, 3 read credit, 4 write credit, 5 CloseWrite, 6 close,
 * 7 exact cause lease released (maximum=operation kind), 8 host work drained.
 * Read outcomes 0/1/2 are bytes/EOF/error; writes 0/1 are complete/error;
 * CloseWrite 0/1/2 is success/error/unsupported; dial 0/1/2 is discard/open/error.
 * n>0 with EOF/error remains readable before the terminal read outcome.
 * A rejected late successful dial still owes discard after actual net.Conn.Close.
 * Control actions 1/2/3/4 stop, test dial admission, abort cause-only custody,
 * and acknowledge actual connection close. No caller pointer is retained.
 */
struct phantom_go_tcp_notice { uint64_t kind, connection, ticket, maximum, observed, host_length, port, length; };
struct phantom_go_tcp_cause { uint64_t owner, connection, ticket, kind; };
uint64_t phantom_go_tcp_version(void);
uint64_t phantom_go_tcp_new(uint64_t maximum, struct phantom_go_reply *);
uint64_t phantom_go_tcp_control(uint64_t owner, uint64_t action, uint64_t ticket, struct phantom_go_reply *);
uint64_t phantom_go_tcp_poll(uint64_t owner, struct phantom_go_tcp_notice *, uint8_t *host, size_t host_capacity, uint8_t *data, size_t data_capacity, struct phantom_go_reply *);
uint64_t phantom_go_tcp_reply(uint64_t owner, uint64_t connection, uint64_t ticket, uint64_t kind, uint64_t outcome, uint64_t count, const uint8_t *data, size_t length, struct phantom_go_reply *);
uint64_t phantom_go_tcp_cause(uint64_t operation, uint64_t report, struct phantom_go_tcp_cause *, struct phantom_go_reply *);

/* Optional per-source redirect ABI 1. The opening descriptor stays unchanged.
 * Options carry maximum hops, <=256 credential-name spans totaling <=64 KiB,
 * header callback count, logical phase mask and a 0/1 redirect callback flag.
 * Static overrides return owner zero unless other callbacks need an owner.
 * Callback overrides reuse source custody and intermediate completion kind 7.
 * All spans are copied before admission; negotiate before opening a source.
 */
struct phantom_go_event_source_redirect_options;
uint64_t phantom_go_event_source_redirect_version(void);
uint64_t phantom_go_event_source_redirect_open(const struct phantom_go_event_source_opening *, const struct phantom_go_event_source_redirect_options *, struct phantom_go_event_source_hooks_reply *);
