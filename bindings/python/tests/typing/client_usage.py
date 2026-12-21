"""Type-check this consumer against the installed package, outside the checkout."""

from asyncio import StreamReader, StreamWriter, open_connection
from collections.abc import (
    AsyncGenerator,
    AsyncIterable,
    AsyncIterator,
    Awaitable,
    Generator,
)
from pathlib import Path
from typing import cast

from phantom_http import (
    INHERIT,
    AltSvcAlternative,
    AltSvcRace,
    AltSvcRttDelay,
    AsyncByteStream,
    AsyncClient,
    AsyncDnsResolver,
    AsyncEventSource,
    AsyncEventStream,
    AsyncHeaderHook,
    AsyncRedirectCallback,
    AsyncResponse,
    AsyncSessionStore,
    AsyncTcpConnector,
    AttemptBudget,
    BodyLimitExceeded,
    BufferedResponse,
    Client,
    ConnectionRetry,
    ConnectTarget,
    ConnectUdpProxy,
    ContentDecoding,
    CookieLimits,
    Cookies,
    DecodeError,
    DnsCacheSettings,
    DnsOverHttps,
    DnsOverTls,
    DnsResolver,
    EnvironmentProxies,
    EnvironmentProxyError,
    Error,
    Event,
    EventSource,
    EventStream,
    Header,
    HeaderHook,
    HeaderHookContext,
    HostOverride,
    HttpProxy,
    HTTPStatusError,
    ImportedProfile,
    LastEventId,
    LayerEvidence,
    Link,
    NetworkOptions,
    PoolOptions,
    PreparedRequest,
    Profile,
    ProfileBundle,
    ProfileCatalogEntry,
    ProfileError,
    ProfileProvenance,
    Proxy,
    RedirectAttempt,
    RedirectCallback,
    RedirectDecision,
    RedirectHistory,
    RedirectPolicy,
    RequestTemplate,
    Response,
    ResponseHeader,
    RetryPolicy,
    SessionSharing,
    SessionStore,
    Socks4Proxy,
    Socks5Proxy,
    SseError,
    SseLimits,
    StatusRetry,
    StreamingBody,
    TimeoutOverrides,
    Timeouts,
    TransferControl,
    TransferLimits,
    TransferSnapshot,
    TransportDiagnostics,
    Trust,
)


async def reconnecting_events(client: AsyncClient, sync: Client, url: str) -> None:
    async with client.event_source(
        url,
        protocol="h2",
        headers=[("accept", "text/event-stream"), LastEventId("last-event-id")],
        max_reconnects=2,
        timeouts=TimeoutOverrides(connect=1),
    ) as source:
        asynchronous: AsyncEventSource = source
        async for event in asynchronous:
            value: Event = event
            print(value.data, asynchronous.retry_ms, asynchronous.reconnects)
    with sync.event_source(url, protocol="h1", initial_retry=0) as source_sync:
        synchronous: EventSource = source_sync
        for event in synchronous:
            print(event.data, synchronous.status_code)


async def events(async_client: AsyncClient, client: Client, url: str) -> None:
    limits = SseLimits(max_line_bytes=131072)
    try:
        async with async_client.events(
            "POST", url, json={"query": "events"}, context="fetch", limits=limits
        ) as incoming:
            asynchronous: AsyncEventStream = incoming
            async for event in asynchronous:
                typed: Event = event
                print(typed.data, typed.event, typed.id, incoming.retry_ms)
        with client.events("GET", url, limits=limits) as incoming_sync:
            synchronous: EventStream = incoming_sync
            for item in synchronous:
                print(
                    item.data,
                    incoming_sync.response.status,
                    incoming_sync.last_event_id,
                )
    except SseError as error:
        print(error.kind)


def bundled_profile(document: bytes, name: str) -> Profile:
    bundle = ProfileBundle.from_json(document)
    _entries: list[str] = list(bundle)
    _publisher_references: tuple[ProfileProvenance, ...] = bundle.provenance(name)
    return bundle[name]


async def prepared_template_usage(
    client: AsyncClient, sync: Client, url: str, profile: Profile
) -> None:
    template = RequestTemplate.from_profile(profile, context="fetch")
    slots = [Header("referer", "https://origin.invalid/")]
    async with client.stream(
        "GET", url, template=template, slot_headers=slots
    ) as response:
        _async_links: tuple[Link, ...] = response.headers.links(max_bytes=4096)
    with sync.get(url, template=template, slot_headers=slots) as sync_response:
        _sync_links: tuple[Link, ...] = sync_response.headers.links(max_bytes=4096)


async def prepared_request_usage(client: AsyncClient, sync: Client, url: str) -> None:
    request: PreparedRequest = sync.build_request(
        "GET",
        url,
        protocol="h3",
        alt_svc_alternative=AltSvcAlternative("127.0.0.1", 443),
    )
    _headers: tuple[Header, ...] = request.headers
    async with await client.send(request, budget=AttemptBudget(2)) as response:
        _body: bytes = await response.read(max_bytes=1024)
    with sync.send(request) as sync_response:
        _status: int = sync_response.status_code


def alternative_racing_options() -> NetworkOptions:
    return NetworkOptions(
        max_alt_svc_origins=32,
        alt_svc_race=AltSvcRace(origin_delay=AltSvcRttDelay(capacity=64, max_age=60)),
    )


async def custom_tcp_connector(profile: str, stream: AsyncByteStream) -> None:
    async def open_tcp(target: ConnectTarget) -> tuple[StreamReader, StreamWriter]:
        return await open_connection(target.host, target.port)

    async def open_stream(target: ConnectTarget) -> AsyncByteStream:
        return stream

    async with (
        AsyncClient(
            profile=profile, tcp_connector=AsyncTcpConnector(open_tcp)
        ) as client,
        client.fork(tcp_connector=AsyncTcpConnector(open_stream)),
    ):
        pass


async def typed_proxy_usage(async_client: AsyncClient, sync: Client, url: str) -> None:
    http = HttpProxy(
        "https://proxy.invalid",
        transport="h2",
        auth="digest",
        username="user",
        password="secret",
        connect_headers=[Header("x-route", "proof")],
    )
    udp = ConnectUdpProxy("https://proxy.invalid/udp/{target_host}/{target_port}/")
    socks4 = Socks4Proxy("socks4a://proxy.invalid", user_id="id")
    socks5 = Socks5Proxy("socks5h://proxy.invalid", username="user", password="secret")
    async with async_client.stream("GET", url, protocol="h2", proxy=http) as response:
        _status: int = response.status_code
    prepared = sync.build_request("GET", url, protocol="h3", proxy=udp)
    with sync.send(prepared) as sync_response:
        _protocol: str = sync_response.protocol
    async with async_client.websocket(url, proxy=http) as socket:
        await socket.send("hello")
    with sync.event_source(url, protocol="h1", proxy=socks4) as source:
        _status = source.status
    with sync.websocket(url, proxy=socks5) as sync_socket:
        sync_socket.send("hello")
    async with async_client.event_source(
        url, protocol="h1", proxy=http
    ) as async_source:
        _status = async_source.status


def https_record_options(dns: DnsOverHttps) -> NetworkOptions:
    return NetworkOptions(
        dns=dns,
        max_alt_svc_origins=32,
        https_records=True,
        alt_svc_https_lookup_timeout=0.2,
        https_record_checkpoint_namespace="discovery-v1",
    )


def configured_client(profile: str) -> Client:
    try:
        proxies = EnvironmentProxies.from_env()
    except EnvironmentProxyError as error:
        print(error.variable)
        proxies = EnvironmentProxies.from_values({"no_proxy": "localhost"})
    return Client(
        profile=profile,
        environment_proxies=proxies,
        network=NetworkOptions(http3_early_data=False),
        cookies=CookieLimits(max_cookies=1000),
    )


async def transport_debugging(profile: str, directory: Path, url: str) -> int:
    async with AsyncClient(
        profile=profile,
        http1_write_strategy="queued",
        pool=PoolOptions(
            max_http2_proxy_connections_per_route=2, max_client_hint_origins=16
        ),
        transport_diagnostics=TransportDiagnostics(
            key_log_capacity=64, qlog_dir=directory
        ),
    ) as client:
        async with await client.get(url) as response:
            await response.read(max_bytes=1024)
        key_log = client.key_log
        return (
            0
            if key_log is None
            else await key_log.awrite_pending(directory / "keys.log")
        )


def headers() -> Generator[tuple[str, str | bytes], None, None]:
    yield "X-Duplicate", b"first"
    yield "X-Duplicate", "second"


async def imported_and_streamed(
    client: AsyncClient, sync: Client, source: AsyncIterable[bytes]
) -> None:
    raw = b"GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
    async with await client.request_from_http1(
        "http://example.invalid/", raw, maximum_bytes=1024, without_client_hooks=True
    ) as imported:
        await imported.read(max_bytes=1024)
    body = StreamingBody(
        source,
        replay_limit=1024,
        trailer_names=("x-check",),
        trailers=lambda: [Header("x-check", "complete")],
    )
    async with await client.post("http://example.invalid/", body=body) as streamed:
        await streamed.read(max_bytes=1024)
    prepared = sync.build_request("GET", "http://example.invalid/")
    with sync.send(prepared, without_client_hooks=True) as response:
        response.read(max_bytes=1024)


def synchronous(profile: str, url: str, upload: Path) -> bytes:
    budget = AttemptBudget(10)
    _remaining: int = budget.remaining
    socket_network = NetworkOptions(unix_socket="/run/service.sock")
    _socket_path: str | None = socket_network.unix_socket
    encrypted = NetworkOptions(
        dns=DnsOverHttps(
            endpoint="https://dns.example/query",
            bootstrap=("192.0.2.53",),
            timeout=2,
            max_concurrent=8,
            wire="chromium154",
            padding_block=None,
        ),
        dns_cache=None,
    )
    _resolver: DnsOverHttps | DnsOverTls | DnsResolver | AsyncDnsResolver | None = (
        encrypted.dns
    )
    budget.try_admit()
    with Client(
        profile=profile,
        protocol="negotiated",
        context="navigation",
        proxy=Proxy("http://proxy.invalid", username="user", password="secret"),
        cookies=True,
        network=NetworkOptions(
            host_overrides=(HostOverride("origin.invalid", ("127.0.0.1",)),),
            local_addresses=("127.0.0.1",),
            dns_cache=DnsCacheSettings(max_entries=128, ttl=30),
        ),
        base_url="https://origin.invalid/api/",
        trust=Trust(roots=(b"DER",), proxy_roots=(b"DER",)),
        timeouts=Timeouts(connect=1, total=5),
        redirect_policy=RedirectPolicy.limited(3),
        retry_policy=RetryPolicy(
            connection_failures=ConnectionRetry(
                maximum=2, delay=0.1, maximum_delay=1, full_jitter=True
            ),
            reused_connection_replay=True,
            unprocessed_replays=1,
            status_retry=StatusRetry(
                statuses=(429, 503), maximum=2, delay=0, retry_after_limit=1
            ),
            maximum_retries=3,
            http2_fallback=False,
        ),
    ) as client:
        _closed: bool = client.is_closed
        jar: Cookies = client.cookies
        jar.set(url, "seen=yes; Path=/")
        _cookie: str | None = jar.for_url(url)
        _count: int = len(jar)
        jar.clear()
        client.close_idle_connections()
        client.refresh_connections()
        _tickets: int = client.clear_session_tickets()
        client.clear_dns_cache()
        client.clear_client_hints()
        client.clear_alt_svc()
        client.clear_alt_svc_racing_history()
        response: Response = client.request(
            "PUT",
            url,
            headers=headers(),
            upload=upload,
            budget=budget,
            timeout_ms=1000,
            context="fetch_upload",
        )
        with response:
            _status: int = response.status
            _protocol: str = response.protocol
            _effective_url: str = response.url
            _redirects: int = response.redirects_followed
            _setup_retries: int = response.connection_setup_retries
            _codings: tuple[str, ...] = response.decoded_content_codings
            _history: RedirectHistory | None = response.redirect_history
            _fields: tuple[ResponseHeader, ...] = response.headers
            collected: bytes = response.read(max_bytes=1_000_000)
        with client.request("POST", url, body=b"bytes") as streamed:
            chunks: Generator[bytes, None, None] = streamed.iter_bytes(8192)
            for chunk in chunks:
                _payload: bytes = chunk
            chunks.close()
        client.close(timeout_ms=1000)
        client.abort(timeout_ms=1000)
    return collected


async def asynchronous(profile: str, url: str) -> bytes:
    async with AsyncClient(profile=profile, protocol="h2", context="fetch") as client:
        response: AsyncResponse = await client.request(
            "GET",
            url,
            context="fetch",
            headers=[Header("X-Secret", b"value", sensitive=True), ("X-Other", "x")],
            budget=AttemptBudget(2),
            timeouts=TimeoutOverrides(connect=INHERIT, total=None, read_idle=0),
            content_decoding=ContentDecoding.advertised(2**64 - 1),
            redirect_policy=RedirectPolicy.none(),
            redirect_history_limit=2,
            retry_policy=RetryPolicy.none(),
        )
        async with response:
            _effective_url: str = response.url
            _redirects: int = response.redirects_followed
            _setup_retries: int = response.connection_setup_retries
            _codings: tuple[str, ...] = response.decoded_content_codings
            retained = response.redirect_history
            if retained is not None:
                _omitted: int = retained.omitted_hops
                for hop in retained.entries:
                    _url: str = hop.to_url
                    _status: int = hop.status
            _first: bytes | None = await response.read_chunk(1)
            collected: bytes = await response.read(max_bytes=10**100)
            # A subsequent read remains a valid call at EOF, including a bool bound.
            _eof: bytes = await response.read(max_bytes=True)
        async with await client.request("GET", url) as streamed:
            chunks: AsyncGenerator[bytes, None] = streamed.iter_bytes(8192)
            async for chunk in chunks:
                _payload: bytes = chunk
            # Mypy's stdlib stub includes Any in this coroutine's send type.
            await cast(Awaitable[None], chunks.aclose())
        await client.close(timeout_ms=1000)
        await client.abort(timeout_ms=1000)
    return collected


def error_fields(error: Error) -> tuple[str, str, str | None, str | None]:
    _original: BaseException | None = error.original
    _cleanup: BaseException | None = error.cleanup_error
    if isinstance(error, BodyLimitExceeded):
        _category: str = error.category
    return error.category, error.kind, error.protocol, error.timeout_phase


def response_readers(text_response: Response, json_response: Response) -> object:
    _status: int = text_response.status_code
    text_response.raise_for_status()
    _text: str = text_response.text(max_bytes=100, encoding="latin-1", errors="replace")
    return json_response.json(max_bytes=100)


async def async_response_readers(
    text_response: AsyncResponse, json_response: AsyncResponse
) -> object:
    text_response.raise_for_status()
    _text: str = await text_response.text(max_bytes=100)
    return await json_response.json(max_bytes=100)


async def buffered_requests(
    client: Client, asynchronous: AsyncClient, url: str
) -> None:
    sync_response: BufferedResponse = client.request_buffered(
        "GET", url, max_bytes=8192, params={"page": 1}
    )
    response: BufferedResponse = await asynchronous.request_buffered(
        "GET", url, max_bytes=8192, params={"page": 1}
    )
    response.raise_for_status()
    content: bytes = response.content
    print(sync_response.text(), content, response.json())


async def response_text_streams(text: Response, lines: AsyncResponse) -> None:
    chunks: Generator[str, None, None] = text.iter_text(8192)
    decoded: AsyncGenerator[str, None] = lines.iter_lines(max_line_bytes=16384)
    with text:
        for chunk in chunks:
            print(chunk)
    async with lines:
        async for line in decoded:
            print(line)


def response_errors(error: DecodeError | HTTPStatusError) -> None:
    _kind: str = error.kind
    if isinstance(error, HTTPStatusError):
        _status: int = error.status_code
        _response: Response | AsyncResponse | BufferedResponse = error.response


def authored_profile(exact_id: str, document: bytes, error: ProfileError) -> Profile:
    catalog = Profile.from_catalog(exact_id, context="fetch")
    _identity: str | None = catalog.catalog_id
    _installed: tuple[ProfileCatalogEntry, ...] = Profile.catalog_entries()
    entry: ProfileCatalogEntry = Profile.catalog_entry(exact_id)
    _evidence: LayerEvidence | None = entry.evidence("tcp_tls")
    _metadata: ProfileCatalogEntry | None = catalog.catalog_metadata
    _editable: dict[str, object] = catalog.describe()
    imported = Profile.import_json(document)
    _document: bytes = imported.export_json()
    _field: str = error.field
    Client(profile=imported, protocol="h1", context="profile")
    AsyncClient(profile=catalog, protocol="h2", context="navigation")
    return imported


def import_observations(base: Profile, raw: str, data: bytes) -> ImportedProfile:
    _ja3: ImportedProfile = Profile.import_ja3(raw, base=base)
    _hello: ImportedProfile = Profile.import_client_hello(data, base=base)
    _akamai: ImportedProfile = Profile.import_akamai(raw, base=base)
    _original: ImportedProfile = Profile.import_ja4(raw, format="original", base=base)
    _sorted: ImportedProfile = Profile.import_ja4(raw, format="sorted", base=base)
    imported = Profile.import_quic_transport(data, base=base)
    _observed: tuple[str, ...] = imported.observed_fields
    _supplemented: tuple[str, ...] = imported.supplemented_fields
    Client(profile=imported.profile, protocol="h3")
    return imported


def fork_client(client: Client) -> Client:
    selection = SessionSharing(cookies=True, dns=True, client_hints=True)
    return client.fork(sharing=selection)


async def use_async_fork(client: AsyncClient, url: str) -> None:
    async with (
        client.fork(sharing=SessionSharing(discovery=True, tickets=True)) as fork,
        await fork.request("GET", url) as response,
    ):
        _payload: bytes = await response.read(max_bytes=100)


def upload_sync(client: Client, url: str) -> None:
    def chunks() -> Generator[bytes, None, None]:
        yield b"one"

    with client.request("POST", url, body=chunks(), body_length=3) as response:
        response.read(max_bytes=100)


def checkpoint_sync(client: Client, key: bytes) -> Client:
    snapshot: bytes = client.export_session(key)
    return client.restore_session(
        snapshot, key, receiving_routes=(None, Proxy("http://proxy.invalid:80"))
    )


async def checkpoint_async(client: AsyncClient, key: bytes) -> AsyncClient:
    snapshot: bytes = await client.export_session(key)
    return await client.restore_session(snapshot, key)


async def upload_async(client: AsyncClient, url: str) -> None:
    async def chunks() -> AsyncGenerator[bytes, None]:
        yield b"one"

    response = await client.request("POST", url, body=chunks(), body_length=3)
    await response.aclose()


async def transfer_async(
    client: AsyncClient, sync: Client, url: str
) -> TransferSnapshot:
    control = TransferControl(limits=TransferLimits(download_bytes=2**64 - 1))
    response = await client.request("GET", url, transfer_control=control)
    await response.read(max_bytes=100)
    with sync.request("POST", url, body=b"data", transfer_control=control) as other:
        other.read(max_bytes=100)
    snapshot: TransferSnapshot = control.snapshot()
    _exact_count: int = snapshot.download_encoded_bytes
    return snapshot


async def request_body_controls(client: AsyncClient, sync: Client, url: str) -> None:
    fields = (Header("x-repeat", b"one", sensitive=True), ("x-repeat", "two"))
    response = await client.request(
        "POST", url, body=b"data", trailers=fields, expect_continue_ms=0
    )
    await response.aclose()
    with sync.request(
        "POST", url, body=b"data", trailers=fields, expect_continue_ms=1000
    ):
        pass


async def prepared_body_usage(client: AsyncClient, sync: Client) -> None:
    from phantom_http import MultipartPart, PreparedBody, PreparedBodyError

    body = PreparedBody.form([("tag", "one"), ("tag", "two")], maximum_bytes=1024)
    part = MultipartPart("field", b"bytes", filename="data.bin")
    encoded = PreparedBody.multipart([part], boundary="explicit", maximum_bytes=4096)
    content_type: str = encoded.content_type
    length: int = encoded.length
    payload: bytes = encoded.to_bytes()
    try:
        response = await client.request(
            "POST",
            "/",
            body=body,
            body_length=body.length,
            headers=[("content-type", body.content_type)],
        )
        await response.aclose()
        with sync.request(
            "POST", "/", body=encoded, headers=[("content-type", content_type)]
        ) as reply:
            reply.read(max_bytes=0)
    except PreparedBodyError as error:
        kind: str = error.kind
        print(kind, length, payload)


async def diagnostics_usage(client: AsyncClient, sync: Client) -> None:
    from phantom_http import RequestDiagnostics, RequestTimeline

    diagnostics = RequestDiagnostics(maximum_events=128)
    timeline: RequestTimeline | None = diagnostics.snapshot()
    response = await client.request("GET", "/", diagnostics=diagnostics)
    await response.aclose()
    if timeline is not None:
        elapsed: int | None = timeline.send_elapsed_ns
        for event in timeline.events:
            started: int = event.started_ns
            if event.connection is not None:
                info = event.connection.origin_tls.info
                if info is not None:
                    certificates: tuple[bytes, ...] | None = info.peer_certificates_der
                    print(certificates, elapsed, started)
    with sync.request("GET", "/", diagnostics=RequestDiagnostics(1)):
        pass


def pinned_clients(pin: bytes) -> None:
    trust = Trust(server_spki_pins=(pin,), proxy_server_spki_pins=(pin,))
    with Client(profile="exact", protocol="h1", trust=trust):
        pass


def mutually_authenticated_clients(chain: bytes, key: bytes, der: bytes) -> None:
    from phantom_http import ClientCertificate

    certificate = ClientCertificate.from_pem(chain, key)
    parsed: ClientCertificate = ClientCertificate.from_der((der,), key)
    with Client(
        profile="exact",
        protocol="h1",
        client_certificate=certificate,
        client_certificates_for=(("https://api.example", parsed),),
    ):
        pass
    AsyncClient(profile="exact", protocol="h2", client_certificate=parsed)


def received_trailers(sync: Response, asynchronous: AsyncResponse) -> None:
    from phantom_http import ResponseHeader, ResponseTrailers

    for response in (sync, asynchronous):
        snapshot: ResponseTrailers = response.trailers
        if snapshot.headers is not None:
            fields: tuple[ResponseHeader, ...] = snapshot.headers
            for field in fields:
                name: str = field.name
                value: bytes = field.value
                marker: bool = field.sensitive
                print(name, value, marker)


async def streaming_multipart_usage(client: AsyncClient, sync: Client) -> None:
    from phantom_http import MultipartPart, StreamingMultipartBody

    async def source() -> AsyncIterator[bytes]:
        yield b"contents"

    body = StreamingMultipartBody(
        [MultipartPart("tag", "one"), MultipartPart.stream("file", source())],
        boundary="explicit",
        maximum_bytes=4096,
    )
    response = await client.request(
        "POST", "/", body=body, headers=[("Content-Type", body.content_type)]
    )
    await response.aclose()
    file_body = StreamingMultipartBody(
        [MultipartPart.file("upload", Path("data.bin"), filename="data.bin")],
        boundary="explicit",
        maximum_bytes=4096,
    )
    with sync.request(
        "POST", "/", body=file_body, headers=[("Content-Type", file_body.content_type)]
    ) as reply:
        reply.read(max_bytes=0)


def operational_pools() -> None:
    from phantom_http import PoolOptions

    pool = PoolOptions(
        max_concurrent_http1_requests_per_origin=2,
        max_pending_http2_requests_per_origin=10,
        max_http3_connections_per_origin=8,
        negotiated_setup_wait_limit=0.3,
    )
    Client(profile="exact", protocol="h1", pool=pool)
    AsyncClient(profile="exact", protocol="h2", pool=pool)


def everyday_sync(profile: str, url: str) -> None:
    with Client(profile=profile) as client:
        response: Response = client.get(
            url, params=[("tag", "a"), ("tag", "b")], protocol="h1", proxy=None
        )
        first: bytes | None = response.headers.get("content-type")
        fallback: bytes | str = response.headers.get("missing", "fallback")
        values: list[bytes] = response.headers.get_list("set-cookie")
        response.close()
        with client.stream("POST", url, json={"ok": True}) as streamed:
            streamed.read(max_bytes=1024)
        with client.post(
            url, form={"query": "text"}, budget=AttemptBudget(1)
        ) as encoded:
            encoded.read(max_bytes=1024)
        print(first, fallback, values)


async def everyday_async(profile: str, url: str) -> None:
    async with AsyncClient(profile=profile) as client:
        async with client.stream(
            "GET", url, params={"page": 1}, protocol="h2", proxy=INHERIT
        ) as response:
            async for chunk in response.iter_bytes():
                _chunk: bytes = chunk
        response = await client.post(url, json=None, maximum_body_bytes=1024)
        await response.aclose()
        await client.aclose()


async def websocket_usage(client: AsyncClient, sync: Client, url: str) -> None:
    from phantom_http import (
        NegotiatedPerMessageDeflate,
        PerMessageDeflate,
        WebSocketClose,
        WebSocketLimits,
        WebSocketPing,
        WebSocketRetry,
    )

    async with client.websocket(
        url,
        limits=WebSocketLimits(1024, 4096),
        handshake_timeout_ms=None,
        retry=WebSocketRetry(maximum=2, delay_ms=10),
        proxy=Proxy("http://proxy.invalid", username="user", password="secret"),
        permessage_deflate=PerMessageDeflate(offer_parameters=()),
    ) as socket:
        _compression: NegotiatedPerMessageDeflate | None = (
            socket.negotiated_permessage_deflate
        )
        await socket.send("hello")
        data: str | bytes = await socket.recv()
        event = await socket.receive()
        if isinstance(event, WebSocketPing):
            payload: bytes = event.data
            await socket.pong(payload)
        if isinstance(event, WebSocketClose):
            code: int | None = event.code
            print(code)
        async for item in socket:
            data = item
        await socket.send_close(None)
        await socket.aclose(None, timeout_ms=1000)
    with sync.websocket(url, protocol="h1", proxy=None) as blocking:
        blocking.send(data)
        blocking.send_close(None)
        for item in blocking:
            data = item


async def storage_consumer(
    asynchronous: AsyncClient,
    synchronous: Client,
    async_store: AsyncSessionStore,
    sync_store: SessionStore,
    key: bytes,
) -> None:
    await asynchronous.save_session(async_store, "job/session", key, timeout=5)
    restored: AsyncClient | None = await asynchronous.load_session(
        async_store, "job/session", key, timeout=5, receiving_routes=[None]
    )
    synchronous.save_session(sync_store, "job/session", key, timeout=5)
    blocking: Client | None = synchronous.load_session(
        sync_store, "job/session", key, timeout=5
    )
    if restored is not None:
        await restored.close()
    if blocking is not None:
        blocking.close()


def sync_header_hook(context: HeaderHookContext) -> None:
    method: str = context.method
    uri: str = context.url
    headers: tuple[Header, ...] = context.headers
    context.set(Header("X-Token", b"secret", sensitive=True))
    context.append(("X-Repeat", b"raw"))
    context.remove("X-Old")
    print(method, uri, len(headers))


async def async_header_hook(context: HeaderHookContext) -> None:
    sync_header_hook(context)


async def header_hook_consumer(url: str) -> None:
    synchronous: HeaderHook = sync_header_hook
    asynchronous: AsyncHeaderHook = async_header_hook
    with (
        Client(profile="chrome-154-windows", header_hooks=(synchronous,)) as client,
        client.get(url, header_hooks=(synchronous,)) as response,
    ):
        response.read(max_bytes=0)
    async with AsyncClient(
        profile="chrome-154-windows", header_hooks=(synchronous, asynchronous)
    ) as client_async:
        response_async = await client_async.post(url, header_hooks=(asynchronous,))
        await response_async.aclose()
        async with client_async.event_source(
            url, protocol="h2", header_hooks=(asynchronous,), without_client_hooks=True
        ) as source:
            async for event in source:
                print(event.data)
    with (
        Client(profile="chrome-154-windows") as client,
        client.event_source(
            url, protocol="h1", header_hooks=(synchronous,)
        ) as source_sync,
    ):
        for event_sync in source_sync:
            print(event_sync.data)


def decide_redirect(attempt: RedirectAttempt) -> RedirectDecision:
    destination: str = attempt.to_url
    print(attempt.status, attempt.method, attempt.next_method, attempt.hop)
    return (
        RedirectDecision.FOLLOW
        if destination.startswith("https:")
        else RedirectDecision.STOP
    )


async def decide_redirect_async(attempt: RedirectAttempt) -> RedirectDecision:
    return decide_redirect(attempt)


async def redirect_callback_consumer(
    client: AsyncClient, sync: Client, url: str
) -> None:
    synchronous: RedirectCallback = decide_redirect
    asynchronous: AsyncRedirectCallback = decide_redirect_async
    response = await client.get(
        url, redirect_policy=RedirectPolicy.custom(3, asynchronous)
    )
    await response.aclose()
    with sync.get(
        url, redirect_policy=RedirectPolicy.custom(3, synchronous)
    ) as blocking:
        blocking.read(max_bytes=0)
    async with client.event_source(
        url, protocol="h2", redirect_policy=RedirectPolicy.custom(3, asynchronous)
    ) as source:
        print((await anext(source)).data)
    with sync.event_source(
        url, protocol="h1", redirect_policy=RedirectPolicy.custom(3, synchronous)
    ) as blocking_source:
        print(next(blocking_source).data)


async def logical_hook_consumer(url: str) -> None:
    from phantom_http import (
        AsyncRequestHooks,
        RequestErrorHookContext,
        RequestHookContext,
        RequestHooks,
        ResponseHookContext,
    )

    def request(context: RequestHookContext) -> None:
        method: str = context.method
        target: str = context.url
        print(method, target)

    async def response(context: ResponseHookContext) -> None:
        status: int = context.status
        redirect_count: int = context.redirects_followed
        codings: tuple[str, ...] = context.decoded_content_codings
        print(status, redirect_count, codings, context.headers.get("content-type"))

    def error(context: RequestErrorHookContext) -> None:
        original: BaseException | None = context.error.original
        secondary: Error | None = context.error.hook_error
        origin: tuple[str, str, int] | None = context.error.origin
        print(original is None, secondary is None, origin)

    with (
        Client(
            profile="chrome-154-windows",
            request_hooks=RequestHooks(on_request=request, on_error=error),
        ) as sync,
        sync.get(url, request_hooks=RequestHooks(on_request=request)) as result,
    ):
        print(result.status)
        with sync.event_source(
            url, protocol="h2", request_hooks=RequestHooks(on_request=request)
        ) as sync_source:
            print(next(sync_source).data)
    async with AsyncClient(
        profile="chrome-154-windows",
        request_hooks=AsyncRequestHooks(on_response=response),
    ) as asynchronous:
        result_async = await asynchronous.get(
            url, request_hooks=RequestHooks(on_request=request)
        )
        await result_async.aclose()
        async with asynchronous.event_source(
            url, protocol="h2", request_hooks=AsyncRequestHooks(on_response=response)
        ) as async_source:
            print((await anext(async_source)).data)


def browser_clients(url: str) -> None:
    profile = Profile.browser(
        "chrome-154-windows",
        tls={"close_notify": False, "session_ticket_order": "OldestConnectionFirst"},
        http2={"headers_priority": None},
    )
    with Client.browser(profile, timeout_ms=5000, base_url=url) as client:
        snapshot: BufferedResponse = client.request_buffered(
            "GET", "/", max_bytes=10
        ).check_status()
        snapshot.text()
        with client.get("/") as response:
            response.check_status().read(max_bytes=10)


async def async_browser_client(url: str) -> None:
    async with (
        AsyncClient.browser("chrome-154-windows", timeout_ms=5000) as client,
        client.stream("GET", url) as response,
    ):
        await response.check_status().read(max_bytes=10)
