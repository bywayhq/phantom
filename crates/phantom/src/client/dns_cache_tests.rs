//! The client's address cache, driven through requests to a loopback origin.

use std::{
    net::{IpAddr, Ipv4Addr},
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use phantom_net::host_resolver::{AddressResolver, HostResolver};
use phantom_profile::{
    ClientProfile, DnsCacheSettings, Http3ClientSettings,
    browser::{chrome, firefox},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::watch,
    task::JoinHandle,
};

use super::{Client, ClientInner, HttpProtocol};
use crate::{HttpProxy, Route};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ORIGIN: &str = "origin.phantom.test";

/// A plaintext HTTP/1.1 origin that answers each request on a fresh
/// connection and closes it, so every request needs a new connection.
struct ClosingOrigin {
    port: u16,
    task: JoinHandle<()>,
}

impl ClosingOrigin {
    async fn bind() -> TestResult<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buffer = [0; 1024];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => head.extend_from_slice(&buffer[..read]),
                        }
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        Ok(Self { port, task })
    }

    fn url(&self) -> String {
        format!("http://{ORIGIN}:{}/", self.port)
    }
}

impl Drop for ClosingOrigin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn settings() -> DnsCacheSettings {
    DnsCacheSettings {
        address_failure_policy: phantom_profile::DnsAddressFailurePolicy::Ignore,
        system_ttl: phantom_profile::SystemDnsTtlPolicy::Ignore,
        max_entries: NonZeroUsize::new(16).unwrap_or(NonZeroUsize::MIN),
        ttl: Duration::from_secs(600),
        min_record_ttl: Duration::ZERO,
        stale_grace: Duration::ZERO,
        negative_ttl: None,
    }
}

fn profile() -> ClientProfile {
    ClientProfile::new(chrome::v154_tcp_tls()).with_http1(chrome::v154_http1())
}

/// Replaces the client's address cache with one whose resolver answers
/// every name with the loopback address once `gate` opens, counting its
/// lookups.
fn with_counting_cache(client: &Client, gate: watch::Receiver<bool>) -> (Client, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = AddressResolver::from_fn({
        let calls = Arc::clone(&calls);
        move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            let mut gate = gate.clone();
            async move {
                let _ = gate.wait_for(|open| *open).await;
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            }
        }
    });
    let mut inner = ClientInner::clone(&client.inner);
    inner.transport.bind_host_resolver(
        HostResolver::new()
            .with_resolver(resolver)
            .with_cache(settings()),
        &inner.policy,
    );
    let client = Client {
        inner: Arc::new(inner),
        state: Arc::clone(&client.state),
    };
    (client, calls)
}

async fn get(client: &Client, url: &str) -> TestResult {
    let response = client
        .get(url)?
        .protocol(HttpProtocol::Http1)
        .send()
        .await?;
    let body = response.into_body().collect_with_limit(16).await?;
    assert_eq!(&body[..], b"ok");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn repeated_requests_to_one_host_resolve_it_once() -> TestResult {
    let origin = ClosingOrigin::bind().await?;
    let client = Client::builder(profile()).dns_cache(settings()).build()?;
    let (client, calls) = with_counting_cache(&client, watch::channel(true).1);

    for _ in 0..3 {
        get(&client, &origin.url()).await?;
    }

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_requests_to_one_host_share_one_lookup() -> TestResult {
    let origin = ClosingOrigin::bind().await?;
    let client = Client::builder(profile()).dns_cache(settings()).build()?;
    let (open, gate) = watch::channel(false);
    let (client, calls) = with_counting_cache(&client, gate);

    let requests = (0..4)
        .map(|_| {
            let client = client.clone();
            let url = origin.url();
            tokio::spawn(async move { get(&client, &url).await.map_err(|error| error.to_string()) })
        })
        .collect::<Vec<_>>();
    tokio::time::sleep(Duration::from_millis(20)).await;
    open.send(true)?;
    for request in requests {
        request.await??;
    }

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn clones_share_the_cache_and_separate_clients_do_not() -> TestResult {
    let origin = ClosingOrigin::bind().await?;
    let client = Client::builder(profile()).dns_cache(settings()).build()?;
    let (client, calls) = with_counting_cache(&client, watch::channel(true).1);

    get(&client, &origin.url()).await?;
    get(&client.clone(), &origin.url()).await?;
    let separate = Client::builder(profile()).dns_cache(settings()).build()?;

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let separate_cache = separate
        .inner
        .transport
        .host_resolver
        .as_ref()
        .and_then(HostResolver::cache)
        .ok_or("the separate client has no address cache")?;
    assert!(separate_cache.is_empty());
    assert_eq!(separate_cache.settings(), &settings());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn clear_dns_cache_resolves_the_host_again() -> TestResult {
    let origin = ClosingOrigin::bind().await?;
    let client = Client::builder(profile()).dns_cache(settings()).build()?;
    let (client, calls) = with_counting_cache(&client, watch::channel(true).1);

    get(&client, &origin.url()).await?;
    client.clear_dns_cache();
    get(&client, &origin.url()).await?;

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn profile_dns_cache_reaches_every_connector() -> TestResult {
    let http3 = Http3ClientSettings::new(
        chrome::v154_quic_tls(),
        chrome::v154_quic(),
        chrome::v154_http3(),
        chrome::v154_http3_request(),
    );
    let profile = ClientProfile::new(chrome::v154_tcp_tls())
        .with_dns_cache(chrome::v154_dns_cache())
        .with_http2(chrome::v154_http2())
        .with_http3(http3);
    #[cfg(feature = "websocket")]
    let profile = profile.with_websocket(chrome::v154_websocket());
    let route = Route::http_proxy(HttpProxy::new("https://proxy.example")?);
    let client = Client::builder(profile).route(route).build()?;
    let inner = &client.inner;
    let expected = Some(chrome::v154_dns_cache());
    let settings = |resolver: Option<&HostResolver>| {
        resolver
            .and_then(HostResolver::cache)
            .map(|cache| *cache.settings())
    };

    assert_eq!(settings(inner.transport.host_resolver.as_ref()), expected);
    assert_eq!(
        settings(
            inner
                .transport
                .http1
                .as_ref()
                .and_then(|c| c.host_resolver())
        ),
        expected
    );
    assert_eq!(
        settings(
            inner
                .transport
                .http2
                .as_ref()
                .and_then(|c| c.host_resolver())
        ),
        expected
    );
    assert_eq!(
        settings(
            inner
                .transport
                .http1_or_2
                .as_ref()
                .and_then(|c| c.host_resolver())
        ),
        expected
    );
    assert_eq!(
        settings(
            inner
                .transport
                .http3
                .as_ref()
                .and_then(|c| c.host_resolver())
        ),
        expected
    );
    assert_eq!(
        settings(
            inner
                .transport
                .https_proxy
                .as_ref()
                .and_then(|c| c.host_resolver())
        ),
        expected
    );
    let connect_udp = inner
        .transport
        .connect_udp_proxy
        .as_ref()
        .ok_or("no CONNECT-UDP connectors")?;
    assert_eq!(
        settings(connect_udp.http3.as_ref().and_then(|c| c.host_resolver())),
        expected
    );
    assert_eq!(
        settings(connect_udp.tcp.as_ref().and_then(|c| c.host_resolver())),
        expected
    );
    #[cfg(feature = "websocket")]
    assert_eq!(
        settings(
            inner
                .transport
                .websocket_http1
                .as_ref()
                .and_then(|c| c.host_resolver())
        ),
        expected
    );
    Ok(())
}

#[test]
fn builder_settings_replace_or_disable_the_profiles() -> TestResult {
    let caching = || profile().with_dns_cache(chrome::v154_dns_cache());

    let replaced = Client::builder(caching())
        .dns_cache(firefox::v157_dns_cache())
        .build()?;
    let disabled = Client::builder(caching()).no_dns_cache().build()?;
    let without = Client::builder(profile()).build()?;

    assert_eq!(
        replaced
            .inner
            .transport
            .host_resolver
            .as_ref()
            .and_then(HostResolver::cache)
            .map(|cache| *cache.settings()),
        Some(firefox::v157_dns_cache())
    );
    assert!(disabled.inner.transport.host_resolver.is_none());
    assert!(
        disabled
            .inner
            .transport
            .http1
            .as_ref()
            .is_some_and(|c| c.host_resolver().is_none())
    );
    assert!(without.inner.transport.host_resolver.is_none());
    Ok(())
}

#[test]
fn overrides_without_a_cache_reach_the_connectors() -> TestResult {
    let pinned = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let client = Client::builder(profile().with_http2(chrome::v154_http2()))
        .no_dns_cache()
        .resolve("Pinned.Phantom.Test", [pinned])
        .build()?;
    let pinned_in = |resolver: Option<&HostResolver>| {
        resolver.and_then(|resolver| {
            resolver
                .override_for("pinned.phantom.test")
                .map(<[_]>::to_vec)
        })
    };

    let inner = &client.inner;
    let resolver = inner.transport.host_resolver.as_ref();
    assert!(resolver.is_some_and(|resolver| resolver.cache().is_none()));
    assert_eq!(pinned_in(resolver), Some(vec![pinned]));
    assert_eq!(
        pinned_in(
            inner
                .transport
                .http1
                .as_ref()
                .and_then(|c| c.host_resolver())
        ),
        Some(vec![pinned])
    );
    assert_eq!(
        pinned_in(
            inner
                .transport
                .http2
                .as_ref()
                .and_then(|c| c.host_resolver())
        ),
        Some(vec![pinned])
    );
    Ok(())
}

/// The client opens the query sockets of Phantom's own DNS lookups, for
/// addresses and for HTTPS records, with the profile's UDP settings, and
/// leaves them as they are for a profile without any.
#[cfg(feature = "https-records")]
#[test]
fn profile_udp_settings_reach_the_dns_query_sockets() -> TestResult {
    let nameserver = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    let addresses = AddressResolver::with_nameservers([nameserver])?;
    let records = crate::dns::HttpsRecordResolver::with_nameservers([nameserver])?;
    let http3 = Http3ClientSettings::new(
        chrome::v154_quic_tls(),
        chrome::v154_quic(),
        chrome::v154_http3(),
        chrome::v154_http3_request(),
    );
    let base = ClientProfile::new(chrome::v154_tcp_tls())
        .with_http2(chrome::v154_http2())
        .with_http3(http3);
    let build = |profile: ClientProfile| {
        Client::builder(profile)
            .dns_resolver(addresses.clone())
            .https_record_discovery(records.clone())
            .alt_svc(NonZeroUsize::MIN)
            .build()
    };

    for (profile, expected) in [
        (
            base.clone().with_udp(chrome::v154_udp()),
            Some(chrome::v154_udp()),
        ),
        (base, None),
    ] {
        let client = build(profile)?;
        let address_udp = client
            .inner
            .transport
            .host_resolver
            .as_ref()
            .and_then(HostResolver::resolver)
            .and_then(AddressResolver::udp_settings);
        assert_eq!(address_udp, expected);
        assert_eq!(client.https_record_udp_settings(), expected);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn caller_dns_lifetimes_reach_requests_without_the_profile_floor() -> TestResult {
    let origin = ClosingOrigin::bind().await?;
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let resolver = crate::AddressResolver::from_answer_fn(move |_| {
        observed.fetch_add(1, Ordering::SeqCst);
        async {
            crate::AddressAnswer::positive(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], Duration::ZERO)
        }
    });
    let mut cache = settings();
    cache.min_record_ttl = Duration::from_secs(600);
    let client = Client::builder(profile())
        .dns_cache(cache)
        .dns_resolver(resolver)
        .build()?;
    tokio::time::timeout(Duration::from_secs(5), async {
        get(&client, &origin.url()).await?;
        get(&client, &origin.url()).await
    })
    .await??;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

fn caller_negative_kind(
    error: &(dyn std::error::Error + 'static),
) -> Option<crate::AddressNegativeKind> {
    let mut source = Some(error);
    while let Some(error) = source {
        if let Some(error) = error.downcast_ref::<std::io::Error>()
            && let Some(negative) = error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<crate::AddressNegative>())
        {
            return Some(negative.kind());
        }
        source = error.source();
    }
    None
}

#[tokio::test(flavor = "current_thread")]
async fn caller_negative_answers_keep_their_kind_through_request_errors() -> TestResult {
    for kind in [
        crate::AddressNegativeKind::NxDomain,
        crate::AddressNegativeKind::NoData,
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let resolver = crate::AddressResolver::from_answer_fn(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok(crate::AddressAnswer::negative(
                    kind,
                    Some(Duration::from_secs(600)),
                ))
            }
        });
        let mut cache = settings();
        cache.negative_ttl = Some(Duration::from_secs(600));
        let client = Client::builder(profile())
            .dns_cache(cache)
            .dns_resolver(resolver)
            .build()?;
        for _ in 0..2 {
            let error = tokio::time::timeout(
                Duration::from_secs(5),
                client
                    .get("http://missing.phantom.test/")?
                    .protocol(HttpProtocol::Http1)
                    .send(),
            )
            .await?
            .err()
            .ok_or("a negative lookup opened an origin connection")?;
            assert_eq!(error.kind(), crate::RequestErrorKind::Connect);
            assert_eq!(caller_negative_kind(&error), Some(kind));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn caller_dns_errors_are_retried_despite_the_negative_cache_setting() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let resolver = crate::AddressResolver::from_answer_fn(move |_| {
        observed.fetch_add(1, Ordering::SeqCst);
        async {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid DNS answer",
            ))
        }
    });
    let mut cache = settings();
    cache.negative_ttl = Some(Duration::from_secs(600));
    let client = Client::builder(profile())
        .dns_cache(cache)
        .dns_resolver(resolver)
        .build()?;
    for _ in 0..2 {
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            client
                .get("http://invalid.phantom.test/")?
                .protocol(HttpProtocol::Http1)
                .send(),
        )
        .await?
        .err()
        .ok_or("an invalid lookup opened an origin connection")?;
        assert_eq!(error.kind(), crate::RequestErrorKind::Connect);
        let mut source: &(dyn std::error::Error + 'static) = &error;
        loop {
            if let Some(original) = source.downcast_ref::<std::io::Error>() {
                assert_eq!(original.kind(), std::io::ErrorKind::InvalidData);
                break;
            }
            source = source.source().ok_or("the resolver cause was lost")?;
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}
