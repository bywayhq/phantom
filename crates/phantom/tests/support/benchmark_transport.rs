//! One TLS connection per case. The peer never accepts a replacement.
use bytes::Bytes;
use http::Response;
use phantom::{Client, HttpProtocol};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tls::{TestIdentity, TestResult};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

#[allow(dead_code)]
mod h3;
#[allow(dead_code)]
pub(crate) mod tls;
mod support {
    pub(crate) use crate::tls;
}

const DATA: &[u8] = &[42; 16384];
const REQUESTS: usize = 256;

async fn peer(
    identity: &TestIdentity,
    protocol: HttpProtocol,
    servers: &mut JoinSet<TestResult<()>>,
) -> TestResult<SocketAddr> {
    if protocol == HttpProtocol::Http3 {
        let (address, endpoint) = h3::server_endpoint(identity)?;
        servers.spawn(async move {
            let incoming = endpoint.accept().await.ok_or("endpoint closed")?.await?;
            let mut connection =
                ::h3::server::Connection::new(h3_quinn::Connection::new(incoming)).await?;
            while let Some(request) = connection.accept().await? {
                let (_, mut stream) = request.resolve_request().await?;
                stream.send_response(Response::new(())).await?;
                stream.send_data(Bytes::from_static(DATA)).await?;
                stream.finish().await?;
            }
            Ok(())
        });
        return Ok(address);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let acceptor = identity.acceptor(tls::H2_ALPN)?;
    servers.spawn(async move {
        let (tcp, _) = listener.accept().await?;
        tcp.set_nodelay(true)?;
        let stream = tls::accept_tls_stream(tcp, acceptor).await?;
        let mut connection = http2::server::handshake(stream).await?;
        while let Some(request) = connection.accept().await {
            let (_, mut reply) = request?;
            reply
                .send_response(Response::new(()), false)?
                .send_data(Bytes::from_static(DATA), true)?;
        }
        Ok(())
    });
    Ok(address)
}

async fn read(client: &Client, protocol: HttpProtocol, url: &str) -> TestResult<u128> {
    let start = Instant::now();
    let response = client.get_with_protocol(protocol, url)?.send().await?;
    let response = phantom::response_bytes(response, DATA.len()).await?;
    if response.status() != 200 || response.body().as_ref() != DATA {
        return Err("unexpected response".into());
    }
    Ok(start.elapsed().as_nanos())
}

async fn measure(protocol: HttpProtocol, workers: usize) -> TestResult<()> {
    let identity = TestIdentity::generate()?;
    let mut servers = JoinSet::new();
    let address = peer(&identity, protocol, &mut servers).await?;
    let url = format!("https://{address}/");
    let client = Client::browser("chrome-154-windows")?
        .add_root_certificate_der(identity.root_der.clone())
        .build()?;
    let first = read(&client, protocol, &url).await?;
    let mut tasks = JoinSet::new();
    let start = Instant::now();
    for _ in 0..workers {
        let client = client.clone();
        let url = url.clone();
        tasks.spawn(async move {
            let mut samples = Vec::with_capacity(REQUESTS / workers);
            for _ in 0..REQUESTS / workers {
                samples.push(read(&client, protocol, &url).await?);
            }
            TestResult::Ok(samples)
        });
    }
    let mut samples = Vec::with_capacity(REQUESTS);
    while let Some(result) = tasks.join_next().await {
        samples.extend(result??);
    }
    let elapsed = start.elapsed();
    if samples.len() != REQUESTS {
        return Err("incomplete workload".into());
    }
    servers.shutdown().await;
    samples.sort_unstable();
    println!(
        "{}",
        serde_json::json!({
            "protocol": format!("{protocol:?}"),
            "workers": workers,
            "first_ns": first,
            "p50_ns": samples[REQUESTS / 2],
            "p99_ns": samples[(REQUESTS * 99).div_ceil(100) - 1],
            "requests_per_second": REQUESTS as f64 / elapsed.as_secs_f64(),
            "samples_ns": samples
        })
    );
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> TestResult<()> {
    for protocol in [HttpProtocol::Http2, HttpProtocol::Http3] {
        for workers in [1, 8, 32] {
            timeout(Duration::from_secs(30), measure(protocol, workers)).await??;
        }
    }
    Ok(())
}
