//! One TLS connection per case. The peer never accepts a replacement.
use bytes::Bytes;
use http::Response;
use phantom::ResponseExt as _;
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
    let response = response.bytes().await?;
    let expected = match protocol {
        HttpProtocol::Http2 => http::Version::HTTP_2,
        HttpProtocol::Http3 => http::Version::HTTP_3,
        _ => return Err("unexpected protocol".into()),
    };
    if response.version() != expected
        || response.status() != 200
        || response.body().as_ref() != DATA
    {
        return Err("unexpected response".into());
    }
    Ok(start.elapsed().as_nanos())
}

async fn measure(protocol: HttpProtocol, workers: usize) -> TestResult<()> {
    let identity = TestIdentity::generate()?;
    let mut servers = JoinSet::new();
    let address = peer(&identity, protocol, &mut servers).await?;
    let result = run_client(protocol, workers, address.port(), identity.root_der).await;
    servers.shutdown().await;
    result
}

async fn run_client(
    protocol: HttpProtocol,
    workers: usize,
    port: u16,
    root: Vec<u8>,
) -> TestResult<()> {
    let url = format!("https://127.0.0.1:{port}/");
    let client = Client::browser("chrome-154-windows")?
        .add_root_certificate_der(root)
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
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        return timeout(Duration::from_secs(60), isolated(&args)).await?;
    }
    for protocol in [HttpProtocol::Http2, HttpProtocol::Http3] {
        for workers in [1, 8, 32] {
            timeout(Duration::from_secs(30), measure(protocol, workers)).await??;
        }
    }
    Ok(())
}

async fn isolated(args: &[String]) -> TestResult<()> {
    let protocol = match args.get(1).map(String::as_str) {
        Some("h2") => HttpProtocol::Http2,
        Some("h3") => HttpProtocol::Http3,
        _ => return Err("expected h2 or h3".into()),
    };
    match args {
        [mode, _, path] if mode == "--peer" => {
            use std::io::Write;
            let identity = TestIdentity::generate()?;
            std::fs::File::create_new(path)?.write_all(&identity.root_der)?;
            let mut servers = JoinSet::new();
            let address = peer(&identity, protocol, &mut servers).await?;
            println!("{}", address.port());
            servers.join_next().await.ok_or("missing server")??
        }
        [mode, _, path, port, workers] if mode == "--client" => {
            let workers = workers.parse()?;
            if !matches!(workers, 1 | 8 | 32) {
                return Err("expected 1, 8 or 32 workers".into());
            }
            run_client(protocol, workers, port.parse()?, std::fs::read(path)?).await
        }
        _ => Err("expected --peer PROTOCOL ROOT or --client PROTOCOL ROOT PORT WORKERS".into()),
    }
}
