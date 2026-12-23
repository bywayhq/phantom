use reqwest::{Certificate, Client, Version};
use std::{env, error::Error, time::Instant};
use tokio::task::JoinSet;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const REQUESTS: usize = 256;
const DATA: &[u8] = &[42; 16384];

async fn read(client: &Client, url: &str, version: Version) -> Result<u128> {
    let start = Instant::now();
    let response = client.get(url).version(version).send().await?;
    if response.version() != version
        || response.status() != 200
        || response.bytes().await?.as_ref() != DATA
    {
        return Err("unexpected response".into());
    }
    Ok(start.elapsed().as_nanos())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [mode, protocol, root, port, workers] = args.as_slice() else {
        return Err("expected --client PROTOCOL ROOT PORT WORKERS".into());
    };
    let workers: usize = workers.parse()?;
    if mode != "--client" || !matches!(workers, 1 | 8 | 32) {
        return Err("expected --client and 1, 8 or 32 workers".into());
    }
    let url = format!("https://127.0.0.1:{}/", port.parse::<u16>()?);
    let builder = Client::builder()
        .no_proxy()
        .add_root_certificate(Certificate::from_der(&std::fs::read(root)?)?);
    let (builder, version) = match protocol.as_str() {
        "h2" => (builder.http2_prior_knowledge(), Version::HTTP_2),
        "h3" => (builder.http3_prior_knowledge(), Version::HTTP_3),
        _ => return Err("expected h2 or h3".into()),
    };
    let client = builder.build()?;
    let first = read(&client, &url, version).await?;
    let mut tasks = JoinSet::new();
    let start = Instant::now();
    for _ in 0..workers {
        let client = client.clone();
        let url = url.clone();
        tasks.spawn(async move {
            let mut samples = Vec::with_capacity(REQUESTS / workers);
            for _ in 0..REQUESTS / workers {
                samples.push(read(&client, &url, version).await?);
            }
            Result::Ok(samples)
        });
    }
    let mut samples = Vec::with_capacity(REQUESTS);
    while let Some(result) = tasks.join_next().await {
        samples.extend(result??);
    }
    let rate = REQUESTS as f64 / start.elapsed().as_secs_f64();
    println!(r#"{{"first_ns":{first},"requests_per_second":{rate},"samples_ns":{samples:?}}}"#);
    Ok(())
}
