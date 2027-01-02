//! Buffered HTTP/1 client for scripts/performance.
use phantom::ResponseExt as _;
use std::{env, error::Error, time::Instant};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let url = args.next().ok_or("missing URL")?;
    let size: usize = args.next().ok_or("missing body length")?.parse()?;
    let count: usize = args.next().ok_or("missing count")?.parse()?;
    let client = phantom::Client::browser("chrome-154-windows")?.build()?;
    for _ in 0..count {
        let start = Instant::now();
        let response = client.get(&url)?.response_body_limit(size).send().await?;
        let response = response.bytes().await?;
        if response.status() != 200 || response.body().len() != size {
            return Err("unexpected response".into());
        }
        println!("{}", start.elapsed().as_nanos());
    }
    Ok(())
}
