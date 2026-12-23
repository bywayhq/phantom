use std::{env, error::Error, time::Instant};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let url = args.next().ok_or("missing URL")?;
    let size: usize = args.next().ok_or("missing size")?.parse()?;
    let count: usize = args.next().ok_or("missing count")?.parse()?;
    let client = reqwest::Client::builder().no_proxy().http1_only().build()?;
    for _ in 0..count {
        let start = Instant::now();
        let response = client.get(&url).send().await?;
        if response.status() != 200 || response.bytes().await?.len() != size {
            return Err("unexpected response".into());
        }
        println!("{}", start.elapsed().as_nanos());
    }
    Ok(())
}
