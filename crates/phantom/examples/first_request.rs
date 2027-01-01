//! Sends one request with Chrome 156's Windows connection settings,
//! then reads the body, up to the default 16 MiB limit, and prints the status
//! and body length.
//! No optional features are needed:
//!
//! ```console
//! cargo run -p phantom-http --example first-request -- https://example.com/
//! ```
//!
//! The URL defaults to `https://example.com/`. TLS negotiates HTTP/1.1 or HTTP/2.

use std::env;

use phantom::{Client, ResponseExt};

const DEFAULT_URL: &str = "https://example.com/";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = env::args().nth(1).unwrap_or_else(|| DEFAULT_URL.to_owned());

    let client = Client::browser("chrome-156-windows")?.build()?;
    let response = client.get(&url)?.send().await?.bytes().await?;
    println!("status: {}", response.status());
    println!("body: {} bytes", response.body().len());
    Ok(())
}
