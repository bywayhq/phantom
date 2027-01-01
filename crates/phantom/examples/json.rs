//! Reads a JSON array of strings from an HTTP/2 endpoint with a 1 MiB limit.
//!
//! ```console
//! cargo run -p phantom-http --example json --features json -- <url>
//! ```
//!
//! Supply an endpoint returning JSON such as `["Ada", "Grace"]`. This example
//! rejects 4xx and 5xx statuses before reading the JSON body.

use std::{env, io};

use phantom::{
    Client, HttpProtocol, ResponseExt,
    profile::catalog::{RequestTemplateKind, profile_for},
};

const BODY_LIMIT: usize = 1 << 20;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = env::args()
        .nth(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "usage: json <url>"))?;
    // Chrome 156 has a `fetch` template; its later recipes have navigation only.
    let profile = profile_for("chrome-156-windows", RequestTemplateKind::Fetch)?;
    let client = Client::builder(profile).build()?;
    let response = client
        .get(&url)?
        .protocol(HttpProtocol::Http2)
        .header(("accept", "application/json"))
        .response_body_limit(BODY_LIMIT)
        .send()
        .await?
        .error_for_status()?
        .json::<Vec<String>>()
        .await?;

    println!("status: {}", response.status());
    for name in response.body() {
        println!("{name}");
    }
    Ok(())
}
