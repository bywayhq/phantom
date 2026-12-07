//! Native Go adapter using Phantom's public asynchronous client.

mod client;
mod client_certificate;
mod connect_headers;
mod dns;
mod error;
#[allow(unsafe_code)]
mod ffi;
mod header_hook;
mod multipart;
mod network;
mod operations;
mod policy;
mod pool;
mod prepared_body;
mod profile;
mod redirect_hook;
mod retry;
mod session;
mod state_transfer;
mod timeouts;
mod upload;
