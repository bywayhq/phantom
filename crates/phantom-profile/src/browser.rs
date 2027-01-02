//! Recipes grouped by browser or HTTP client, version, and platform.
//!
//! **The factories in these modules send no browser request headers.**
//! `chrome::v159_windows()` gives Chrome's connection settings (TLS, HTTP/2,
//! HTTP/3 and so on) with no `User-Agent` or `Accept`, while
//! [`ClientProfile::browser("chrome-159-windows")`](crate::ClientProfile::browser)
//! gives the same settings with the headers of a page load. Use the latter
//! unless you supply every header yourself or attach a template.
//!
//! Choose a composed profile, or layer individual recipes. Factories leave
//! the request template unset. You select the request kind.

pub mod brave;
pub mod chrome;
pub mod edge;
pub mod firefox;
pub mod okhttp;
pub mod opera;
