//! OkHttp connection settings and request templates.
//!
//! OkHttp is an HTTP client library, not a browser. On Android its TLS comes
//! from the platform's Conscrypt, so a recipe describes an OkHttp version on
//! an Android release, not the library alone. The recipe for OkHttp 5.5.1 was
//! observed on Android 15 (API 35) and Android 17 (API 37) emulators, which
//! sent the same ClientHello, HTTP/2 frames and request fields. Other Android
//! releases are not observed, and neither is a JVM outside Android.
//!
//! Only TLS, HTTP/2 and the plain GET request template are available. OkHttp
//! writes its HTTP/2 preface, `SETTINGS` and `WINDOW_UPDATE` in a TLS record
//! each, which the recipe does not reproduce. It also writes an application's
//! own fields ahead of the ones it adds, which the template does not model.

pub use crate::catalog::browser_profiles::okhttp::*;

mod android;

pub use android::{v5_android_fetch_template, v5_android_http2, v5_android_tcp_tls};
