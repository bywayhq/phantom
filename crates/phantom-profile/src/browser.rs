//! Recipes grouped by browser or HTTP client, version, and platform.
//!
//! Choose a composed Windows or Android profile, or layer individual recipes.
//! Factories leave the request template unset. You select the request kind.

pub mod brave;
pub mod chrome;
pub mod edge;
pub mod firefox;
pub mod okhttp;
pub mod opera;
