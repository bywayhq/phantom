# Phantom vendor notes: napi

This is the crates.io source for NAPI-RS's `napi` 3.17.0. The Node binding
uses it as a private path dependency named `phantom-napi`. Rust code imports it as `napi`.

- Archive: <https://static.crates.io/crates/napi/napi-3.17.0.crate>
- Archive SHA-256:
  `6590f9ebfdb0a83d95f51418a2553ddc15351f56777059f63ef4f77f7453aa07`
- Upstream revision: `3aec61ffbbb72d9da45dbd2a7b84dfb8aef3836b`
- MIT license:
  <https://raw.githubusercontent.com/napi-rs/napi-rs/3aec61ffbbb72d9da45dbd2a7b84dfb8aef3836b/LICENSE>

Apply the canonical patches in `patches/series` order before updating the
source. The workspace lockfile records the resolved dependency graph.

`threadsafe-function-queued-cleanup.patch` reclaims the owned Rust payload
when Node returns an accepted queue item during teardown. The null-environment
check still guards access to the finalized callback context.
`private-package-identity.patch` gives the fork a distinct Cargo identity
and includes the pinned upstream MIT license for the package notice inventory.

Run `scripts/ci/check-vendor.sh napi` to replay the patches from the verified
archive. Rebuild and run the Node 22 and 24 clean-install checks after a
refresh. Remove the fork and its replay entry when the Node binding can pin
an upstream release with this cleanup.
