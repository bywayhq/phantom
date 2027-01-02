# Public API inventory

Review library exports in these generated files. The containing Git commit
records each snapshot update.

Generated with `cargo-public-api` 0.52.0 and `nightly-2026-09-01`, on
`aarch64-apple-darwin`. `-sss` omits blanket, auto-trait, and derived
implementations. Items marked `#[doc(hidden)]` are not listed; in
`phantom-net` that covers what only `phantom-http` uses. These files therefore do not prove `Send` or `Sync`.

```sh
scripts/dev/with-cargo-lock.sh cargo +nightly-2026-09-01 public-api \
  -p phantom-net --all-features -sss --color never
```

Replace the package name for each library. The QUIC provider also has
snapshots for default features, `--features keylog`, and `--features server`.
Check feature-gated documentation links with default and all-feature builds.

The paired system resolver constructor depends on the target:

| Target | Constructor |
| --- | --- |
| Windows | `phantom_net::dns::chromium_windows_resolvers` |
| Linux | `phantom_net::dns::chromium_linux_resolvers` |
| macOS | `phantom_net::dns::chromium_macos_resolvers` |

Generate on each native target to include its constructor. The checked-in
inventory uses the Windows name: it was generated on macOS and
`chromium_macos_resolvers` was renamed in the output.

| Package | All-feature lines | Interface |
| --- | ---: | --- |
| `phantom-http` | 1,667 | Application client, ordered requests, responses, state, custom profile authoring |
| `phantom-net` | 480 | The types `phantom-http` re-exports |
| `phantom-profile` | 1,233 | Browser recipes and typed settings |
| `phantom-quic-btls` | 306 | Quinn crypto provider, handshake state, ticket transfer, typed errors |
| `phantom-testkit` | 389 | Wire inspection and loopback test tools |

The QUIC snapshots confirm the nine retired packet-crypto exports are
absent in all four feature rows. Its intended public dependencies are
`btls`, `quinn-proto`, and `phantom-profile`, plus `zeroize` with `keylog`.
The provider README describes the boundary.

Settings have one public path at `phantom_profile`'s root. Shared request
types use `phantom_net::request`. Source bindings and shared TLS errors use
`phantom_net`'s root. Recipes remain under `phantom_profile::browser`.
The generator may print a definition's private module path in another
crate's signature. Use its public export when writing imports; downstream
compile checks verify those paths.

## Intended public dependencies

| Library | Dependencies named by its API |
| --- | --- |
| `phantom-http` | `bytes`, `http`, `http-body`, `futures-core`, `futures-sink`, Tokio I/O, `url`, optional `serde` and `serde_json`, `phantom-net`, `phantom-profile` |
| `phantom-net` | `bytes`, `http`, `http-body`, Tokio I/O, `btls`, `phantom-profile`, `phantom-quic-btls` |
| `phantom-profile` | Standard library only |
| `phantom-quic-btls` | `btls`, `quinn-proto`, `phantom-profile`, `zeroize` (`keylog`) |
| `phantom-testkit` | Tokio I/O, timers and task errors |

The client runs in Tokio. Backend error causes remain reachable through
`std::error::Error::source`; their concrete types are not part of the
client's signatures.

## Next

- [Changelog](../../CHANGELOG.md): current release notes.
- [Provider API](../../crates/phantom-quic-btls/README.md#api-boundary): QUIC types.
