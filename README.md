# RadixDLT Rust SDK

[![CI](https://github.com/genkipool/radixdlt-rust-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/genkipool/radixdlt-rust-sdk/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/radixdlt-sdk.svg)](https://crates.io/crates/radixdlt-sdk)
[![docs.rs](https://img.shields.io/docsrs/radixdlt-sdk)](https://docs.rs/radixdlt-sdk)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

***English** · [Español](README.es.md)*

Native Rust building blocks for the [Radix](https://radixdlt.com) ledger — the
off-ledger primitives that, until now, only existed in JavaScript/TypeScript. Build
"log in with Radix" backends, transaction tools and wallet integrations in pure Rust.

## Crates

| Crate | What it does |
|---|---|
| [`radixdlt-sdk`](crates/sdk) | Umbrella crate; re-exports the below behind feature flags |
| [`radixdlt-rola`](crates/rola) | ROLA off-ledger authentication (drop-in for `@radixdlt/rola`) |
| [`radixdlt-gate`](crates/gate) | Short-lived credentials from a wallet signature, bound to a key the requester holds (request, offline verification, answers sealed to a one-time key) |
| [`radixdlt-sign`](crates/sign) | Files and software releases signed with a wallet, without a transaction: the signature says what it is for and is checked offline. Also reads Radix Seal certificates |
| [`radixdlt-sign-cli`](crates/sign-cli) | `radix-sign`, a **program** that asks the wallet on your phone to sign files or a software release, and checks those signatures |
| [`radixdlt-address`](crates/address) | Radix addresses: derive a key's account or identity, encode and read any address |
| [`radixdlt-keystore`](crates/keystore) | Encrypted Ed25519 keystore (scrypt + AES-256-GCM) |
| [`radixdlt-gateway-tx`](crates/gateway-tx) | Gateway client + local transaction signing |
| [`radixdlt-connect-auto`](crates/connect-auto) | Talks to the Radix Wallet over **iroh or WebRTC, whichever it can**: one QR pairs over both, each request races both and goes over exactly one, the fastest |
| [`radixdlt-connect-webrtc`](crates/connect-webrtc) | Radix Connect over **WebRTC** (talks to the mobile wallet), including TURN over TCP/TLS for networks with no UDP. Formerly `radixdlt-connect`, still available under that name as a re-export |
| [`radixdlt-connect-iroh`](crates/connect-iroh) | Radix Connect over **iroh/QUIC**: the mobile wallet directly from a server (Radix Connect over iroh v1, no browser), and pure-Rust SDK-to-SDK |
| [`radixdlt-connector-mcp`](crates/connector-mcp) | Local **MCP server** (binary): lets AI agents pair a wallet and sign transactions via `radixdlt-connect-webrtc` (WebRTC) or `radixdlt-connect-iroh` (iroh) |
| [`radixdlt-i18n`](crates/i18n) | System-locale detection + bilingual text helpers |

## Quick start

```toml
# Verify ROLA proofs (log in with Radix):
radixdlt-sdk = "0.3"            # default feature: rola

# Build and send transactions + manage keys:
radixdlt-sdk = { version = "0.3", features = ["full"] }
```

## Design notes

- **Bilingual at runtime.** All user-facing error text is localized to the system
  language (`es*` → Spanish, otherwise English) via `radixdlt-i18n`.
- **Two transports, by design.** `webrtc` and the `radix-engine` tree (used by
  `gateway`, and by `radixdlt-connect-iroh`'s default `wallet` feature) cannot be resolved in
  the same binary. So the transports are separate crates; `webrtc` and `iroh` do coexist with
  `radixdlt-connect-iroh`'s `wallet` feature off, which is how the MCP connector carries both.
- **AI agents can sign.** `radixdlt-connector-mcp` is a local MCP server (stdio)
  that pairs a Radix Wallet and gets transactions signed on the user's machine:
  the phone approves and the private key never leaves it. It installs from GitHub
  (`cargo install --git …` or the scripts in [`scripts/`](scripts)); see its
  [README](crates/connector-mcp) for the tools and setup.
- **Workspaces.** `radixdlt-connect-webrtc`, `radixdlt-connect-iroh`,
  `radixdlt-connect-auto`, `radixdlt-connector-mcp` and `radixdlt-sign-cli` are isolated
  workspaces (heavy WebRTC / QUIC dependency trees); the rest share the main workspace.

## Author

Created and maintained by **Luis Alberto Reoyo Bolaños**
([genkipool](https://github.com/genkipool)). Contributions are welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your
option.
