# radixdlt-address

Radix addresses in native Rust: derive the **account** or **identity** a public key controls
(Ed25519 or Secp256k1), and encode or read any address — accounts, identities, components,
resources, packages… — on any Radix network. No Node, no RET-via-JS, and no Radix engine crates:
written from the public format (an entity type byte and 29 bytes, as bech32m) and checked byte
for byte against the official library by [`conformance/address`](../../conformance/address).

***English** · [Español](README.es.md)*

```toml
[dependencies]
radixdlt-address = "0.3"
```

```rust
use radixdlt_address::{virtual_account_address, Address, AddressKind, Network};

// network_id: 1 = mainnet, 2 = stokenet
let account = virtual_account_address(public_key_hex, 2)?;

// Reading: only the canonical form (lowercase bech32m, the right network and prefix) is accepted.
let address = Address::decode(&account, &Network::STOKENET)?;
assert_eq!(address.kind(), AddressKind::Account);
```

Error messages are localized to the system language. Part of the
[RadixDLT Rust SDK](https://crates.io/crates/radixdlt-sdk).

## License

Licensed under either of MIT or Apache-2.0 at your option.
