# radixdlt-address

*[English](README.md) · **Español***

Direcciones de Radix en Rust nativo: deriva la **cuenta** o la **identidad** que controla una
clave pública (Ed25519 o Secp256k1), y codifica o lee cualquier dirección — cuentas, identidades,
componentes, recursos, paquetes… — en cualquier red de Radix. Sin Node, sin RET-vía-JS y sin los
crates del motor de Radix: escrito desde el formato público (un byte de tipo de entidad y 29
bytes, en bech32m) y comprobado byte a byte contra la librería oficial en
[`conformance/address`](../../conformance/address).

```toml
[dependencies]
radixdlt-address = "0.4"
```

```rust
use radixdlt_address::{virtual_account_address, Address, AddressKind, Network};

// network_id: 1 = mainnet, 2 = stokenet
let account = virtual_account_address(public_key_hex, 2)?;

// Lectura: solo se acepta la forma canónica (bech32m en minúsculas, la red y el prefijo correctos).
let address = Address::decode(&account, &Network::STOKENET)?;
assert_eq!(address.kind(), AddressKind::Account);
```

Los mensajes de error se localizan al idioma del sistema. Forma parte del
[RadixDLT Rust SDK](https://crates.io/crates/radixdlt-sdk).

## Licencia

Publicado bajo MIT o Apache-2.0, a tu elección.
