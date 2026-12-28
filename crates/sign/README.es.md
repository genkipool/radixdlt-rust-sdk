# radixdlt-sign

*[English](README.md) · **Español***

Firma ficheros con una Radix Wallet y comprueba esas firmas sin conexión. Firmar no envía ninguna
transacción ni paga comisión, y no hay ningún fichero de clave que guardar: la clave se queda en la
billetera.

Lo que firma la billetera incluye para qué es la firma. Así, la firma de un documento nunca se acepta
como la firma de una versión de un programa.

```toml
[dependencies]
radixdlt-sign = { git = "https://github.com/genkipool/radixdlt-rust-sdk" }  # aún no está en crates.io
```

## Firmar

```rust
use radixdlt_sign::{sha256_hex, SignedFile, Statement};

let contract = SignedFile { name: "contract.pdf".into(), sha256: sha256_hex(file)? };
let statement = Statement::new("document", vec![contract], Default::default())?;
```

Pide a la billetera una prueba de cuenta con `statement.digest()` como desafío, por ejemplo con
[`radixdlt-connect-auto`](../connect-auto). Pon la respuesta de cada cuenta en un `Signature` y guarda
`SignedStatement::new(statement, signatures)?.to_value()` como fichero JSON junto a los ficheros
firmados.

## Comprobar

```rust
use radixdlt_sign::SignedStatement;

let signed = SignedStatement::from_value(&json)?;
signed.verify("document", &[trust])?;                  // lo firmaron, para esto, cuentas de confianza
signed.statement().check("contract.pdf", file)?;       // y este es el fichero que firmaron
```

Haz las dos comprobaciones: `verify` no mira los ficheros y `check` no mira quién firmó. `Trust` lleva
las cuentas que aceptas, cuántas de ellas tienen que firmar, y la dApp y el origen para los que firman.

## Versiones de un programa

`release` es para un programa que se actualiza solo. La firma cubre también el producto, la versión y el
commit, y `may_install` se niega a volver a una versión más antigua, salvo que el usuario pida la que
estaba instalada antes. El [ejemplo](examples/release.rs) enseña las dos partes, con una clave de prueba
en lugar de una billetera:

```sh
cargo run -p radixdlt-sign --example release
```

La firma protege a quien ya tiene el programa. No protege una primera instalación si el instalador sale
del mismo sitio que los ficheros: quien pueda cambiar allí los ficheros puede cambiar también el
instalador.

## Certificados de Radix Seal

`seal` lee los ficheros `.radixsig.json` que escribe Radix Seal, y dice de cada firma si es válida, si es
falsa o si no se puede comprobar sin consultar el ledger.

## Qué hay que saber antes de usarlo

- **Usa un origen en el que nadie inicie sesión.** Un inicio de sesión con ROLA se firma igual. Si un
  sitio usara ese mismo origen para iniciar sesión, podría pedir la huella de una declaración como si
  fuera un inicio de sesión.
- **La cuenta tiene que conservar su clave original.** La comprobación se hace sin conexión, así que no ve
  si la cuenta cambió en el ledger las claves de su propietario.
- **Pide las firmas solo desde un ordenador de confianza.** La billetera no enseña ni los ficheros ni la
  huella, solo que una dApp pide una prueba de la cuenta. Un ordenador controlado por otra persona
  podría pedir la firma de otros ficheros.

El formato exacto, para escribir o comprobar firmas desde otro lenguaje, está en
[`docs/SPEC.es.md`](docs/SPEC.es.md).

## Licencia

Publicado bajo MIT o Apache-2.0, a tu elección.
