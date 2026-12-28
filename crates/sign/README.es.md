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

`file` es cualquier cosa que se pueda leer, como un `File` abierto. Pide a la billetera una prueba de
cuenta con `statement.digest()` como desafío, por ejemplo con [`radixdlt-connect-auto`](../connect-auto).
Pon la respuesta de cada cuenta en un `Signature` y guarda
`SignedStatement::new(statement, signatures)?.to_value()` como fichero JSON junto a los ficheros firmados.

## Comprobar

```rust
use radixdlt_sign::SignedStatement;

let signed = SignedStatement::from_value(&json)?;
signed.verify("document", &[trust])?;                  // lo firmaron, para esto, cuentas de confianza
signed.statement().check("contract.pdf", file)?;       // y este es el fichero que firmaron
```

`json` es el fichero guardado, como `serde_json::Value`. Haz las dos comprobaciones: `verify` no mira los
ficheros y `check` no mira quién firmó. Cuando `verify` rechaza, `signed.explain(&trust)` dice por qué no
cuenta cada firma, y `signed.ignored()`, cuántas se han dejado fuera porque esta versión no sabe leerlas.

`Trust` lleva la red, las cuentas que aceptas, cuántas de ellas tienen que firmar, y la dApp y el
origen para los que firman.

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
instalador. Tampoco avisa al programa de que hay una versión más nueva: un servidor puede ocultarla.

## Certificados de Radix Seal

`seal` lee los ficheros `.radixsig.json` que escribe Radix Seal, y dice de cada firma si es válida, si es
falsa o si no se puede comprobar sin consultar el ledger. Se ha probado con certificados hechos por el
código de Radix Seal y claves de prueba, y todavía no con uno firmado por una billetera real.

## Qué hay que saber antes de usarlo

- **Usa un origen en el que nadie inicie sesión.** Un inicio de sesión con la Radix Wallet (ROLA) se
  firma igual. Si un sitio usara ese mismo origen para iniciar sesión, podría pedir la huella de una
  declaración como si fuera un inicio de sesión.
- **Cambiar las claves de la cuenta en el ledger no anula la clave original.** La comprobación se hace
  sin conexión: acepta siempre la clave original y nunca las nuevas. Si te roban la clave original, deja
  de confiar en esa cuenta: quítala de `Trust` y publica ese cambio.
- **Pide las firmas solo desde un ordenador de confianza.** La billetera no enseña ni los ficheros ni la
  huella, solo que una dApp pide una prueba de la cuenta. Un ordenador controlado por otra persona
  podría pedir la firma de otros ficheros.

El formato exacto, para escribir o comprobar firmas desde otro lenguaje, está en
[`docs/SPEC.es.md`](docs/SPEC.es.md).

## Licencia

Publicado bajo MIT o Apache-2.0, a tu elección.
