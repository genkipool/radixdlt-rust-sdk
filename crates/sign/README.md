# radixdlt-sign

***English** · [Español](README.es.md)*

Sign files with a Radix Wallet, and check those signatures offline. Signing sends no transaction
and pays no fee, and there is no key file to look after: the key stays in the wallet.

What the wallet signs includes what the signature is for. So the signature of a document is never
accepted as the signature of a software release.

```toml
[dependencies]
radixdlt-sign = { git = "https://github.com/genkipool/radixdlt-rust-sdk" }  # not on crates.io yet
```

## Sign

```rust
use radixdlt_sign::{sha256_hex, SignedFile, Statement};

let contract = SignedFile { name: "contract.pdf".into(), sha256: sha256_hex(file)? };
let statement = Statement::new("document", vec![contract], Default::default())?;
```

`file` is anything that can be read, such as an open `File`. Ask the wallet for an account proof with
`statement.digest()` as the challenge, for example with [`radixdlt-connect-auto`](../connect-auto). Put
each account's answer in a `Signature`, and save
`SignedStatement::new(statement, signatures)?.to_value()` as a JSON file beside the signed files.

## Check

```rust
use radixdlt_sign::SignedStatement;

let signed = SignedStatement::from_value(&json)?;
signed.verify("document", &[trust])?;                  // signed by accounts you trust, for this
signed.statement().check("contract.pdf", file)?;       // and this is the file they signed
```

`json` is the saved file as a `serde_json::Value`. Make both checks: `verify` does not look at the files,
and `check` does not look at who signed. When `verify` refuses, `signed.explain(&trust)` says why each
signature does not count, and `signed.ignored()` how many were left out because this version cannot read
them.

`Trust` holds the network, the accounts you accept, how many of them must sign, and the dApp and
origin they sign for.

## Software releases

`release` is for a program that updates itself. The signature also covers the product, the version
and the commit, and `may_install` refuses to go back to an older version unless the user asks for
the one installed before. The [example](examples/release.rs) shows both sides, with a test key
instead of a wallet:

```sh
cargo run -p radixdlt-sign --example release
```

A signature protects whoever already has the program. It does not protect a first installation if
the installer comes from the same place as the files: whoever can change the files there can also
change the installer. Nor does it tell the program that a newer version exists: a server can hide it.

## Radix Seal certificates

`seal` reads the `.radixsig.json` files that Radix Seal writes, and says for each signature whether
it is valid, false, or cannot be checked without the ledger. It has been tested with certificates made by
the code of Radix Seal and test keys, and not yet with one signed by a real wallet.

## What to know before using it

- **Use an origin where nobody logs in.** A login with a Radix Wallet (ROLA) is signed the same way. If a
  site used the same origin for its logins, it could ask for the digest of a statement as if it were a
  login.
- **Changing the keys of the account on the ledger does not cancel the original key.** The check is
  offline: it always accepts the original key and never the new ones. If the original key is stolen,
  stop trusting that account: take it out of `Trust` and publish that change.
- **Ask for signatures only from a computer you trust.** The wallet shows neither the files nor the
  digest, only that a dApp asks for a proof of the account. A computer controlled by someone else
  could ask for the signature of other files.

The exact format, to write or check signatures from another language, is in
[`docs/SPEC.md`](docs/SPEC.md).

## License

Licensed under either of MIT or Apache-2.0 at your option.
