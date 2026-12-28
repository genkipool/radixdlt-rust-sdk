# radixdlt-sign

Files signed with a Radix Wallet, off the ledger: no transaction, no fee and no key file to look
after. What is signed always says what the signature is for, so the signature of a document is
never accepted as the signature of a software release.

- `Statement`, `SignedStatement`, `Trust`: sign any files with one or several accounts, and check
  offline that enough of the accounts you trust did.
- `release`: signed software releases, and the rule against going back to an older version.
- `seal`: reads the certificates that Radix Seal writes (`.radixsig.json`).

Not published on crates.io yet.

## License

Licensed under either of MIT or Apache-2.0 at your option.
