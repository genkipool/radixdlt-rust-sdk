# radix-sign

***English** · [Español](README.es.md)*

Signs files with the Radix Wallet on your phone, and checks those signatures. Signing sends no
transaction and costs no fee, and there is no key file to look after: the key stays on the phone.

It is the command-line program of [`radixdlt-sign`](../sign). The format of the signature, and
[what to know before using it](../sign/README.md#what-to-know-before-using-it), are there.

## Install

```sh
cargo install --locked --git https://github.com/genkipool/radixdlt-rust-sdk radixdlt-sign-cli
```

The installation needs Rust 1.91 or later.

## Sign

1. **Pair the phone**, once. Scan the QR in the Radix Wallet (Settings → Linked Connectors → Link New
   Connector):

   ```sh
   radix-sign pair
   ```

2. **Say whose signature counts**, in a file such as `trust.json`. One of these accounts has to sign, and
   whoever checks the signature needs the same file:

   ```json
   {
     "network": 1,
     "dapp": "account_rdx…",
     "origin": "https://releases.example.org",
     "accounts": ["account_rdx…"]
   }
   ```

   - `network` is 1 for Mainnet and 2 for Stokenet.
   - `dapp` is your [dApp definition](https://docs.radixdlt.com/docs/dapp-definition-setup/): the account
     that stands for your project on the ledger.
   - `origin` is the website of your project. The dApp definition has to name the website in
     `claimed_websites`, and the website has to name the dApp definition in its `/.well-known/radix.json`. If
     either is missing, the wallet does not sign.
   - `accounts` are the accounts that may sign. Each one needs an Ed25519 key, which every account created in
     the Radix Wallet has; those that come from the Olympia network do not.

   To try the program without a website, turn on Developer Mode in the wallet.

3. **Sign.** The program shows what it is about to ask for, and the wallet asks which account signs:

   ```sh
   radix-sign files --trust trust.json --purpose document contract.pdf
   radix-sign release --trust trust.json --product example --release 1.2.3 \
     --commit "$(git rev-parse HEAD)" example-linux.tar.gz
   ```

   Each command writes its signature as `signed.json`, in the folder of the files, so keep each set of files
   in its own folder: a second signature in the same one needs `--replace`, and the first is lost. If the
   account is not in the list, or the signature is not of those files, nothing is written.

## Check

`verify` needs no phone and no connection. It checks who signed, what for, and every file that the
signature covers, which must be in the same folder as `signed.json`:

```sh
radix-sign verify --trust trust.json --purpose document
radix-sign verify --trust trust.json --product example
radix-sign verify --trust trust.json --product example --release 1.2.3 downloads/signed.json
```

It ends with an error if anything does not match. Two things are up to whoever checks:

- **Where `trust.json` comes from.** Get it once from whoever signs, by another way than the files, and keep
  it. If it is downloaded with the files, whoever can change the files can also change the list, and `verify`
  accepts the changed files.
- **Which version it is.** `--product` accepts any signed version, also an old one. Say which one you expect
  with `--release`, or look at the `version` that `verify` shows.

## The paired phones

They are kept in `radix-sign/connector.json`, in your configuration folder (`~/.config` on Linux). To
keep them elsewhere, set `RADIX_SIGN_HOME`. Do not share that file: with it, a program can send requests to
your phone, although nothing is signed until you accept.

To stop using a phone, or if you lose it:

```sh
radix-sign unpair
```

This command removes the phone from this computer. If you still have the phone, remove the connector in its Radix Wallet
too, in Settings → Linked Connectors: the official wallet does not remove it by itself.

To pair several phones, give each one a name with `radix-sign pair --name NAME`. Then `--phone NAME` says
which one has to sign, and `radix-sign unpair --name NAME` removes it.

## Language

The help and the messages are in Spanish if the system is, and in English otherwise. To choose, set
`RADIXDLT_LANG` to `es` or `en`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
