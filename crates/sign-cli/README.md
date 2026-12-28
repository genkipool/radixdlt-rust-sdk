# radix-sign

***English** · [Español](README.es.md)*

Signs files with the Radix Wallet on your phone, and checks those signatures. Signing sends no
transaction and costs no fee, and there is no key file to look after: the key stays on the phone.

It is the command-line program of [`radixdlt-sign`](../sign). The format of the signature, and
[what to know before using it](../sign/README.md#what-to-know-before-using-it), are there.

## Install

```sh
cargo install --git https://github.com/genkipool/radixdlt-rust-sdk radixdlt-sign-cli
```

## Sign

1. **Pair the phone**, once. Scan the QR in the Radix Wallet (Settings → Linked Connectors → Link New
   Connector):

   ```sh
   radix-sign pair
   ```

2. **Say whose signature counts**, in a file such as `trust.json`. Whoever checks the signature needs the
   same file:

   ```json
   {
     "network": 1,
     "dapp": "account_rdx…",
     "origin": "https://releases.example.org",
     "accounts": ["account_rdx…"]
   }
   ```

   `network` is 1 for Mainnet and 2 for Stokenet. `dapp` is the account of your dApp definition, and
   `origin` is a website that it claims: the wallet refuses to sign when they do not match, unless its
   developer mode is on.

3. **Sign.** The program shows what it is about to ask for, and the wallet asks which account signs:

   ```sh
   radix-sign files --trust trust.json --purpose document contract.pdf
   radix-sign release --trust trust.json --product example --release 1.2.3 \
     --commit "$(git rev-parse HEAD)" example-linux.tar.gz
   ```

   The signature is written as `signed.json`, in the folder of the files. If the account is not in the
   list, or the signature is not of those files, nothing is written.

## Check

`verify` needs no phone and no connection. It checks who signed, what for, and every file that the
signature covers, which must be in the same folder as `signed.json`:

```sh
radix-sign verify --trust trust.json --purpose document
radix-sign verify --trust trust.json --product example
```

It ends with an error if anything does not match.

## Where the paired phone is kept

In `radix-sign/connector.json`, in your configuration folder (`~/.config` on Linux). To keep it elsewhere,
set `RADIX_SIGN_HOME`. That file lets a program send requests to your phone; it cannot sign anything
without you.

## License

Licensed under either of MIT or Apache-2.0 at your option.
