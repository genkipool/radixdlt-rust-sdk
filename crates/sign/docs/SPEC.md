# radixdlt-sign: format of a signed statement

***English** · [Español](SPEC.es.md)*

What a program in another language needs to write these signatures or to check them. Version 1.

## 1. The file

One JSON object with two keys and no other:

```json
{
  "statement": {
    "v": 1,
    "kind": "radixdlt-sign",
    "purpose": "release",
    "files": [{ "name": "example-linux.tar.gz", "sha256": "221dd9a7…" }],
    "details": { "product": "example", "version": "1.3.0", "commit": "3ddc15d0…" }
  },
  "signatures": [
    {
      "account": "account_tdx_2_…",
      "dapp": "account_tdx_2_…",
      "origin": "https://releases.example.test",
      "proof": { "curve": "curve25519", "publicKey": "ea4a6c63…", "signature": "75189c45…" }
    }
  ]
}
```

A complete one is in [`tests/vectors/release.json`](../tests/vectors/release.json). It is signed with a
test key: 32 bytes of value 7.

## 2. The statement

These five keys and no other. A statement that breaks a rule is refused, not corrected.

| Key | Rule |
|---|---|
| `v` | The number `1` |
| `kind` | `radixdlt-sign` |
| `purpose` | What the signature is for: a lower-case letter, then lower-case letters, digits or hyphens; 64 characters at most |
| `files` | From 1 to 256 objects with `name` and `sha256` and nothing else, in order of the bytes of `name`, without repeated names |
| `details` | An object with whatever else the signature must cover, or `{}`; 16,384 bytes at most as canonical JSON, and 64 levels at most of objects or lists one inside another; `details` itself is the first level |

`name` is a file name, or a path with `/` under the folder of the files. It has 200 bytes at most in
UTF-8. Each of its parts, between one `/` and the next, follows these rules:

- it is not empty, it does not start with a dot and it does not end with a dot or a space;
- it has none of these characters: `\ : * ? " < > |`;
- it has no control characters (U+0000 to U+001F and U+007F to U+009F), and none of those that are not
  seen or that change the order of the text: U+00AD, U+034F, U+061C, U+115F to U+1160, U+17B4 to U+17B5,
  U+180B to U+180F, U+200B to U+200F, U+2028 to U+202E, U+2060 to U+206F, U+3164, U+FE00 to U+FE0F, U+FEFF,
  U+FFA0, U+FFF0 to U+FFFB, U+1BCA0 to U+1BCA3, U+1D173 to U+1D17A and U+E0000 to U+E0FFF;
- it is not a device of Windows. Take the text before the first dot, without the spaces (U+0020) at its
  end: it is not `CON`, `PRN`, `AUX`, `NUL`, `CONIN$` or `CONOUT$`, nor `COM` or `LPT` followed by one digit
  or by `¹`, `²` or `³`, in upper or lower case.

`sha256` is 64 characters of lower-case hex.

## 3. What the wallet signs

```text
digest = SHA-256( "radixdlt-sign/v1|" followed by the statement as canonical JSON )
```

Canonical JSON is the JSON text with no spaces or line breaks, in UTF-8, where:

- the keys of every object are in order of their UTF-16 code units, the order of JavaScript's `sort()`;
- text is escaped as `JSON.stringify` does it. A text with half of a surrogate pair, such as `"\ud800"`,
  is refused;
- numbers are integers from -9,007,199,254,740,991 to 9,007,199,254,740,991, those that JavaScript reads
  exactly. One outside that range, or written with decimals or an exponent, is refused. A zero with a
  minus sign, such as `-0` or `-0.0`, is refused too.

Some JSON readers do not keep how a number was written: `JSON.parse` turns `1.0` into `1`, and `serde_json`
before version 1.0.152, with its option `arbitrary_precision`, turns `-0` into `0`. A program that uses them
accepts the file, and the digest is the one of `1` or `0`. That conversion does not let anybody change what
was signed: the program uses the same number from which it calculates the digest.

If an object of the file repeats a key, the last one counts, as in `JSON.parse`.

The digest, in hex, is the challenge of a ROLA account proof. The bytes that the wallet signs for that
digest are in the [ROLA specification](../../rola/docs/SPEC.md).

To calculate the digest of the example file without this library, from the folder `crates/sign`:

```sh
{ printf 'radixdlt-sign/v1|'; jq -cSj .statement tests/vectors/release.json; } | sha256sum
```

It gives `36cd428ff2065795e5cdbb217f6ebef8f22f6ead7a225986b3158b3d58e55892`. `jq` gives canonical JSON
for this file, but not for every one: it orders the keys in another way if they have certain
characters outside ASCII, and it accepts numbers with decimals.

## 4. The signatures

64 at most, counting those that are ignored; a file with more is refused. Each one is a wallet's answer
for one account, with the dApp and the origin for which the answer was asked. `publicKey` and `signature`
are hex, in upper or lower case. Other keys in a signature or in its `proof` are ignored.

A signature with another `curve`, or with a value that is missing or is not text, is ignored and does
not count. So a later version can add other kinds of signature, and the programs that read version 1 keep
working.

## 5. When it is accepted

Whoever checks decides beforehand the purpose, and one or several lists of trusted accounts. Each list
has a network, a dApp, an origin and how many accounts must sign, at least one.

The signed statement is accepted if all of this is true:

1. The statement follows section 2.
2. `purpose` is the expected one.
3. For ONE of the lists, enough different accounts of the list have a valid signature. A signature is
   valid if its dApp and origin are those of the list, the ROLA proof is correct for the digest, and the
   account's address on the network of the list is the one its public key gives. Accounts of two lists are not
   added together.

The address of a public key is the bech32m encoding of 30 bytes: `0x51` and the last 29 bytes of the
Blake2b-256 of the public key. Its prefix is `account_rdx` on Mainnet (network 1) and `account_tdx_2_` on
Stokenet (network 2).

An accepted statement says nothing yet about the files received: before using each file, check that it has
the SHA-256 that the statement gives for its name.

## 6. Releases of a program

A statement with purpose `release` and exactly these three `details`:

| Key | Rule |
|---|---|
| `product` | The product, written with the rules of `purpose` |
| `version` | `MAJOR.MINOR.PATCH`, three numbers up to 4,294,967,295 without leading zeros or `v` |
| `commit` | The git commit the files were built from: 40 or 64 characters of lower-case hex |

The product must be the expected one. A version older than the installed one is refused, unless the
user asks to go back and it is the version that was installed just before.
