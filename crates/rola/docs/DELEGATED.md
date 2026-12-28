# Delegated ROLA v1 — Specification

***English** · [Español](DELEGATED.es.md)*

Status: reflects `crates/rola/src/{delegation,signed,canonical}.rs`. The test vectors are in
[`tests/vectors/delegated-v1.json`](../tests/vectors/delegated-v1.json). This crate and PamAuthority's
verifier check them and give the same results.

Radix signs with Ed25519 (or secp256k1). A TPM 2.0, Apple's Secure Enclave and passkeys (WebAuthn) sign
with **P-256** instead. The key of a TPM or of the Secure Enclave cannot leave the hardware, but some
passkeys are copied to other devices of their owner.

Delegated ROLA makes it possible to use a P-256 key with Radix addresses. An account key and an identity key
sign, one single time, a text that says that the P-256 key answers for the address of the account and for the
address of the identity. The account key and the identity key are then destroyed. The signed text is the
*delegation certificate*.

---

## 1. Flow

```mermaid
sequenceDiagram
  participant D as Device (installer)
  participant H as Hardware (TPM / Enclave / passkey)
  participant V as Verifier
  D->>H: create a P-256 key
  H-->>D: public key (SEC1, compressed)
  D->>D: create the account and identity Ed25519 keys in memory
  D->>D: sign the certificate with both keys, then erase them
  Note over D: the certificate is public, nothing secret is stored
  V->>D: challenge (as in ROLA)
  D->>H: sign the ROLA message (a person gives fingerprint or PIN, an agent does not)
  H-->>D: P-256 signature
  D->>V: certificate and signature
  V->>V: check the certificate, then the signature
```

An *agent* is a program that signs without a person taking part.

## 2. The delegation certificate

```json
{
  "v": 1,
  "network": 2,
  "account": "account_tdx_2_…",
  "identity": "identity_tdx_2_…",
  "delegate": { "alg": "p256", "key": "<hex>" },
  "kind": "tpm",
  "subject": "agent",
  "purposes": ["login", "kube"],
  "label": "eva",
  "device": "eva-laptop",
  "createdAt": 1760000000,
  "signatures": {
    "account": { "publicKey": "<hex>", "signature": "<hex>" },
    "identity": { "publicKey": "<hex>", "signature": "<hex>" }
  }
}
```

| Field | What it holds |
|---|---|
| `v` | The number `1` |
| `network` | The network of the two addresses: `1` is Mainnet, `2` is Stokenet |
| `account`, `identity` | The two addresses that the P-256 key answers for |
| `delegate` | `alg` is `"p256"`; `key` is the public key, a compressed SEC1 point of 33 bytes, in hex |
| `kind` | Where the P-256 key is: `"tpm"`, `"secure-enclave"` or `"webauthn"` |
| `rpId` | The WebAuthn relying party: the site or the program that the key was created for, such as `pam.example`. Only with `"webauthn"`, and then it is required |
| `subject` | Who signs: `"person"` or `"agent"` |
| `purposes` | What the agent may sign for ([section 4](#4-verification-verify_signed)). Only with `"agent"`, and then it is required |
| `label` | The name of the person or of the agent, for example their user name in the operating system |
| `device` | The name of the device |
| `createdAt` | When it was created, in Unix seconds: an integer, `0` or greater |
| `attestation` | Optional: what the hardware states about the key, as text. `verify_signed` does not check it |
| `signatures` | One signature by the account key and one by the identity key. `publicKey` (32 bytes) and `signature` (64 bytes) are Ed25519, in hex |

Hex, including that of the signature in [section 3](#3-the-delegated-proof), is written in lower case: upper
case is refused. A field that is not needed is left out: with the value `null` it is refused.

**Signed bytes**

```
digest = blake2b_256( "pamauthority-delegation/v1\n" ‖ canonical(certificate without "signatures") )
```

`canonical` is the JSON text, in UTF-8, with the keys of every object, at any depth, sorted by UTF-16 code
units (the default `sort()` of JavaScript), without spaces, and with strings escaped as `JSON.stringify`
does it. Numbers are integers from -(2^53 - 1) to 2^53 - 1, written without a point or an exponent; any other
number makes the certificate invalid. A zero with a minus sign (`-0`), or a text with half of a surrogate
pair, such as `"\ud800"`, makes the certificate invalid too.

**A certificate is valid if all of this is true:**

1. it has the fields of the table and no others, `v` is `1` and `alg` is `"p256"`;
2. `rpId` is there only if `kind` is `"webauthn"`, and `purposes` only if `subject` is `"agent"`; in those
   cases they cannot be missing;
3. `delegate.key` is a valid P-256 point and starts with `02` or `03`;
4. `Ed25519.verify_strict(signatures.account.publicKey, digest)` accepts the account signature, and
   `virtual_account_address(publicKey, network)` is `account`;
5. the same for the identity signature, with `virtual_identity_address` and `identity`.

The address of a public key is the bech32m encoding of 30 bytes: a type byte (`0x51` for an account, `0x52`
for an identity) and the last 29 bytes of the Blake2b-256 of the public key. The prefix is `account_rdx` or
`identity_rdx` on Mainnet, and `account_tdx_2_` or `identity_tdx_2_` on Stokenet.

The text `pamauthority-delegation/v1`, which goes before the JSON in the signed bytes, keeps a certificate
from being mistaken for a ROLA message: what is hashed for a ROLA message starts with the byte `R`.

**A certificate does not expire.** To cancel it, stop accepting its two addresses: take them off the
verifier's list of allowed addresses or, if access depends on an on-ledger badge, burn that badge.

## 3. The delegated proof

It takes the place of the wallet's `{publicKey, signature}` in the `proof` of an account and in the
`proof` of a persona. The same object can serve for both.

With `tpm` and `secure-enclave`:

```json
{ "curve": "delegated", "delegation": { … }, "signature": "<hex>" }
```

With `webauthn`:

```json
{
  "curve": "delegated",
  "delegation": { … },
  "webauthn": {
    "authenticatorData": "<base64url>",
    "clientDataJSON": "<base64url>",
    "signature": "<base64url>"
  }
}
```

`delegation` is the whole certificate, with its `signatures`. A proof with both `signature` and `webauthn` is
refused.

| `kind` | `signature` | Signed bytes (ECDSA P-256 with SHA-256) |
|---|---|---|
| `tpm`, `secure-enclave` | `r ‖ s`, 64 bytes in hex. `s` must be low, at most half the order of the curve | The ROLA message |
| `webauthn` | DER. A high `s` is accepted too | `authenticatorData ‖ SHA-256(clientDataJSON)` |

The three base64url values are written **without padding** (no `=` at the end). The last character may
have leftover bits, which belong to no byte: those bits must be zero, or the value is refused.

The ROLA message is the 32 bytes of the [ROLA specification](SPEC.md):
`blake2b_256("R" ‖ challenge ‖ len(dApp) ‖ dApp ‖ origin)`.

**With WebAuthn**, the verifier also requires:

- `authenticatorData` has at least 37 bytes, and the first 32 are `SHA-256(rpId)`;
- the flags are the next byte, number 33. **UP** (`0x01`) and **UV** (`0x04`) must be set: the person was
  there and gave fingerprint or PIN;
- in `clientDataJSON`, `type` is `"webauthn.get"`, `challenge` is the ROLA message in base64url without
  padding, `origin` is the origin of the request, and `crossOrigin` is not `true`.

If the flag `BE` (`0x08`) is set, the passkey can be copied to other devices. The signature is still
accepted, and `verify_signed` returns `backup_eligible` as `true`: the program that calls `verify_signed`
decides whether to admit passkeys that can be copied.

## 4. Verification: `verify_signed`

```text
verify_signed(address, holder: Account | Identity, proof, request{challenge, dApp, origin, network, purpose})
  → Wallet | Delegated{ delegation, backup_eligible }
```

A proof without `"curve": "delegated"` is a wallet proof, and is checked as in ROLA. A delegated proof is
accepted if all of this is true:

1. the certificate is valid ([section 2](#2-the-delegation-certificate));
2. its `network` is the network of the request;
3. its `account` or its `identity`, whichever `holder` says, is `address`;
4. if `subject` is `"agent"`, `purposes` includes the `purpose` of the request, which is neither `web` nor
   `approve`: those two are only for people;
5. the P-256 signature is correct ([section 3](#3-the-delegated-proof)).

`purpose` says what the signature opens. Each verifier chooses its own names for `purpose`, except `web`
and `approve`. PamAuthority, the access control system for which this format was made, uses these:

| `purpose` | What it opens |
|---|---|
| `login` | A machine: ssh, console, `sudo` or Windows |
| `web` | The web panel of PamAuthority, and the applications that people sign in to with PamAuthority |
| `approve` | The approval of another person's request, or of a change to the company |
| `net` | A router or other network device |
| `kube` | Kubernetes |
| `aws` | AWS |
| `mcp` | The MCP server of PamAuthority |

## 5. Security notes

- The two Ed25519 keys exist only while the certificate is being signed, in memory that is then erased.
  Nothing secret is ever written: the certificate is public, and the P-256 key does not leave the hardware.
  The exception is passkeys that are copied to other devices (flag `BE`, [section 3](#3-the-delegated-proof)).
- A signature is valid only for its challenge, its dApp and its origin, because the ROLA message includes all
  three. The verifier must accept each challenge only once and only for a short time: `verify_signed` does not
  remember the challenges already used, and with the same challenge it accepts the same signature again.
- The device decides who may ask the hardware to sign, and this format does not cover it. A person gives
  fingerprint or PIN. For an agent, the device can limit which service asks, for which purposes and how
  often, and require that the way the system starts has not changed since the key was created.
- A delegated signature is valid **only for programs that understand delegated ROLA**. It cannot sign
  Radix transactions.
