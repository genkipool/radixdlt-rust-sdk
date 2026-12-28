# Delegated ROLA v1 — Specification

***English** · [Español](DELEGATED.es.md)*

Status: reflects `crates/rola/src/{delegation,signed,canonical}.rs`. The test vectors are in
[`tests/vectors/delegated-v1.json`](../tests/vectors/delegated-v1.json). This crate and PamAuthority's
verifier in TypeScript check them and give the same results.

Radix signs with Ed25519 (or secp256k1). The security hardware that comes with computers and phones,
such as a TPM 2.0, Apple's Secure Enclave or a passkey (WebAuthn), signs with **P-256** and does not let
the key out. Delegated ROLA joins the two: an account key and an identity key of Radix sign **once** that
a P-256 key answers for their two addresses, and are then destroyed. The signed text is the *delegation
certificate*.

---

## 1. Flow

```mermaid
sequenceDiagram
  participant D as Device (installer)
  participant H as Hardware (TPM / Enclave / passkey)
  participant V as Verifier
  D->>H: create a P-256 key that cannot be exported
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

An *agent* is a program that signs by itself.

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
| `rpId` | The WebAuthn relying party. Only with `"webauthn"`, and then it is required |
| `subject` | Who signs: `"person"` or `"agent"` |
| `purposes` | What the agent may sign for ([section 4](#4-verification-verify_signed)). Only with `"agent"`, and then it is required |
| `label` | The user name in the operating system, or the name in the invitation |
| `device` | The name of the device |
| `createdAt` | When it was created, in Unix seconds |
| `attestation` | Optional: what the hardware states about the key, as text. `verify_signed` does not check it |
| `signatures` | One signature by the account key and one by the identity key. `publicKey` (32 bytes) and `signature` (64 bytes) are Ed25519, in hex |

**Signed bytes**

```
digest = blake2b_256( "pamauthority-delegation/v1\n" ‖ canonical(certificate without "signatures") )
```

`canonical` is the JSON text with the keys of every object, at any depth, sorted by UTF-16 code units
(the default `sort()` of JavaScript), without spaces, and with strings escaped as `JSON.stringify` does
it. Numbers are integers from -(2^53 - 1) to 2^53 - 1; any other number makes the certificate invalid.

**A certificate is valid if all of this is true:**

1. it has the fields of the table and no others, `v` is `1` and `alg` is `"p256"`;
2. `rpId` is there only if `kind` is `"webauthn"`, and `purposes` only if `subject` is `"agent"`; in those
   cases they cannot be missing;
3. `delegate.key` is a valid P-256 point;
4. `Ed25519.verify_strict(signatures.account.publicKey, digest)` accepts the account signature, and
   `virtual_account_address(publicKey, network)` is `account`;
5. the same for the identity signature, with `virtual_identity_address` and `identity`.

The text before the JSON keeps a certificate from being mistaken for a ROLA message: what is hashed for a
ROLA message starts with the byte `R`.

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

`delegation` is the whole certificate, with its `signatures`.

| `kind` | `signature` | Signed bytes (ECDSA P-256 with SHA-256) |
|---|---|---|
| `tpm`, `secure-enclave` | `r ‖ s`, 64 bytes in hex. `s` must be low, at most half the order of the curve | The ROLA message |
| `webauthn` | DER. A high `s` is accepted too | `authenticatorData ‖ SHA-256(clientDataJSON)` |

The three base64url values are written **without padding** (no `=` at the end).

The ROLA message is the 32 bytes of the [ROLA specification](SPEC.md):
`blake2b_256("R" ‖ challenge ‖ len(dApp) ‖ dApp ‖ origin)`.

**With WebAuthn**, the verifier also requires:

- the first 32 bytes of `authenticatorData` are `SHA-256(rpId)`;
- its flags **UP and UV** are set: the person was there and gave fingerprint or PIN;
- in `clientDataJSON`, `type` is `"webauthn.get"`, `challenge` is the ROLA message in base64url without
  padding, `origin` is the origin of the request, and `crossOrigin` is not `true`.

If the flag `BE` is set (the passkey can be copied to other devices), the signature is accepted and
`verify_signed` says so in `backup_eligible`: each company decides if that is good enough.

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

`purpose` says what the signature opens. Each verifier chooses its own names, except `web` and `approve`.
PamAuthority, the access control system for which this format was made, uses these:

| `purpose` | What it opens |
|---|---|
| `login` | A machine: ssh, console or Windows |
| `web` | The web panel of PamAuthority |
| `approve` | The approval of another person's request |
| `net` | A router or other network device |
| `kube` | Kubernetes |
| `aws` | AWS |
| `mcp` | The MCP server of PamAuthority |

## 5. Security notes

- The two Ed25519 keys exist only while the certificate is being signed, in memory that is then erased.
  Nothing secret is ever written: the certificate is public, and the P-256 key cannot leave the hardware.
- A signature cannot be used again, nor on another site or in another dApp: the ROLA message prevents it,
  because it includes the challenge, the dApp and the origin.
- The device decides who may ask the hardware to sign, and this format does not cover it. A person gives
  fingerprint or PIN. For an agent, the device can limit which service asks, for which purposes and how
  often, and require that the system started without changes.
- A delegated signature is valid **only for programs that understand delegated ROLA**. It cannot sign
  Radix transactions.
