# ROLA delegado v1 — Especificación

*[English](DELEGATED.md) · **Español***

Estado: refleja `crates/rola/src/{delegation,signed,canonical}.rs`. Los vectores de prueba están en
[`tests/vectors/delegated-v1.json`](../tests/vectors/delegated-v1.json). Este crate y el verificador de
PamAuthority los comprueban y dan los mismos resultados.

Radix firma con Ed25519 (o secp256k1). En cambio, un TPM 2.0, el Secure Enclave de Apple y las passkeys
(WebAuthn) firman con **P-256**. La clave de un TPM o del Secure Enclave no puede salir del hardware, pero
algunas passkeys se copian a otros dispositivos de su dueño.

El ROLA delegado permite usar una clave P-256 con direcciones de Radix. Una clave de cuenta y una clave de
identidad firman, una sola vez, un texto que dice que la clave P-256 responde por la dirección de la cuenta
y por la de la identidad. Después, la clave de cuenta y la clave de identidad se destruyen. El texto
firmado es el *certificado de delegación*.

---

## 1. Flujo

```mermaid
sequenceDiagram
  participant D as Equipo (instalador)
  participant H as Hardware (TPM / Enclave / passkey)
  participant V as Verificador
  D->>H: crea una clave P-256
  H-->>D: clave pública (SEC1, comprimida)
  D->>D: crea en memoria las claves Ed25519 de cuenta e identidad
  D->>D: firma el certificado con las dos claves y las borra
  Note over D: el certificado es público, no se guarda nada secreto
  V->>D: desafío (como en ROLA)
  D->>H: firma el mensaje ROLA (una persona pone huella o PIN, un agente no)
  H-->>D: firma P-256
  D->>V: certificado y firma
  V->>V: comprueba el certificado y después la firma
```

Un *agente* es un programa que firma sin que intervenga una persona.

## 2. El certificado de delegación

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

| Campo | Qué lleva |
|---|---|
| `v` | El número `1` |
| `network` | La red de las dos direcciones: `1` es Mainnet, `2` es Stokenet |
| `account`, `identity` | Las dos direcciones por las que responde la clave P-256 |
| `delegate` | `alg` es `"p256"`; `key` es la clave pública, un punto SEC1 comprimido de 33 bytes, en hexadecimal |
| `kind` | Dónde está la clave P-256: `"tpm"`, `"secure-enclave"` o `"webauthn"` |
| `rpId` | El *relying party* de WebAuthn: el sitio o el programa para el que se creó la clave, como `pam.example`. Solo con `"webauthn"`, y entonces es obligatorio |
| `subject` | Quién firma: `"person"` (una persona) o `"agent"` (un agente) |
| `purposes` | Para qué puede firmar el agente ([apartado 4](#4-verificación-verify_signed)). Solo con `"agent"`, y entonces es obligatorio |
| `label` | El nombre de la persona o del agente, por ejemplo el de su usuario en el sistema operativo |
| `device` | El nombre del equipo |
| `createdAt` | Cuándo se creó, en segundos Unix: un entero, `0` o mayor |
| `attestation` | Opcional: lo que el hardware declara sobre la clave, como texto. `verify_signed` no lo comprueba |
| `signatures` | Una firma de la clave de cuenta y otra de la de identidad. `publicKey` (32 bytes) y `signature` (64 bytes) son Ed25519, en hexadecimal |

El hexadecimal, también el de la firma del [apartado 3](#3-la-prueba-delegada), se escribe en minúsculas: en
mayúsculas se rechaza. Un campo que no hace falta no se pone: con el valor `null` se rechaza.

**Bytes firmados**

```
digest = blake2b_256( "pamauthority-delegation/v1\n" ‖ canónico(certificado sin "signatures") )
```

`canónico` es el texto JSON, en UTF-8, con las claves de cada objeto, a cualquier profundidad, ordenadas por
unidades UTF-16 (el `sort()` de JavaScript), sin espacios y con los textos escapados como lo hace
`JSON.stringify`. Los números son enteros de -(2^53 - 1) a 2^53 - 1, escritos sin punto ni exponente;
cualquier otro número hace que el certificado no valga. Tampoco vale un certificado que lleve un cero con
signo menos (`-0`) o un texto con medio par sustituto, como `"\ud800"`.

**Un certificado vale si se cumple todo esto:**

1. tiene los campos de la tabla y ninguno más, `v` es `1` y `alg` es `"p256"`;
2. `rpId` está solo si `kind` es `"webauthn"`, y `purposes`, solo si `subject` es `"agent"`; en esos casos
   no pueden faltar;
3. `delegate.key` es un punto P-256 válido y empieza por `02` o por `03`;
4. `Ed25519.verify_strict(signatures.account.publicKey, digest)` acepta la firma de la cuenta, y
   `virtual_account_address(publicKey, network)` es `account`;
5. lo mismo para la firma de la identidad, con `virtual_identity_address` e `identity`.

La dirección de una clave pública es la codificación bech32m de 30 bytes: un byte de tipo (`0x51` para una
cuenta, `0x52` para una identidad) y los 29 últimos bytes del Blake2b-256 de la clave pública. El prefijo es
`account_rdx` o `identity_rdx` en Mainnet, y `account_tdx_2_` o `identity_tdx_2_` en Stokenet.

El texto `pamauthority-delegation/v1`, que va antes del JSON en los bytes firmados, impide confundir un
certificado con un mensaje ROLA: los datos de los que se calcula un mensaje ROLA empiezan por el byte `R`.

**Un certificado no caduca.** Para anularlo, deja de aceptar sus dos direcciones: quítalas de la lista de
direcciones permitidas del verificador o, si el acceso depende de una insignia del ledger, quema esa
insignia.

## 3. La prueba delegada

Sustituye al `{publicKey, signature}` de la billetera en la `proof` de una cuenta y en la `proof` de una
persona de Radix. El mismo objeto puede servir para las dos.

Con `tpm` y `secure-enclave`:

```json
{ "curve": "delegated", "delegation": { … }, "signature": "<hex>" }
```

Con `webauthn`:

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

`delegation` es el certificado entero, con sus `signatures`. Una prueba con `signature` y `webauthn` a la
vez se rechaza.

| `kind` | `signature` | Bytes firmados (ECDSA P-256 con SHA-256) |
|---|---|---|
| `tpm`, `secure-enclave` | `r ‖ s`, 64 bytes en hexadecimal. `s` tiene que ser baja: como máximo, la mitad del orden de la curva | El mensaje ROLA |
| `webauthn` | DER. También se acepta una `s` alta | `authenticatorData ‖ SHA-256(clientDataJSON)` |

Los tres valores en base64url se escriben **sin relleno** (sin `=` al final). En el último carácter pueden
sobrar bits, que no son de ningún byte: esos bits tienen que ser cero o el valor se rechaza.

El mensaje ROLA son los 32 bytes de la [especificación de ROLA](SPEC.es.md):
`blake2b_256("R" ‖ desafío ‖ len(dApp) ‖ dApp ‖ origen)`.

**Con WebAuthn**, el verificador exige además:

- `authenticatorData` tiene al menos 37 bytes, y los primeros 32 son `SHA-256(rpId)`;
- las banderas son el byte siguiente, el número 33. **UP** (`0x01`) y **UV** (`0x04`) tienen que estar
  puestas: la persona estaba delante y puso la huella o el PIN;
- en `clientDataJSON`, `type` es `"webauthn.get"`, `challenge` es el mensaje ROLA en base64url sin
  relleno, `origin` es el origen de la petición y `crossOrigin` no es `true`.

Si la bandera `BE` (`0x08`) está puesta, la passkey se puede copiar a otros dispositivos. La firma se
acepta igualmente, y `verify_signed` devuelve `backup_eligible` con el valor `true`: el programa que llama a
`verify_signed` decide si admite passkeys que se pueden copiar.

## 4. Verificación: `verify_signed`

```text
verify_signed(address, holder: Account | Identity, proof, request{challenge, dApp, origin, network, purpose})
  → Wallet | Delegated{ delegation, backup_eligible }
```

Una prueba sin `"curve": "delegated"` es de una billetera, y se comprueba como en ROLA. Una prueba
delegada se acepta si se cumple todo esto:

1. el certificado vale ([apartado 2](#2-el-certificado-de-delegación));
2. su `network` es la red de la petición;
3. su `account` o su `identity`, según lo que diga `holder`, es `address`;
4. si `subject` es `"agent"`, `purposes` incluye el `purpose` de la petición, que no es ni `web` ni
   `approve`: esos dos son solo para personas;
5. la firma P-256 es correcta ([apartado 3](#3-la-prueba-delegada)).

`purpose` dice qué abre la firma. Cada verificador elige los nombres que usa en `purpose`, salvo `web` y
`approve`. PamAuthority, el sistema de control de accesos para el que se hizo este formato, usa estos:

| `purpose` | Qué abre |
|---|---|
| `login` | Una máquina: ssh, consola, `sudo` o Windows |
| `web` | El panel web de PamAuthority y las aplicaciones en las que se entra con PamAuthority |
| `approve` | La aprobación de la petición de otra persona o de un cambio en la empresa |
| `net` | Un router u otro equipo de red |
| `kube` | Kubernetes |
| `aws` | AWS |
| `mcp` | El servidor MCP de PamAuthority |

## 5. Notas de seguridad

- Las dos claves Ed25519 existen solo mientras se firma el certificado, en memoria que después se borra.
  Nunca se escribe nada secreto: el certificado es público, y la clave P-256 no sale del hardware. La
  excepción son las passkeys que se copian a otros dispositivos (bandera `BE`,
  [apartado 3](#3-la-prueba-delegada)).
- Una firma solo vale para su desafío, su dApp y su origen, porque el mensaje ROLA incluye los tres. El
  verificador tiene que aceptar cada desafío una sola vez y durante poco tiempo: `verify_signed` no recuerda
  los desafíos usados, y con el mismo desafío acepta otra vez la misma firma.
- El equipo decide quién puede pedir firmas al hardware, y este formato no lo cubre. Una persona pone la
  huella o el PIN. Para un agente, el equipo puede limitar qué servicio las pide, para qué propósitos y
  cada cuánto, y exigir que el arranque del sistema no haya cambiado desde que se creó la clave.
- Una firma delegada vale **solo para los programas que entienden el ROLA delegado**. No puede firmar
  transacciones de Radix.
