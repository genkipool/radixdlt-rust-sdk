# RadixDLT Rust SDK

[![CI](https://github.com/genkipool/radixdlt-rust-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/genkipool/radixdlt-rust-sdk/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/radixdlt-sdk.svg)](https://crates.io/crates/radixdlt-sdk)
[![docs.rs](https://img.shields.io/docsrs/radixdlt-sdk)](https://docs.rs/radixdlt-sdk)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#licencia)

*[English](README.md) · **Español***

Bloques de construcción nativos en Rust para el ledger de [Radix](https://radixdlt.com):
las primitivas *off-ledger* que hasta ahora solo existían en JavaScript/TypeScript.
Crea backends de "iniciar sesión con Radix", herramientas de transacciones e
integraciones de wallet en Rust puro.

## Crates

| Crate | Qué hace |
|---|---|
| [`radixdlt-sdk`](crates/sdk) | Crate paraguas; reexporta los de abajo tras *flags* de features |
| [`radixdlt-rola`](crates/rola) | Autenticación off-ledger ROLA (equivalente a `@radixdlt/rola`) |
| [`radixdlt-gate`](crates/gate) | Credenciales cortas a partir de una firma de la billetera, atadas a una clave de quien las pide (petición, verificación sin red, respuestas cifradas para una clave de un solo uso) |
| [`radixdlt-sign`](crates/sign) | Ficheros y versiones de programas firmados con una billetera, sin transacción: la firma dice para qué es y se comprueba sin conexión. También lee los certificados de Radix Seal |
| [`radixdlt-sign-cli`](crates/sign-cli) | `radix-sign`, un **programa** que pide a la billetera de tu móvil que firme ficheros o una versión de un programa, y comprueba esas firmas |
| [`radixdlt-address`](crates/address) | Direcciones de Radix: deriva la cuenta o identidad de una clave, codifica y lee cualquier dirección |
| [`radixdlt-keystore`](crates/keystore) | Keystore Ed25519 cifrado (scrypt + AES-256-GCM) |
| [`radixdlt-gateway-tx`](crates/gateway-tx) | Cliente del Gateway + firma local de transacciones |
| [`radixdlt-connect-auto`](crates/connect-auto) | Habla con la Radix Wallet por **iroh o WebRTC, el que pueda**: un QR empareja por los dos, cada petición compite por los dos y sale por uno solo, el más rápido |
| [`radixdlt-connect-webrtc`](crates/connect-webrtc) | Radix Connect sobre **WebRTC** (habla con la wallet del móvil), con TURN sobre TCP/TLS para redes sin UDP. Antes `radixdlt-connect`, que sigue disponible con ese nombre como reexportación |
| [`radixdlt-connect-iroh`](crates/connect-iroh) | Radix Connect sobre **iroh/QUIC**: la wallet móvil directamente desde un servidor (Radix Connect over iroh v1, sin navegador), y SDK-a-SDK en Rust puro |
| [`radixdlt-connector-mcp`](crates/connector-mcp) | **Servidor MCP** local (binario): permite a agentes de IA emparejar una wallet y firmar transacciones vía `radixdlt-connect-webrtc` (WebRTC) o `radixdlt-connect-iroh` (iroh) |
| [`radixdlt-i18n`](crates/i18n) | Detección del idioma del sistema + textos bilingües |

## Inicio rápido

```toml
# Verificar pruebas ROLA (iniciar sesión con Radix):
radixdlt-sdk = "0.3"            # feature por defecto: rola

# Construir y enviar transacciones + gestionar claves:
radixdlt-sdk = { version = "0.3", features = ["full"] }
```

## Notas de diseño

- **Bilingüe en tiempo de ejecución.** Todo el texto de error visible se localiza al
  idioma del sistema (`es*` → español; si no, inglés) mediante `radixdlt-i18n`.
- **Dos transportes, por diseño.** `webrtc` y el árbol de `radix-engine` (que usan
  `gateway` y la feature `wallet` por defecto de `radixdlt-connect-iroh`) no se pueden resolver
  en el mismo binario. Por eso los transportes son crates separados; `webrtc` e `iroh` sí
  conviven con la feature `wallet` de `radixdlt-connect-iroh` desactivada, que es como el
  conector MCP lleva ambos.
- **Los agentes de IA pueden firmar.** `radixdlt-connector-mcp` es un servidor MCP
  local (stdio) que empareja una Radix Wallet y consigue que las transacciones se
  firmen en la máquina del usuario: el móvil aprueba y la clave privada nunca sale de
  él. Se instala desde GitHub (`cargo install --git …` o los scripts de
  [`scripts/`](scripts)); consulta su [README](crates/connector-mcp) para las
  herramientas y la configuración.
- **Workspaces.** `radixdlt-connect-webrtc`, `radixdlt-connect-iroh`,
  `radixdlt-connect-auto`, `radixdlt-connector-mcp` y `radixdlt-sign-cli` son workspaces
  aislados (árboles de dependencias pesados de WebRTC / QUIC); el resto comparten el
  workspace principal.

## Autor

Creado y mantenido por **Luis Alberto Reoyo Bolaños**
([genkipool](https://github.com/genkipool)). Las contribuciones son bienvenidas —
consulta [CONTRIBUTING.md](CONTRIBUTING.md).

## Licencia

Publicado bajo [MIT](LICENSE-MIT) o [Apache-2.0](LICENSE-APACHE), a tu elección.
