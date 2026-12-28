# radix-sign

*[English](README.md) · **Español***

Firma ficheros con la Radix Wallet de tu móvil y comprueba esas firmas. Firmar no envía ninguna
transacción ni paga comisión, y no hay ningún fichero de clave que guardar: la clave se queda en el móvil.

Es el programa de línea de comandos de [`radixdlt-sign`](../sign). El formato de la firma y
[qué hay que saber antes de usarlo](../sign/README.es.md#qué-hay-que-saber-antes-de-usarlo) están allí.

## Instalar

```sh
cargo install --locked --git https://github.com/genkipool/radixdlt-rust-sdk radixdlt-sign-cli
```

Para instalarlo hace falta Rust 1.91 o posterior.

## Firmar

1. **Enlaza el móvil**, una sola vez. Escanea el QR con la Radix Wallet, que está en inglés (Settings → Linked
   Connectors → Link New Connector):

   ```sh
   radix-sign pair
   ```

2. **Escribe de quién vale la firma**, en un fichero como `trust.json`. Tiene que firmar una de esas
   cuentas, y quien compruebe la firma necesita el mismo fichero:

   ```json
   {
     "network": 1,
     "dapp": "account_rdx…",
     "origin": "https://releases.example.org",
     "accounts": ["account_rdx…"]
   }
   ```

   - `network` es 1 en Mainnet y 2 en Stokenet.
   - `dapp` es tu [definición de dApp](https://docs.radixdlt.com/docs/dapp-definition-setup/) (en inglés): la
     cuenta que representa a tu proyecto en el ledger.
   - `origin` es el sitio web de tu proyecto. La definición de dApp tiene que nombrar el sitio web en
     `claimed_websites`, y el sitio web tiene que nombrar la definición de dApp en su
     `/.well-known/radix.json`. Si falta una de las dos cosas, la billetera no firma.
   - `accounts` son las cuentas que pueden firmar. Cada una necesita una clave Ed25519: la tienen todas las
     cuentas creadas en la Radix Wallet, pero no las que vienen de la red Olympia.

   Para probar el programa sin un sitio web, activa el modo desarrollador («Developer Mode») en la billetera.

3. **Firma.** El programa enseña lo que va a pedir, y la billetera pregunta qué cuenta firma:

   ```sh
   radix-sign files --trust trust.json --purpose document contrato.pdf
   radix-sign release --trust trust.json --product example --release 1.2.3 \
     --commit "$(git rev-parse HEAD)" example-linux.tar.gz
   ```

   Cada orden guarda su firma como `signed.json`, en la carpeta de los ficheros. Ten cada grupo de ficheros
   en su propia carpeta: una segunda firma en la misma necesita `--replace`, y la primera se pierde.
   Si la cuenta no está en la lista, o la firma no es de esos ficheros, no se escribe nada.

## Comprobar

`verify` no necesita el móvil ni conexión. Comprueba quién firmó, para qué, y todos los ficheros que cubre
la firma, que tienen que estar en la misma carpeta que `signed.json`:

```sh
radix-sign verify --trust trust.json --purpose document
radix-sign verify --trust trust.json --product example
radix-sign verify --trust trust.json --product example --release 1.2.3 descargas/signed.json
```

Si algo no coincide, termina con un error. Quien comprueba tiene que mirar dos cosas por su cuenta:

- **De dónde sale `trust.json`.** Pídelo una vez a quien firma, por un medio distinto del de los ficheros, y
  guárdalo. Si se descarga con los ficheros, quien pueda cambiar los ficheros puede cambiar también la lista,
  y `verify` acepta los ficheros cambiados.
- **Qué versión es.** `--product` acepta cualquier versión firmada, también una antigua. Di cuál esperas con
  `--release`, o mira la `version` que enseña `verify`.

## Los móviles enlazados

Se guardan en `radix-sign/connector.json`, dentro de tu carpeta de configuración (`~/.config` en Linux).
Para guardarlos en otro sitio, define `RADIX_SIGN_HOME`. No compartas ese fichero: con él, un programa puede
enviar peticiones a tu móvil, aunque no se firma nada hasta que tú aceptas.

Para dejar de usar un móvil, o si lo pierdes:

```sh
radix-sign unpair
```

Esta orden quita el móvil de este equipo. Si aún tienes el móvil, quita también el conector en su Radix Wallet, en
Settings → Linked Connectors: la billetera oficial no lo quita por sí sola.

Para enlazar varios móviles, ponle un nombre a cada uno con `radix-sign pair --name NOMBRE`. Después,
`--phone NOMBRE` dice cuál tiene que firmar, y `radix-sign unpair --name NOMBRE` lo quita.

## Idioma

La ayuda y los mensajes salen en español si el sistema está en español; si no, en inglés. Para elegir, define
`RADIXDLT_LANG` como `es` o `en`.

## Licencia

Publicado bajo MIT o Apache-2.0, a tu elección.
