# radix-sign

*[English](README.md) · **Español***

Firma ficheros con la Radix Wallet de tu móvil y comprueba esas firmas. Firmar no envía ninguna
transacción ni paga comisión, y no hay ningún fichero de clave que guardar: la clave se queda en el móvil.

Es el programa de línea de comandos de [`radixdlt-sign`](../sign). El formato de la firma y
[qué hay que saber antes de usarlo](../sign/README.es.md#qué-hay-que-saber-antes-de-usarlo) están allí.

## Instalar

```sh
cargo install --git https://github.com/genkipool/radixdlt-rust-sdk radixdlt-sign-cli
```

## Firmar

1. **Enlaza el móvil**, una sola vez. Escanea el QR con la Radix Wallet (Ajustes → Conectores enlazados →
   Enlazar nuevo conector):

   ```sh
   radix-sign pair
   ```

2. **Escribe qué firma cuenta**, en un fichero como `trust.json`. Quien compruebe la firma necesita el
   mismo fichero:

   ```json
   {
     "network": 1,
     "dapp": "account_rdx…",
     "origin": "https://releases.example.org",
     "accounts": ["account_rdx…"]
   }
   ```

   `network` es 1 en Mainnet y 2 en Stokenet. `dapp` es la cuenta de la definición de tu dApp, y `origin`,
   un sitio web que esa definición reconoce como suyo: si no coinciden, la billetera se niega a firmar,
   salvo que tenga activado el modo desarrollador.

3. **Firma.** El programa enseña lo que va a pedir, y la billetera pregunta qué cuenta firma:

   ```sh
   radix-sign files --trust trust.json --purpose document contrato.pdf
   radix-sign release --trust trust.json --product example --release 1.2.3 \
     --commit "$(git rev-parse HEAD)" example-linux.tar.gz
   ```

   La firma se guarda como `signed.json`, en la carpeta de los ficheros. Si la cuenta no está en la lista,
   o la firma no es de esos ficheros, no se escribe nada.

## Comprobar

`verify` no necesita el móvil ni conexión. Comprueba quién firmó, para qué, y todos los ficheros que cubre
la firma, que tienen que estar en la misma carpeta que `signed.json`:

```sh
radix-sign verify --trust trust.json --purpose document
radix-sign verify --trust trust.json --product example
```

Si algo no coincide, termina con un error.

## Dónde se guarda el móvil enlazado

En `radix-sign/connector.json`, dentro de tu carpeta de configuración (`~/.config` en Linux). Para guardarlo
en otro sitio, define `RADIX_SIGN_HOME`. Con ese fichero, un programa puede enviar peticiones a tu móvil,
pero no puede firmar nada sin ti.

## Licencia

Publicado bajo MIT o Apache-2.0, a tu elección.
