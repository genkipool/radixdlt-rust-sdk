# radixdlt-sign: formato de una declaración firmada

*[English](SPEC.md) · **Español***

Lo que necesita un programa en otro lenguaje para escribir estas firmas o para comprobarlas. Versión 1.

## 1. El fichero

Un objeto JSON con dos claves y ninguna más:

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

Hay uno completo en [`tests/vectors/release.json`](../tests/vectors/release.json). Está firmado con una
clave de prueba: 32 bytes de valor 7.

## 2. La declaración

Estas cinco claves y ninguna más. Una declaración que incumple una regla se rechaza, no se corrige.

| Clave | Regla |
|---|---|
| `v` | El número `1` |
| `kind` | `radixdlt-sign` |
| `purpose` | Para qué es la firma: una letra minúscula y después minúsculas, cifras o guiones; 64 caracteres como máximo |
| `files` | De 1 a 256 objetos con `name` y `sha256` y nada más, en el orden de los bytes de `name`, sin nombres repetidos |
| `details` | Un objeto con lo demás que tenga que cubrir la firma, o `{}`; 16 384 bytes como máximo en JSON canónico |

`name` es el nombre de un fichero, o una ruta con `/` dentro de la carpeta de los ficheros. Ocupa 200
bytes como máximo. Ninguna de sus partes está vacía ni empieza por un punto, y no lleva `\`, `:` ni
caracteres de control.

`sha256` son 64 caracteres hexadecimales en minúsculas.

## 3. Lo que firma la billetera

```text
huella = SHA-256( "radixdlt-sign/v1|" seguido de la declaración en JSON canónico )
```

El JSON canónico es el texto JSON sin espacios ni saltos de línea, en UTF-8, donde:

- las claves de cada objeto van en el orden de sus unidades UTF-16, el orden de `sort()` en JavaScript;
- los textos se escapan como lo hace `JSON.stringify`;
- los números son enteros: uno con decimales o con exponente se rechaza.

La huella, en hexadecimal, es el desafío de una prueba de cuenta ROLA. Los bytes que firma con ella la
billetera están en la [especificación de ROLA](../../rola/docs/SPEC.es.md).

Para calcular la huella del fichero de ejemplo sin esta biblioteca:

```sh
{ printf 'radixdlt-sign/v1|'; jq -cSj .statement tests/vectors/release.json; } | sha256sum
```

Da `36cd428ff2065795e5cdbb217f6ebef8f22f6ead7a225986b3158b3d58e55892`. Con este fichero, `jq` da el JSON
canónico, pero no con todos: ordena las claves de otra forma si llevan ciertos caracteres que no son
ASCII, y acepta números con decimales.

## 4. Las firmas

64 como máximo. Cada una es la respuesta de una billetera para una cuenta, con la dApp y el origen para
los que se pidió. `publicKey` y `signature` van en hexadecimal.

Una firma con otra `curve`, o a la que le falta un valor, se ignora y no cuenta. Así, una versión
posterior puede añadir otras clases de firma sin que dejen de funcionar los programas que leen esta.

## 5. Cuándo se acepta

Quien comprueba decide antes el propósito, y una o varias listas de cuentas de confianza. Cada lista
tiene una red, una dApp, un origen y cuántas cuentas tienen que firmar.

La declaración firmada se acepta si se cumple todo esto:

1. La declaración cumple el apartado 2.
2. `purpose` es el esperado.
3. En UNA de las listas hay suficientes cuentas distintas con una firma válida. Una firma es válida si su
   dApp y su origen son los de la lista, la prueba ROLA es correcta para la huella, y la dirección de la
   cuenta en esa red es la que da su clave pública. Las cuentas de dos listas no se suman.

Después, cada fichero tiene que tener el SHA-256 que la declaración da para su nombre.

## 6. Versiones de un programa

Una declaración con el propósito `release` y exactamente estos tres `details`:

| Clave | Regla |
|---|---|
| `product` | El producto, escrito con las reglas de `purpose` |
| `version` | `MAYOR.MENOR.PARCHE`, tres números de hasta 4 294 967 295 sin ceros delante ni `v` |
| `commit` | El commit de git con el que se compilaron los ficheros: 40 o 64 caracteres hexadecimales en minúsculas |

El producto tiene que ser el esperado. Una versión más antigua que la instalada se rechaza, salvo que el
usuario pida volver atrás y sea la que estaba instalada justo antes.
