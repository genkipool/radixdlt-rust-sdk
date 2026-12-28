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
| `details` | Un objeto con lo demás que tenga que cubrir la firma, o `{}`; 16 384 bytes como máximo en JSON canónico, y 64 niveles como máximo de objetos o listas unos dentro de otros; el propio `details` es el primer nivel |

`name` es el nombre de un fichero, o una ruta con `/` dentro de la carpeta de los ficheros. Ocupa 200
bytes como máximo en UTF-8. Cada una de sus partes, entre una `/` y la siguiente, cumple estas reglas:

- no está vacía, no empieza por un punto y no acaba en un punto ni en un espacio;
- no lleva ninguno de estos caracteres: `\ : * ? " < > |`;
- no lleva caracteres de control (de U+0000 a U+001F y de U+007F a U+009F), ni los que no se ven o cambian
  el orden del texto: U+00AD, U+034F, U+061C, de U+115F a U+1160, de U+17B4 a U+17B5, de U+180B a U+180F,
  de U+200B a U+200F, de U+2028 a U+202E, de U+2060 a U+206F, U+3164, de U+FE00 a U+FE0F, U+FEFF, U+FFA0, de
  U+FFF0 a U+FFFB, de U+1BCA0 a U+1BCA3, de U+1D173 a U+1D17A y de U+E0000 a U+E0FFF;
- no es un dispositivo de Windows. Toma el texto que va antes del primer punto, sin los espacios (U+0020)
  del final: no es `CON`, `PRN`, `AUX`, `NUL`, `CONIN$` ni `CONOUT$`, ni `COM` o `LPT` seguido de una cifra o
  de `¹`, `²` o `³`, en mayúsculas o en minúsculas.

`sha256` son 64 caracteres hexadecimales en minúsculas.

## 3. Lo que firma la billetera

```text
huella = SHA-256( "radixdlt-sign/v1|" seguido de la declaración en JSON canónico )
```

El JSON canónico es el texto JSON sin espacios ni saltos de línea, en UTF-8, donde:

- las claves de cada objeto van en el orden de sus unidades UTF-16, el orden de `sort()` en JavaScript;
- los textos se escapan como lo hace `JSON.stringify`. Un texto con medio par sustituto, como `"\ud800"`,
  se rechaza;
- los números son enteros de -9 007 199 254 740 991 a 9 007 199 254 740 991, los que JavaScript lee sin
  redondear. Uno fuera de esos límites, o escrito con decimales o con exponente, se rechaza. Un cero con
  signo menos, como `-0` o `-0.0`, también se rechaza.

Algunos lectores de JSON no conservan cómo estaba escrito un número: `JSON.parse` convierte `1.0` en `1`, y
`serde_json`, antes de la versión 1.0.152 y con su opción `arbitrary_precision`, convierte `-0` en `0`. Un
programa que los use acepta el fichero, y la huella es la de `1` o la de `0`. Esa conversión no permite a
nadie cambiar lo firmado: el programa usa el mismo número con el que calcula la huella.

Si un objeto del fichero repite una clave, cuenta la última, como en `JSON.parse`.

La huella, en hexadecimal, es el desafío de una prueba de cuenta ROLA. Los bytes que firma la billetera
para esa huella están en la [especificación de ROLA](../../rola/docs/SPEC.es.md).

Para calcular la huella del fichero de ejemplo sin esta biblioteca, desde la carpeta `crates/sign`:

```sh
{ printf 'radixdlt-sign/v1|'; jq -cSj .statement tests/vectors/release.json; } | sha256sum
```

Da `36cd428ff2065795e5cdbb217f6ebef8f22f6ead7a225986b3158b3d58e55892`. Con este fichero, `jq` da el JSON
canónico, pero no con todos: ordena las claves de otra forma si llevan ciertos caracteres que no son
ASCII, y acepta números con decimales.

## 4. Las firmas

64 como máximo, contando las que se ignoran; un fichero con más se rechaza. Cada una es la respuesta de una
billetera para una cuenta, con la dApp y el origen para los que se pidió. `publicKey` y `signature` van en
hexadecimal, en mayúsculas o en minúsculas. Las demás claves de una firma o de su `proof` se ignoran.

Una firma con otra `curve`, o con algún valor que falta o que no es texto, se ignora y no cuenta. Así, una
versión posterior puede añadir otras clases de firma, y los programas que leen la versión 1 siguen
funcionando.

## 5. Cuándo se acepta

Quien comprueba decide antes el propósito, y una o varias listas de cuentas de confianza. Cada lista
tiene una red, una dApp, un origen y cuántas cuentas tienen que firmar, al menos una.

La declaración firmada se acepta si se cumple todo esto:

1. La declaración cumple el apartado 2.
2. `purpose` es el esperado.
3. En UNA de las listas hay suficientes cuentas distintas con una firma válida. Una firma es válida si su
   dApp y su origen son los de la lista, la prueba ROLA es correcta para la huella, y la dirección de la
   cuenta en la red de la lista es la que da su clave pública. Las cuentas de dos listas no se suman.

La dirección de una clave pública es la codificación bech32m de 30 bytes: `0x51` y los 29 últimos bytes del
Blake2b-256 de la clave pública. Su prefijo es `account_rdx` en Mainnet (red 1) y `account_tdx_2_` en
Stokenet (red 2).

Que la declaración se acepte no dice nada todavía de los ficheros recibidos: antes de usar cada fichero,
comprueba que tiene el SHA-256 que la declaración da para su nombre.

## 6. Versiones de un programa

Una declaración con el propósito `release` y exactamente estos tres `details`:

| Clave | Regla |
|---|---|
| `product` | El producto, escrito con las reglas de `purpose` |
| `version` | `MAYOR.MENOR.PARCHE`, tres números de hasta 4 294 967 295 sin ceros delante ni `v` |
| `commit` | El commit de git con el que se compilaron los ficheros: 40 o 64 caracteres hexadecimales en minúsculas |

El producto tiene que ser el esperado. Una versión más antigua que la instalada se rechaza, salvo que el
usuario pida volver atrás y sea la que estaba instalada justo antes.
