[Read in English](SOURCES.md)

# El código de terceros, las listas de palabras y la fuente que van dentro de `xaka-recovery.html`

`xaka-recovery.html` es un solo fichero que lo lleva todo: no carga nada de ningún sitio. El código de abajo está copiado dentro, y esta carpeta guarda cada fichero **exactamente como lo publica su paquete**, para que cualquiera pueda comprobar que lo que hay dentro de la página es lo publicado. Las seis listas de palabras de BIP39 y la fuente de la página también van dentro: [más abajo](#las-listas-de-palabras-de-bip39).

Cada paquete se bajó del registro de npm con `npm pack <name>@<version>`, y su fichero comprimido se comprobó con el `dist.integrity` que el registro publica para esa versión. Los ficheros de aquí son, byte a byte, los que van dentro (`.gitattributes` impide que git los convierta).

| Paquete | Versión | Licencia | Para qué se usa | Auditado |
|---|---|---|---|---|
| [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) | 2.4.0 | MIT | SHA-256, SHA-512, HMAC y Argon2id | Sí, por Cure53 (2022) — **salvo Argon2**, que esa auditoría dejó fuera |
| [`jsqr`](https://github.com/cozmo/jsQR) | 1.4.0 | Apache-2.0 | leer el QR de una hoja, con la cámara o desde una foto | No |
| [`qrcode-generator`](https://github.com/kazuhikoarase/qrcode-generator) | 2.0.4 | MIT | dibujar el QR de lo que recupera la página | No |

No se usa nada más: el resto de la recuperación — GF(256), Lagrange, AES-128-CTR, CRC-16, Base32, Base58, bech32m, secp256k1, BIP32 — está pasado de `recover.py`, y la suma de los descriptores, de BIP380. El otro sentido, las hojas que la página hace para un XAKA, añade lo que está escrito aquí a partir de sus estándares: la semilla de BIP39, con PBKDF2-HMAC-SHA512; RIPEMD-160, para la huella y la dirección bc1q; y bech32 (BIP173). Sus números aleatorios son los del propio navegador, `crypto.getRandomValues`. `tests/test_page.py` comprueba cada uno contra algo independiente de la página.

## Los ficheros comprimidos

| Fichero comprimido | Tamaño | `dist.integrity` (SHA-512, como lo publica npm) |
|---|---|---|
| `https://registry.npmjs.org/@noble/hashes/-/hashes-2.4.0.tgz` | 167 626 bytes | `sha512-X5XaVWZIBCT7HHZGm5I7ZQXDwLG+bGXuSrMQAW+7Zvl87h1kmc1ZB1VSRJcpUfoUrGQp4Fkoxm5kZ+Ms+aW+eA==` |
| `https://registry.npmjs.org/jsqr/-/jsqr-1.4.0.tgz` | 64 745 bytes | `sha512-dxLob7q65Xg2DvstYkRpkYtmKm2sPJ9oFhrhmudT1dZvNFFTlroai3AWSpLey/w5vMcLBXRgOJsbXpdN9HzU/A==` |
| `https://registry.npmjs.org/qrcode-generator/-/qrcode-generator-2.0.4.tgz` | 190 716 bytes | `sha512-mZSiP6RnbHl4xL2Ap5HfkjLnmxfKcPWpWe/c+5XxCuetEenqmNFf1FH/ftXPCtFG5/TDobjsjz6sSNL0Sr8Z9g==` |

## Los ficheros

El SHA-256 de cada fichero de aquí, que `tools/embed.py --check` comprueba antes de fiarse de ellos.

| Fichero | Dentro del comprimido | SHA-256 |
|---|---|---|
| `noble-hashes-2.4.0/utils.js` | `package/utils.js` | `037ad49adb78168b6b699598fd33f85f7877456b1d28b4d032e2a1a16807947c` |
| `noble-hashes-2.4.0/_u64.js` | `package/_u64.js` | `b09da8c07fe8187c07649494cdb7cd0bcf13df90b506a9473d19e4d5f8c2e102` |
| `noble-hashes-2.4.0/_md.js` | `package/_md.js` | `60cf3010fda89e3e4d3f0e7ff1ce249e9c467f34b4fd41b6fd6101d9f69be763` |
| `noble-hashes-2.4.0/sha2.js` | `package/sha2.js` | `471746bba6ec4c6238ca41358d1d3b40b6ff31cf3363f0b4d550c649c1a8e83b` |
| `noble-hashes-2.4.0/hmac.js` | `package/hmac.js` | `fec9f8f3aeda785ea2de91cc4c059d54ef98196261c026c43f48341007ae52c9` |
| `noble-hashes-2.4.0/_blake.js` | `package/_blake.js` | `cabbff61d1f373bac45594ad758df7c42e176464ddbb94b44f5533fa977a4f56` |
| `noble-hashes-2.4.0/blake2.js` | `package/blake2.js` | `03f00237bcc0b4d822a80f7c0ac22e42632c48e246c3b6da584e6452186e32f0` |
| `noble-hashes-2.4.0/argon2.js` | `package/argon2.js` | `f39753324bdf2f484150731d24b1d71236f26bf10bedd594f7d190fcdfdefdc9` |
| `noble-hashes-2.4.0/LICENSE` | `package/LICENSE` | `4f221aee6e072336700c408c68ab3b96a3fc09f6aebe6f48f1bd99e5ef13faec` |
| `jsqr-1.4.0/jsQR.js` | `package/dist/jsQR.js` | `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859` |
| `jsqr-1.4.0/LICENSE` | `package/LICENSE` | `c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08` |
| `qrcode-generator-2.0.4/qrcode.js` | `package/dist/qrcode.js` | `79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c` |

`qrcode-generator` no trae un fichero de licencia aparte: su licencia MIT y su copyright están en la cabecera de `qrcode.js`, que va en la página con el resto del fichero.

## Cómo entra cada uno en la página

- **`jsQR.js` y `qrcode.js` entran sin cambios**, cada uno en su propio `<script>`. Son guiones clásicos que definen un nombre global cada uno, `jsQR` y `qrcode`.
- **`@noble/hashes` se publica como módulos ES**, que un guion incrustado no puede importar de otro, y la versión 2.4.0 no publica ninguna compilación en un solo fichero. Por eso `tools/embed.py` pone cada módulo en su propio ámbito de función, en el orden de sus dependencias, y cambia **sólo** sus líneas `import` y `export`, nada más:
  - `import { a, b } from "./x.js";` pasa a ser `const { a, b } = __noble["x"];`
  - `import * as x from "./y.js";` pasa a ser `const x = __noble["y"];`
  - `export function`, `export async function`, `export const` y `export class` pierden la palabra `export`, y el nombre se devuelve desde el ámbito;
  - `export { a, b };` se quita, y los nombres se devuelven desde el ámbito.

  Cualquier otra forma de `import` o de `export` para la herramienta, así que no puede colarse nada sin convertir. Para ver el cambio usted mismo, ejecute `python tools/embed.py --show-noble` y compárelo con los ficheros de aquí.

## Las listas de palabras de BIP39

Para hacer hojas de una frase semilla como la importa la app de los XAKA, la página lleva las seis listas de palabras de BIP39 en alfabeto latino: inglés, español, francés, italiano, portugués y checo. Son los ficheros oficiales de [bitcoin/bips](https://github.com/bitcoin/bips/tree/master/bip-0039), `bip-0039/<language>.txt`, byte a byte: 2048 palabras en su orden, una por línea, en la forma Unicode del fichero (NFKD en español y en francés). BIP39, de Marek Palatinus, Pavol Rusnak, Aaron Voisine y Sean Bowe, dice: "This BIP falls under the MIT License." Es decir, que tiene la licencia MIT. Las listas se publican con él, en su carpeta.

| Fichero | Tamaño | Blob de git en bitcoin/bips | SHA-256 |
|---|---|---|---|
| `bip39-wordlists/english.txt` | 13 116 bytes | `942040ed50f7205cafc465496229128ba4f78e75` | `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` |
| `bip39-wordlists/spanish.txt` | 13 996 bytes | `fdbc23c73a660f180b0369ad375c1c2a8faf5049` | `46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b` |
| `bip39-wordlists/french.txt` | 16 777 bytes | `1d749904f2eb805d9e554066816cd6cf0856c990` | `ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59` |
| `bip39-wordlists/italian.txt` | 16 033 bytes | `c47370f4eee3ffede6b4aaa9ebba3e5c05afab33` | `d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2` |
| `bip39-wordlists/portuguese.txt` | 15 671 bytes | `4a89105506c66c3926e6218dc0b9939a6c8e1746` | `2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f` |
| `bip39-wordlists/czech.txt` | 14 945 bytes | `fdab4a2aea8529b763dd98ae9a18da12d94100ac` | `7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc` |

Los blobs de git son los de los seis ficheros de bitcoin/bips el 2026-12-10, y permiten que cualquiera compruebe cada fichero de aquí con `git hash-object`, contra el propio repositorio.

**Cómo llegan aquí.** Están en este repositorio, y ninguna herramienta las descarga. `python tools/wordlists.py` comprueba que el SHA-256 de cada fichero es el de arriba, el del fichero oficial; `tools/embed.py` comprueba su SHA-256 antes de ponerlas en la página, cada lista como un solo texto en el que lo que no es ASCII va escapado, para que ningún editor pueda recomponer un acento, y con la licencia MIT detrás; y `tests/test_page.py` comprueba, en cada navegador, el SHA-256 de cada lista dentro de la página.

## La fuente

La página escribe con Lexend, la fuente de xakamoto.com, y la lleva dentro: no carga nada, ni siquiera una fuente. Su Content-Security-Policy no permite más fuente que la de dentro de la página (`font-src data:`).

| Fichero | De dónde sale | Tamaño | SHA-256 |
|---|---|---|---|
| `lexend-1.007/Lexend[wght].ttf` | `ofl/lexend/Lexend[wght].ttf` de [google/fonts](https://github.com/google/fonts/tree/e2332cf862ac3145c0ee5f24f04f4c1819b2410b/ofl/lexend), el repositorio de Google Fonts, en el commit `e2332cf862ac3145c0ee5f24f04f4c1819b2410b` (blob de git `f70999106bfa76d48051b73ad7c888573663879c`) | 175 756 bytes | `3add53e641fbc81da64da4bb254285e2831b52b029527bc0714e2b9610832ee6` |
| `lexend-1.007/OFL.txt` | `ofl/lexend/OFL.txt` del mismo commit (blob de git `b1477aae6210797999bd5ad9c13bcae5fc98788b`) | 4 436 bytes | `5da8505887d0fa7fe963445fd58852707fda34adfeb65af25c99d152bab285bd` |
| `lexend-1.007/lexend-xaka-recovery.woff` | recortada de `Lexend[wght].ttf` con `tools/fonts.py` | 29 712 bytes | `5976e94b249a36c886442f1f382a645c36f5911e5f3d953aedb3995a3fde562f` |

Los blobs de git permiten que cualquiera compruebe los dos ficheros de Google Fonts con `git hash-object`, contra el propio repositorio. La fuente es Lexend 1.007, variable (con pesos de 100 a 900), con la SIL Open Font License 1.1. Su licencia reserva el nombre "RevReading Lexend"; la fuente se llama "Lexend", y lo que se recorta de ella, también.

**Cómo se recorta.** `python tools/fonts.py`, con fontTools 4.68.0, conserva:

- sólo los pesos de 100 a 700, los que usa la página (100, 200, 300, 400, 500, 600 y 700, este último para los títulos de las hojas que imprime), en una sola fuente variable; y
- sólo los caracteres de la página: los de ASCII que se imprimen y todos los demás que escriben sus textos, incluidos los de sus hojas, en mayúscula y en minúscula, porque los títulos van en mayúsculas.

Todo lo demás de la fuente se queda como está: sus nombres, su copyright y su licencia. El resultado es un fichero WOFF, que `tools/embed.py` pone dentro de la página, en base64, en un `@font-face`, detrás del texto completo de `OFL.txt`.

**Cómo se comprueba.** `python tools/fonts.py --check` vuelve a recortar la fuente y compara sus tablas con las del fichero de aquí. Compara las tablas, no los bytes, porque WOFF comprime cada tabla con zlib, y dos compilaciones de zlib pueden comprimir de forma distinta la misma tabla. `tests/test_page.py` comprueba, en cada navegador, que la fuente tiene todos los caracteres que escribe la página.
