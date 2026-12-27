[Leer en español](SOURCES.es.md)

# Third-party code, word lists and font inside `xaka-recovery.html`

`xaka-recovery.html` is one self-contained file: it loads nothing from anywhere. The code below is copied into it, and this folder keeps each file **exactly as its package ships it**, so anyone can check that what is inside the page is what was published. The six BIP39 word lists and the font of the page go inside it too: [below](#the-bip39-word-lists).

Every package was fetched from the npm registry with `npm pack <name>@<version>`, and its tarball checked against the `dist.integrity` that the registry publishes for that version. The files here are byte for byte the ones inside those tarballs (`.gitattributes` keeps git from converting them).

| Package | Version | Licence | Used for | Audited |
|---|---|---|---|---|
| [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) | 2.4.0 | MIT | SHA-256, SHA-512, HMAC and Argon2id | Yes by Cure53 (2022) — **except Argon2**, which that audit left out of scope |
| [`jsqr`](https://github.com/cozmo/jsQR) | 1.4.0 | Apache-2.0 | reading the QR of a sheet, from the camera or from a photo | No |
| [`qrcode-generator`](https://github.com/kazuhikoarase/qrcode-generator) | 2.0.4 | MIT | drawing the QR of what the page recovers | No |

Nothing else is used: the rest of the recovery — GF(256), Lagrange, AES-128-CTR, CRC-16, Base32, Base58, bech32m, secp256k1, BIP32 — is ported from `recover.py`, and the descriptor checksum from BIP380. The other way, the sheets the page makes for a XAKA, adds what is written here from its standards: the seed of BIP39, by PBKDF2-HMAC-SHA512, RIPEMD-160 for the fingerprint and the bc1q address, and bech32 (BIP173); its random numbers are the browser's own, `crypto.getRandomValues`. `tests/test_page.py` checks each one against something independent of the page.

## The tarballs

| Tarball | Size | `dist.integrity` (SHA-512, as npm publishes it) |
|---|---|---|
| `https://registry.npmjs.org/@noble/hashes/-/hashes-2.4.0.tgz` | 167 626 bytes | `sha512-X5XaVWZIBCT7HHZGm5I7ZQXDwLG+bGXuSrMQAW+7Zvl87h1kmc1ZB1VSRJcpUfoUrGQp4Fkoxm5kZ+Ms+aW+eA==` |
| `https://registry.npmjs.org/jsqr/-/jsqr-1.4.0.tgz` | 64 745 bytes | `sha512-dxLob7q65Xg2DvstYkRpkYtmKm2sPJ9oFhrhmudT1dZvNFFTlroai3AWSpLey/w5vMcLBXRgOJsbXpdN9HzU/A==` |
| `https://registry.npmjs.org/qrcode-generator/-/qrcode-generator-2.0.4.tgz` | 190 716 bytes | `sha512-mZSiP6RnbHl4xL2Ap5HfkjLnmxfKcPWpWe/c+5XxCuetEenqmNFf1FH/ftXPCtFG5/TDobjsjz6sSNL0Sr8Z9g==` |

## The files

The SHA-256 of each file here, which `tools/embed.py --check` verifies before it trusts them.

| File | From the tarball | SHA-256 |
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

`qrcode-generator` ships no separate licence file: its MIT licence and copyright are in the header of `qrcode.js`, which goes into the page with the rest of the file.

## How each one goes into the page

- **`jsQR.js` and `qrcode.js` go in unchanged**, each in its own `<script>`. They are classic scripts that define one global each, `jsQR` and `qrcode`.
- **`@noble/hashes` is published as ES modules**, which an inline script cannot import from one another, and version 2.4.0 publishes no single-file build. So `tools/embed.py` puts each module in its own function scope, in dependency order, and changes **only** its `import` and `export` lines — nothing else:
  - `import { a, b } from "./x.js";` becomes `const { a, b } = __noble["x"];`
  - `import * as x from "./y.js";` becomes `const x = __noble["y"];`
  - `export function`, `export async function`, `export const` and `export class` lose the word `export`, and the name is returned from the scope;
  - `export { a, b };` is removed, and the names are returned from the scope.

  Any other `import` or `export` form stops the tool, so nothing can slip through unconverted. To see the change for yourself, run `python tools/embed.py --show-noble` and compare it with the files here.

## The BIP39 word lists

To make sheets from a seed phrase as the XAKA app imports one, the page carries the six word lists of BIP39 in the Latin alphabet: English, Spanish, French, Italian, Portuguese and Czech. They are the official files of [bitcoin/bips](https://github.com/bitcoin/bips/tree/master/bip-0039), `bip-0039/<language>.txt`, byte for byte: 2048 words in their order, one per line, in the Unicode form of the file (NFKD in Spanish and French). BIP39, by Marek Palatinus, Pavol Rusnak, Aaron Voisine and Sean Bowe, says: "This BIP falls under the MIT License." The lists are published with it, in its folder.

| File | Size | Git blob in bitcoin/bips | SHA-256 |
|---|---|---|---|
| `bip39-wordlists/english.txt` | 13 116 bytes | `942040ed50f7205cafc465496229128ba4f78e75` | `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` |
| `bip39-wordlists/spanish.txt` | 13 996 bytes | `fdbc23c73a660f180b0369ad375c1c2a8faf5049` | `46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b` |
| `bip39-wordlists/french.txt` | 16 777 bytes | `1d749904f2eb805d9e554066816cd6cf0856c990` | `ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59` |
| `bip39-wordlists/italian.txt` | 16 033 bytes | `c47370f4eee3ffede6b4aaa9ebba3e5c05afab33` | `d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2` |
| `bip39-wordlists/portuguese.txt` | 15 671 bytes | `4a89105506c66c3926e6218dc0b9939a6c8e1746` | `2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f` |
| `bip39-wordlists/czech.txt` | 14 945 bytes | `fdab4a2aea8529b763dd98ae9a18da12d94100ac` | `7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc` |

The git blobs are those of the six files in bitcoin/bips on 2026-12-10, and let anyone check each file here with `git hash-object`, against the repository itself.

**How they get here.** They are in this repository, and no tool downloads them. `python tools/wordlists.py` checks that the SHA-256 of each file is the one above, the official file's; `tools/embed.py` checks their SHA-256 before it puts them in the page, each list as one string with what is not ASCII escaped, so that no editor can recompose an accent, and with the MIT License after them; and `tests/test_page.py` checks, in each browser, the SHA-256 of each list inside the page.

## The font

The page writes with Lexend, the font of xakamoto.com, and carries it inside: it loads nothing, not even a font. Its Content-Security-Policy allows no font but the one inside the page (`font-src data:`).

| File | From | Size | SHA-256 |
|---|---|---|---|
| `lexend-1.007/Lexend[wght].ttf` | `ofl/lexend/Lexend[wght].ttf` of [google/fonts](https://github.com/google/fonts/tree/e2332cf862ac3145c0ee5f24f04f4c1819b2410b/ofl/lexend), the repository of Google Fonts, at commit `e2332cf862ac3145c0ee5f24f04f4c1819b2410b` (git blob `f70999106bfa76d48051b73ad7c888573663879c`) | 175 756 bytes | `3add53e641fbc81da64da4bb254285e2831b52b029527bc0714e2b9610832ee6` |
| `lexend-1.007/OFL.txt` | `ofl/lexend/OFL.txt` of the same commit (git blob `b1477aae6210797999bd5ad9c13bcae5fc98788b`) | 4 436 bytes | `5da8505887d0fa7fe963445fd58852707fda34adfeb65af25c99d152bab285bd` |
| `lexend-1.007/lexend-xaka-recovery.woff` | cut from `Lexend[wght].ttf` by `tools/fonts.py` | 29 712 bytes | `5976e94b249a36c886442f1f382a645c36f5911e5f3d953aedb3995a3fde562f` |

The git blobs let anyone check the two files of Google Fonts with `git hash-object`, against the repository itself. The font is Lexend 1.007, variable (weights from 100 to 900), under the SIL Open Font License 1.1. Its licence reserves the name "RevReading Lexend"; the font is named "Lexend", and so is what is cut from it.

**How it is cut.** `python tools/fonts.py`, with fontTools 4.68.0, keeps:

- only the weights from 100 to 700, the ones the page uses (100, 200, 300, 400, 500, 600 and 700, this one for the titles of the sheets it prints), in one variable font; and
- only the characters of the page: the printable ASCII ones and every other one its texts write, those of its sheets among them, with its capital and small forms, because the titles are in capitals.

Everything else of the font stays as it is: its names, its copyright and its licence. The result is a WOFF file, which `tools/embed.py` puts inside the page, in base64, in an `@font-face`, after the full text of `OFL.txt`.

**How to check it.** `python tools/fonts.py --check` cuts the font again and compares its tables with those of the file here. It compares the tables, not the bytes, because WOFF compresses each table with zlib, and two builds of zlib may compress the same table differently. `tests/test_page.py` checks, in each browser, that the font has every character the page writes.
