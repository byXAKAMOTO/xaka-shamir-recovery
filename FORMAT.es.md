[Read in English](FORMAT.md)

# El formato de los fragmentos Shamir de XAKA

Nada de esto hace falta para recuperar una cuenta: para eso, siga [`LEEME.md`](LEEME.md). Este documento existe para que cualquiera pueda escribir su propia implementación, y alguien debería hacerlo: una vía de recuperación con una sola implementación no es gran cosa como vía de recuperación.

## El fragmento

Un fragmento son exactamente **110 bytes**.

| Posición | Longitud | Campo |
|---|---|---|
| 0 | 1 | versión del formato: `1`, una wallet de una sola dirección; `2`, la cuenta de una wallet HD |
| 1 | 1 | N — el umbral |
| 2 | 1 | M — el número de fragmentos |
| 3 | 4 | identificador del reparto — une los fragmentos de un mismo reparto |
| 7 | 1 | índice del fragmento, 1..M — la *x* de la evaluación |
| 8 | 97 | el bloque cifrado, evaluado en *x* |
| 105 | 3 | parámetros de Argon2id |
| 108 | 2 | CRC-16/CCITT-FALSE de los bytes 0..107, big-endian |

El bloque de 97 bytes, una vez reconstruido, es:

| Posición | Longitud | Campo |
|---|---|---|
| 0 | 16 | sal |
| 16 | 65 | texto cifrado de `d(32) ‖ flags(1) ‖ tail(32)` |
| 81 | 16 | MAC, que cubre los bytes 0..80 — es decir, la sal **y** el texto cifrado |

**La versión 2 es la cuenta de una wallet HD**, `m/86'/0'/0'`, y su bloque tiene el mismo tamaño: `d` es la clave privada de la cuenta, `flags` es exactamente `0x0A`, y los últimos 32 bytes son el **código de cadena** de la cuenta. La tarjeta borró la semilla y la clave maestra al crear la cuenta, así que esto es todo lo que hay, y basta: de ahí se derivan todas las direcciones de la cuenta. Un lector que sólo conozca la versión 1 tiene que rechazar la versión 2, en vez de tomar la clave de la cuenta por la clave de una dirección: para eso está el byte de la versión.

**En la versión 1, los últimos 32 bytes están reservados**; están a cero en las hojas de la app. Una herramienta que los encuentre rellenos nunca se para por eso: vea el paso 6 de la recuperación.

El identificador del reparto importa: los fragmentos de dos repartos distintos no se combinan nunca, aunque los dos sean de la misma cuenta. Cada reparto vuelve a sortear el polinomio, así que mezclarlos sólo da ruido. Una herramienta conforme tiene que rechazar la mezcla, en vez de dar una clave equivocada.

## La forma impresa no es normativa

La tarjeta devuelve bytes, y ahí acaba el contrato. Lo que se imprime en la hoja es cosa de la aplicación que la imprimió, y esa consecuencia se aceptó a sabiendas: **puede que una hoja sólo se pueda restaurar con la app que la imprimió.**

En la práctica hay dos codificaciones, y `recover.py` lee las dos:

- **Base32** (RFC 4648, en mayúsculas, 176 caracteres) — la recomendada. Su alfabeto es `A`–`Z` y `2`–`7`, así que los dígitos `0` y `1` no salen nunca, y quien lee un papel con nervios no los puede confundir con las letras `O` e `I`.
- **Hexadecimal** — 220 caracteres.

Los separadores dentro de un fragmento — espacios, guiones, dos puntos, saltos de línea — no significan nada y se quitan. Un fragmento puede ir partido en varias líneas, porque así lo imprimen las hojas.

## Los parámetros de Argon2id

Los tres bytes de la posición 105 son `[log2(memoria en KiB)] [iteraciones] [paralelismo]`. Lo que cabe en un byte, y lo que acepta un anfitrión: `log2`, de 1 a 30 (de 2 KiB a 1 TiB); iteraciones y paralelismo, de 1 a 255. Todo lo que se salga de ahí se rechaza por inservible: ningún anfitrión conforme lo imprime, y ninguna máquina podría ejecutarlo.

El perfil que imprime XAKA es **`[16][3][4]`** — 64 MiB, t=3, p=4 —, el mismo que usan las contraseñas de la propia tarjeta.

**Un anfitrión conforme tiene que negarse a restaurar por debajo del mínimo, `[16][3][1]`.** La codificación es monótona a propósito, para que la comprobación sea una comparación y no una tabla. No es por elegancia: la hoja que alguien tiene en la mano podría no ser nuestra, y a una herramienta que obedece el coste que declare la hoja se le puede dar una hoja cuyo estiramiento de la contraseña sea una sola iteración barata en un kilobyte de memoria.

La tarjeta guarda estos tres bytes sin interpretarlos, y no los lee nunca. El mínimo es una regla del **anfitrión**, y es el anfitrión quien la tiene que hacer cumplir.

## La contraseña de los fragmentos Shamir

**Normativo.** La contraseña de los fragmentos Shamir se escribe con **letras `A`–`Z` en mayúsculas y espacios sueltos**, nunca con un espacio al principio ni al final, y tiene **de 24 a 64 caracteres**, contando los espacios. Nada más: ni dígitos, ni minúsculas, ni acentos, ni símbolos.

Es la regla que aplica la app de los XAKA cuando se elige la contraseña, y una herramienta de recuperación aplica la misma cuando se teclea: **rechaza lo que no la cumple, dice por qué, y no lo corrige nunca**. Pasar a mayúsculas, recortar o juntar espacios al entrar sería una transformación entre lo que la persona tecleó y lo que se estira, que es justo lo que la regla quiere evitar. A quien se le dice «sólo mayúsculas», la vuelve a teclear; aquel a quien se le arregla en silencio no llega a saber nunca qué pone de verdad en su papel.

La contraseña entra en Argon2id como sus **bytes ASCII, exactamente como está escrita**. Todos los caracteres que permite la regla están ya en NFC de Unicode, así que esos bytes son también su UTF-8 y su forma NFC: no queda nada que dos implementaciones puedan normalizar de forma distinta.

**No** es la contraseña del XAKA. Es otro secreto, escrito en su propia hoja y guardado aparte de todos los fragmentos: los fragmentos sin ella no recuperan nada, y ella sin los fragmentos suficientes, tampoco.

## La recuperación

Las etiquetas que separan los dominios son de un byte: `TAG_ENC = 0x31`, `TAG_MAC = 0x32`, `TAG_NONCE = 0x33`.

**1. Interpolar.** Combine los fragmentos por interpolación de Lagrange en *x = 0* sobre GF(256), byte a byte a lo largo del bloque de 97 bytes. El cuerpo es el de AES: polinomio de reducción `0x11B`, generador 3. Esto reconstruye el bloque, no la clave. Pártalo en `salt`, `ciphertext` y `mac`, como arriba.

**2. Estirar la contraseña** — sus bytes ASCII, exactamente como se tecleó — hasta 32 bytes con Argon2id, con los parámetros leídos del fragmento y esta sal:

```
argon_salt = SHA256("XAKA-shamir-v1" || canonical_address_ascii)
```

**3. Derivar tres valores**, cada uno un SHA-256 de la etiqueta, la sal del bloque y la contraseña estirada:

```
k_mac   = SHA256(0x32 || salt || password32)              los 32 bytes
k_enc   = SHA256(0x31 || salt || password32)[0..16]       clave AES-128
nonce   = SHA256(0x33 || salt || password32)[0..16]
```

El nonce de CTR es **derivado**, no se toma del bloque. Usar la sal como nonce es el error evidente, y da una basura que parece verosímil.

**4. Comprobar el MAC antes que nada.**

```
HMAC-SHA256(k_mac, block[0..81])[0..16]  ==  mac
```

Compare en tiempo constante. Si no verifica, no devuelva nada. No devuelva una clave «por si es la buena».

**5. Descifrar** los 65 bytes de texto cifrado con AES-128-CTR y `k_enc`. El bloque contador es el **nonce** de 16 bytes con **los bytes 14 y 15 sustituidos** por un contador de bloques de 16 bits, big-endian, que empieza en cero. El nonce no se incrementa, y el contador no es una suma sobre el bloque entero. Parta el texto en claro en `d(32) ‖ flags(1) ‖ tail(32)`.

**6. Validar** `d` como clave privada de secp256k1, derivar la clave pública y calcular la dirección BIP86. Si esa dirección no es la de la hoja, la recuperación está mal aunque hayan pasado todas las sumas de comprobación.

**En la versión 2, compruebe antes los flags**: `0x0A`; y en la versión 1, el bit 3 — `0x08` — a cero. La cabecera de un fragmento sólo la cubre el CRC, y los flags van dentro del MAC, así que un juego cuya versión no concuerde con sus flags se tiene que rechazar, igual que la tarjeta se niega a restaurarlo. Después, derive la primera dirección para recibir de la cuenta, `m/86'/0'/0'/0/0` — dos pasos de BIP32 sin endurecer desde `d` y el código de cadena, hijo `0` e hijo `0` —, y compare su dirección BIP86 con la de la hoja. Devuelva la cuenta como la serializa BIP32: profundidad 3, número de hijo `0x80000000` y huella del padre `00000000`, porque la tarjeta no guarda ninguna clave maestra y BIP32 trata ese campo como informativo. Con ella va un descriptor que lleva **las dos** cadenas, `tr(xprv…/<0;1>/*)`: con `/0/*` a solas, una wallet no ve el cambio, que va a `/1/*`.

**En la versión 1, no pare si los bytes reservados no son cero.** Recupere la cuenta igual, con sus dos direcciones, y añada: «Estas hojas llevan un dato que esta versión no usa. Si falta dinero, escriba a XAKAMOTO.»

**En la versión 1, enseñe también la dirección `bc1q`** (decidido el 2026-12-10). La app enseña una Sol sin el cerrojo BIP86 también en SegWit: la dirección P2WPKH — BIP141, codificada en bech32 como dice BIP173 — de su clave con **la Y par**, la clave pública comprimida `02 ‖ x`, que es como la guarda la tarjeta. Enséñela con su descriptor, `wpkh(WIF)` de BIP382 con la suma de comprobación de BIP380, donde la WIF es la de la clave con la Y par. Una tarjeta guarda siempre la Y par, pero las hojas hechas de una WIF de otra wallet guardan `d` como la tenía esa wallet: cuando `d·G` tiene la Y impar, enseñe también la `bc1q` de `d` tal cual, `03 ‖ x`, con su propio descriptor. Ésa es la dirección que enseñaba la otra wallet, y un XAKA no la ve. La dirección BIP86 es la misma con las dos claves, porque Taproot sólo toma la x.

## La dirección

La sal se define sobre la dirección **canónica**: bech32m, en minúsculas. Esto importa en dos sentidos, y los dos le cuestan tiempo de verdad a una persona de verdad si se hacen mal.

**Unifique las mayúsculas.** Una dirección bech32m no distingue mayúsculas de minúsculas, según BIP173, y los códigos QR la llevan en mayúsculas porque ése es su modo compacto. Una implementación que haga el hash de la dirección tal cual dará otra sal para una transcripción perfectamente válida, y el fallo sale como un MAC que no casa: un mensaje que acusa a la contraseña cuando la contraseña estaba bien. Rechace la mezcla de mayúsculas y minúsculas, que BIP173 prohíbe de todos modos.

**Compruebe antes la suma de la dirección.** Sin eso, un carácter equivocado en la dirección no se distingue de una contraseña equivocada: los dos salen como un fallo del MAC, y la persona no puede saber cuál de los dos tiene que repasar. bech32m existe precisamente para detectar esto.

**Exija una dirección de Taproot**: bech32m, versión de testigo 1, un programa de 32 bytes. Una dirección SegWit anterior (bech32, de las que empiezan por `bc1q`) es una dirección válida y no es la buena, y una herramienta debe decir exactamente eso, en vez de avisar de una errata que no existe.

**En una cuenta HD, la hoja lleva la primera dirección para recibir de la cuenta**, `m/86'/0'/0'/0/0` (decidido el 2026-10-10). Una cuenta tiene una dirección por pago, y ésta es la que existe antes del reparto — la app la deriva de la xpub —, la que vuelve con la cuenta restaurada y la misma en una copia de la cuenta. Es la sal del estiramiento, exactamente como arriba.

**No limite la red.** La suma de comprobación ya cubre el prefijo, y una pieza de pruebas se tiene que poder restaurar en la red que usara. El SDK de XAKA acepta aquí cualquier red, y una herramienta que acepte menos que la app deja hojas que se abren en una y no en la otra.

## Por qué la sal es la dirección

Es la decisión de diseño que antes se pregunta, así que conviene decirlo claro.

La dirección es un **tercer dato necesario** que no está en los 110 bytes y no se puede sacar de ellos. No es un descuido. Ninguna otra cosa disponible serviría:

- **El identificador de la tarjeta, no.** La tarjeta que restaura es otra tarjeta, por construcción: de eso se trata, de que la original ya no está.
- **Ni el identificador del reparto ni la sal del propio bloque**, por pura cronología: el anfitrión tiene que mandar a la tarjeta la contraseña ya estirada *antes* de que la tarjeta haya hecho ninguno de los dos.

Hace falta un valor propio de cada cuenta, conocido **antes** del reparto y recuperable **después**. La dirección impresa es el único que hay.

Una constante fija funcionaría mecánicamente, y no se debe usar. Dejaría el estiramiento sin sal, en la práctica, para todos los XAKAs impresos jamás, de modo que un solo cálculo previo serviría contra todos a la vez.

Use la **dirección**, no la clave pública. La dirección codifica la clave de salida ya ajustada, y no la interna, y lleva una suma de comprobación.

## Respuestas conocidas

El formato de arriba no es una especificación escrita a partir de un documento. Se probó contra un NXP J3R180 de verdad con el applet de XAKA: un reparto de 2 de 3 en la tarjeta, los tres fragmentos leídos de ella y la clave reconstruida sin ninguna tarjeta presente. La clave pública que sacó la herramienta coincidió con la que declaraba la tarjeta, y las tres parejas de fragmentos dieron la misma clave privada.

La diferencia importa. Unos fragmentos generados por el mismo autor que escribió el lector no probarían nada: una mala lectura del applet estropearía igual el generador y el lector, y la prueba seguiría pasando. La tarjeta es la única autoridad.

Los fragmentos están publicados en [`example/demo-shares.txt`](example/demo-shares.txt), con el perfil de Argon2id de producción, para que cualquier implementación independiente tenga algo conforme contra lo que comprobarse:

| | |
|---|---|
| Contraseña de los fragmentos Shamir | `xakamoto demo coin do not fund` — elegida antes de la regla, véase abajo |
| Dirección | `bc1pt6y43qal0505j05zt4s5c77jstyxmx6sarnquhhg3d9gl559r6yszlvs34` |
| Argon2id | `[16][3][4]` — 64 MiB, t=3, p=4 |
| Contraseña estirada | `D02F8E0E819B7E07B9E4BA4B4F1F6EEDE18AF8BB54EF14FD98825BB0DE580DE2` |
| Identificador del reparto | `BC7E71DC` |
| Clave pública (sólo la x) | `64B48BE8E392F15D05FB3E6B0405875611CD7B8E9581328E8E8D6DDEC7317CB5` |
| Clave privada | `A99F6E042A20E16A0F9478158F497B1258D09E741D1CA899A4C2A148716AF3D4` |

Esa wallet está quemada por publicarla. No le envíe fondos nunca.

**Este juego es anterior a la regla de la contraseña.** La suya va en minúsculas, así que una herramienta conforme la rechaza tal como se teclea. Todo lo demás de la tabla sigue siendo una respuesta conocida válida: la contraseña estirada es la salida correcta de Argon2id para ese texto, esa sal y ese perfil, y los pasos 1 y del 3 al 6 no dependen para nada de la regla. Se cambiará por un juego cuya contraseña cumpla la regla, hecho igual: en una tarjeta. El juego de la versión 2, más abajo, ya la cumple.

### Versión 2: una cuenta HD

Hecho igual, en la misma tarjeta, con la cuenta de una wallet HD: un reparto de 2 de 3, los tres fragmentos leídos de la tarjeta, y la clave privada y el código de cadena de la cuenta leídos de la propia tarjeta, con `VER_XPRV`, para juzgar con ellos la herramienta. `recover.py` da la misma cuenta y la misma primera dirección, tanto con la contraseña estirada a partir de la dirección como con los bytes ya estirados. Su contraseña cumple la regla.

Los fragmentos están en [`example/demo-shares-hd.txt`](example/demo-shares-hd.txt):

| | |
|---|---|
| Contraseña de los fragmentos Shamir | `XAKAMOTO DEMO HD ACCOUNT DO NOT FUND` |
| Dirección — la primera para recibir de la cuenta, `m/86'/0'/0'/0/0` | `bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6` |
| Argon2id | `[16][3][4]` — 64 MiB, t=3, p=4 |
| Contraseña estirada | `BDC39B11EA0013447F075FA4E9712B44A62B07188E9583CE45CC51EFAF011185` |
| Identificador del reparto | `22969ABB` |
| xpub de la cuenta | `xpub6BemYiVNp19a1EoazPKHHRLdfJ3gbmAQ9cLezbVt35xYpy7qAqifLaGgEbagkHVkwXriDTSRZBwpSTyCeojFCg29kfG9zB338jQBTXZFyiG` |
| xprv de la cuenta | `xprv9xfR9CxUydbGnkj7tMnGvHPu7GDCCJSYnPR4CD6GUkRZxAngdJQQnmxCPJucMSwdJ7qzMuoFra18DEjv5QAFzV7iikJJNPPgNoPiwQD36Rs` |

Esa cuenta está quemada por publicarla. No envíe fondos nunca a ninguna de sus direcciones.

### Versión 1: las direcciones `bc1q` de una Sol

HASH160 y bech32 se anclan en sus propios estándares, que comprueba `recover.py --selftest`: RIPEMD-160, contra los vectores de sus autores; P2WPKH, contra BIP173; y `wpkh()`, contra BIP382, cuya clave tiene la Y impar. La clave de abajo es la de `sol-wif-2of3`, el vector de las hojas hechas de una WIF (`tests/vectors-ida.json`): su Y es impar, así que tiene dos direcciones `bc1q`. Las dio `hashlib`, sobre OpenSSL, para esos vectores, y `recover.py`, con su propio RIPEMD-160, da las mismas.

| | |
|---|---|
| Clave privada `d`, como la da su WIF | `FB1A24E977C82202FCCBACE48AF083910FE3082066493F3208F2AFA925C9EE33` |
| Su WIF | `L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6q` |
| Su dirección BIP86, la que imprimen las hojas | `bc1pxar99p3k3pv9pjmeudy47ck8usyz2pm54qacp7h5rc5m058gepws0jyqyn` |
| La `bc1q` de la clave con la Y par, `n − d`: la que enseña un XAKA | `bc1q82f2snvkty9rr30xsezzy2vr4av4cy3gpvxwnm` |
| Su descriptor | `wpkh(KwPEPiq33wb37sWfhh5b1Kfp1H9afuj6XNLddEexFxsPPSnPsvmF)#w9lx5jhw` |
| La `bc1q` de `d` tal cual: la que enseñaba la otra wallet | `bc1q7cjcjvcnrp046ndckkfc76ge2yh9u32mp4hg4u` |
| Su descriptor | `wpkh(L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6q)#9ld2x8p7` |

La clave del juego de demostración de la versión 1, de una tarjeta, tiene la Y par, así que sólo tiene una: `bc1qntuguttnduvs7jdqwhzkz7n865rcau27jgkx2m`, con `wpkh(L2uSCtcZHyFhT36sgXnHLDy9oayy8FwehUfpvUFoydYXyh5ic2ib)#9mkd35cz`.

Las dos claves están quemadas por publicarlas. No envíe fondos nunca a ninguna de sus direcciones.

## La hoja impresa

*Añadido el 2026-11-18.*

Lo impreso es exactamente lo que lee la herramienta, y las dos cosas se comprueban con los mismos vectores.

### El texto impreso

22 líneas, cada una con 8 caracteres de Base32 (RFC 4648, en mayúsculas), un espacio y su carácter de control. El número de línea va delante, aparte, y no cuenta. Al leer, la herramienta ignora los espacios, **comprueba el carácter de control de cada línea antes que nada**, para decir cuál está mal copiada, y lo quita; si se teclea el número de línea, tiene que ser el de su sitio. Así lee las hojas la página, y `recover.py` desde el 2026-12-18: antes sólo leía los 176 caracteres sin los de control, y una hoja tecleada tal como está impresa no la abría.

**El carácter de control** de la línea `L` (de 1 a 22) es el carácter de Base32 del valor:

`c = L ⊕ α⁸·v₁ ⊕ α⁷·v₂ ⊕ α⁶·v₃ ⊕ α⁵·v₄ ⊕ α⁴·v₅ ⊕ α³·v₆ ⊕ α²·v₇ ⊕ α·v₈`

En la fórmula:
- `v₁` … `v₈` son los valores de los ocho caracteres: `A` = 0 … `Z` = 25, `2` = 26 … `7` = 31.
- Las cuentas se hacen en el cuerpo de 32 elementos GF(2⁵), con el polinomio `x⁵ + x² + 1`.
- `α` es `x`, que vale 2, y `⊕` es el XOR.

Es la idea del dígito de control del IBAN o del ISBN, en el alfabeto de las hojas. Cumple lo que se pide:

- **Un carácter cambiado se detecta siempre**, porque ninguna posición pesa cero.
- **Dos caracteres seguidos intercambiados se detectan siempre**, también el último con el de control, porque dos posiciones vecinas nunca pesan lo mismo.
- **Una línea en el sitio de otra se detecta siempre**, porque el número de línea entra en la cuenta.

Comprobado en 3.000 líneas al azar: los 837.000 cambios de un carácter, los 23.269 intercambios de vecinos y las 63.000 líneas fuera de sitio se detectan todos. Dos errores en la misma línea pasan una vez de cada 32, y entonces los para el CRC-16 del fragmento.

Ejemplo: la primera línea del fragmento 1 de la Luna de demostración es `AIBAGIUW M`.

### El QR

En modo alfanumérico, y sólo esto:

`XAKA-SHAMIR:<versión>:<dirección>:<fragmento>`

- `<versión>` es la del formato del fragmento: `1` en una Sol y `2` en una Luna. El fragmento lleva la misma en su primer byte, y si no casan, la hoja se rechaza.
- `<dirección>` es la de la hoja, en mayúsculas, porque el modo alfanumérico no tiene minúsculas. La dirección es la misma.
- `<fragmento>` son los 110 bytes en Base32 y en mayúsculas: 176 caracteres. Van sin los caracteres de control, que en el QR sobran porque el QR corrige sus propios errores.
- No lleva espacios ni saltos de línea. Si algún día cambia la forma, cambia el prefijo.
- La herramienta lee también el texto del QR, tal como lo da un lector de QR, y toma de él la dirección: todos los de un reparto llevan la misma, y si se da otra, se niega.

Son 253 caracteres. Según la tabla del estándar, caben en un QR de 53 × 53 módulos con corrección M, o de 61 × 61 con corrección Q, que aguanta más manchas. El QR del fragmento 1 de la Luna de demostración es:

`XAKA-SHAMIR:2:BC1P9C4JA6TY69Z9CAJ5J9VY4GX7ERY8R7M68L82J7YTD2KDVCZ6FM3Q0L45U6:AIBAGIUWTK5QD6YCJZN6XWQZAH6BSN4HKZPR46ZAIWZP6ORWEL53VDGL2ZH2TKVCN4VVPNUTDSF5F2JJYEHD7PBJEZP3DB3DT3XGCVCNSMZQI3KUO2KXGM3UTHU2P4SDZ6LLG7JNM7THM5Y6MMHDBTHHL2QKKGTROZDTOGKRCABQJYWV`

### Las direcciones de la hoja

La hoja de una Sol lleva su dirección de Taproot, y la de una Luna, su primera dirección para recibir: la de la sal, y la que lleva el QR. **La de una Sol `bc1q` lleva dos**: «Dirección para comprobar las hojas», la de Taproot, que sigue siendo la sal y la del QR, y «Dirección para recibir», su `bc1q`, que no entra en ninguna cuenta. La herramienta pide la primera; si le dan la `bc1q`, dice que es la de recibir y no la sal.

### Lo que da la herramienta

- **De una Sol**:
  - la clave en WIF, con su QR, como la hoja de la clave de la app;
  - el descriptor `tr(…)`, con su suma de comprobación;
  - su dirección;
  - su `bc1q`, la de la clave con la Y par (`02 ‖ x`), la que enseña la app en una Sol sin cerrojo, con `wpkh(…)` y su suma; con la Y impar, además la `bc1q` de la clave tal cual (`03 ‖ x`), la que enseñaba la wallet de donde salió, con su propio descriptor;
  - y, si los 32 bytes reservados no son cero, el aviso de que las hojas llevan un dato que esta versión no usa.
- **De una Luna**, lo mismo que la hoja de la clave de una cuenta HD, con el mismo texto que da el SDK, carácter a carácter:
  - el descriptor de la cuenta, `tr(xprv…/<0;1>/*)`, con su suma y su QR;
  - debajo, los dos de una sola cadena, `…/0/*` y `…/1/*`, para las wallets que no leen `<0;1>`;
  - la primera dirección para recibir.
- **En las dos, la primera dirección va al lado de lo que se importa.** Si la primera dirección que enseña la wallet es ésa, la importó bien.

### Los vectores

Los saca una tarjeta, nunca la herramienta, que sería comprobarse a sí misma.

- **Dos juegos, una Sol (v1) y una Luna (v2)**, de un XAKA de pruebas. Cada uno es un reparto de 2 de 3, con una contraseña que cumple la regla. La Sol sustituye al vector v1 de hoy, cuya contraseña es anterior a la regla.
- **De cada hoja**: los 110 bytes, sus 22 líneas impresas con su carácter de control, y su QR.
- **De cada juego**:
  - lo que tiene que dar la herramienta;
  - lo que tiene que rechazar: un carácter cambiado, dos intercambiados, una línea fuera de sitio y un QR cuya versión no casa con el fragmento.
- Para sacarlos hace falta un lector de tarjetas.
- **El campo reservado de la versión 1** tiene su propio vector, `sol-reserved-2of3` (`tests/vectors-reserved.json`), porque las hojas de la app lo llevan a cero. Está hecho con `hashlib` y OpenSSL, con el mismo código que rehace byte a byte los dos juegos de demostración de la tarjeta.
- **Las `bc1q` de una Sol** tampoco salen de una tarjeta, que no las calcula: las anclan BIP173, BIP382 y los vectores de RIPEMD-160 de sus autores. Las de `sol-wif-2of3`, con la Y impar, las dio `hashlib` (2026-12-10).

### Las palabras

Las mismas en las hojas, en la herramienta y en las guías:

| Español | Inglés |
|---|---|
| Fragmento Shamir 1 de 3 | Shamir fragment 1 of 3 |
| Contraseña de los fragmentos Shamir | Shamir fragments password |
| Dirección *(de una Sol)* | Address |
| Primera dirección para recibir *(de una Luna)* | First receive address |
| Dirección para comprobar las hojas *(de una Sol `bc1q`, la de Taproot)* | Address to check the sheets |
| Dirección para recibir *(de una Sol `bc1q`, su `bc1q`)* | Receive address |

XAKAMOTO — [xakamoto.com](https://xakamoto.com)
