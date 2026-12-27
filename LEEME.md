[Read in English](README.md)

# Recuperar una cuenta de XAKA desde sus hojas

Esta herramienta abre la cuenta de un XAKA con sus hojas de papel: sin el XAKA, sin XAKAMOTO y sin internet. Es un solo fichero, `xaka-recovery.html`, que se abre en el navegador. No se instala nada. También las hace, para una cuenta que quiera guardar en un XAKA: [más abajo](#hacer-las-hojas-de-una-cuenta-para-un-xaka).

**Probada en Edge y Brave. Con otro navegador puede fallar: use uno de estos dos.**

## 1. Lo que hace falta

- **Sus hojas de los fragmentos Shamir.** No todas: las que pida su reparto. La primera hoja que enseñe le dirá cuántas.
- **La hoja de la contraseña de los fragmentos Shamir.** Es otra hoja, aparte de los fragmentos.
- **Un ordenador** con Edge o Brave. Con cámara se leen los QR; sin cámara, puede usar una foto de cada hoja o teclearla.
- **Su wallet nueva**, donde irá su bitcoin. Le hará falta la dirección para recibir de su wallet nueva.

## 2. Descargar el fichero

Descargue `xaka-recovery.html` de la página de versiones de este repositorio: [github.com/byXAKAMOTO/xaka-shamir-recovery/releases](https://github.com/byXAKAMOTO/xaka-shamir-recovery/releases). Es la dirección que llevan impresa sus hojas.

## 3. Comprobar que es el publicado

Cada versión publicada tiene una huella, un SHA-256 de 64 caracteres. Está en la página de la versión y en [xakamoto.com/recuperar/](https://xakamoto.com/recuperar/). Saque la huella del fichero que ha descargado y compare las dos, carácter a carácter. Da igual que salgan en mayúsculas o en minúsculas.

- **Windows.** Pulse la tecla de Windows, escriba `powershell` y pulse Intro. Pegue esto y pulse Intro:

  ```powershell
  Get-FileHash "$HOME\Downloads\xaka-recovery.html" -Algorithm SHA256
  ```

- **Mac.** Abra Terminal. Pegue esto y pulse Intro:

  ```bash
  shasum -a 256 ~/Downloads/xaka-recovery.html
  ```

- **Linux.** Abra un terminal. Pegue esto y pulse Intro:

  ```bash
  sha256sum ~/Downloads/xaka-recovery.html
  ```

Si las dos huellas no son iguales, **no abra el fichero**. Descárguelo otra vez.

## 4. Abrirlo y seguir la pantalla

Mejor desconecte antes el ordenador de internet: la página no se conecta a nada, ni lo intenta. Después, haga doble clic en el fichero. Si se abre en otro navegador, haga clic con el botón derecho y ábralo con Edge o Brave.

La página le pide todo paso a paso, en castellano o en inglés:

1. Lee cada hoja: su QR con la cámara o desde una foto, o tecleada línea a línea. Si una línea está mal copiada, le dice cuál.
2. Le pide la contraseña de los fragmentos Shamir.
3. Comprueba la cuenta antes de enseñar nada: si la dirección que abre no es la de sus hojas, no enseña nada.
4. Le enseña lo que necesita su wallet nueva, con la dirección de sus hojas al lado.

No guarda nada. Al cerrar la pestaña, desaparece todo.

## 5. Después, con Sparrow

[Sparrow](https://sparrowwallet.com) es una wallet gratuita para Windows, Mac y Linux. Instálela en el mismo ordenador. Sparrow necesita internet para ver el saldo y para enviar: para esta parte, vuelva a conectar el ordenador. La página sigue sin conectarse a nada.

Taproot, con Sparrow. Electrum no tiene Taproot: sirve sólo para una dirección `bc1q`, con `p2wpkh:` delante de la WIF.

**Una cuenta Sol (en las hojas, «Dirección»):**

1. Abra en Sparrow su wallet nueva, la que va a recibir el bitcoin.
2. *Tools → Sweep Private Key*. En *Private Key*, pegue la clave privada (WIF) que le da la página. En *Script Type*, elija *Taproot (P2TR)*.
3. Compruebe que en *Address* sale la dirección de sus hojas. Si no es esa, pulse *Cancel* y pare.
4. En *Sweep to*, Sparrow pone una dirección para recibir de la wallet que tiene abierta: compruebe que es su wallet nueva. Después, *Create Transaction*, y envíelo.

La página le da también la dirección bc1q de esa clave, la que enseña la app XAKA Tap para una Sol sin cerrojo, con su clave privada; con hojas hechas de una WIF puede darle dos. Si tiene bitcoin en una de ellas, repita los pasos 2 a 4 con la clave privada (WIF) de esa dirección y, en *Script Type*, *Native Segwit (P2WPKH)*. Si la página dice que sus hojas llevan un dato que esta versión no usa, la cuenta se abre igual, con sus direcciones; si falta dinero, escriba a XAKAMOTO.

**Una cuenta Luna (en las hojas, «Primera dirección para recibir»):**

1. *File → New Wallet*. Póngale un nombre y créela.
2. En su pestaña *Settings*, junto a *Descriptor*, pulse *Edit…*, pegue el descriptor que le da la página, el que lleva `<0;1>`, y acepte. Después pulse *Apply*.
3. En la pestaña *Addresses*, la primera dirección tiene que ser la de sus hojas. Si no es esa, pare.
4. Envíelo todo a la dirección para recibir de su wallet nueva.

Sparrow enseña esa cuenta como *Master Key*, con *Derivation* `m`: es lo esperado, porque las hojas guardan la cuenta y no la raíz de la wallet. Las direcciones son las buenas.

Desde ese momento, no use nunca más la clave ni la cuenta de antes.

**Lo probado.** Con Sparrow 2.5.6 en Windows, sin mover dinero: el descriptor de una cuenta Luna crea una wallet cuya primera dirección es la de las hojas, y *Sweep Private Key* enseña la dirección de una cuenta Sol antes de crear nada. **Lo no probado:** el envío.

## Hacer las hojas de una cuenta para un XAKA

Si tiene una frase semilla, una xprv o una WIF y quiere guardar esa cuenta en un XAKA, la misma página hace sus hojas de los fragmentos Shamir, como las que imprime un XAKA. En su primera pantalla: *Hacer hojas para un XAKA*.

**Esta clave ya ha estado fuera de un XAKA. Un XAKA la guardará, pero no podrá decir que nació en su chip.** Lo más seguro es crear la cuenta en el propio XAKA: haga estas hojas sólo si ya tiene la clave y quiere usarla con un XAKA.

- **Una frase semilla** de 12 a 24 palabras, en inglés, español, francés, italiano, portugués o checo, con su passphrase si la tiene, o **la xprv de la cuenta** `m/86'/0'/0'`: una cuenta Luna, la cuenta 0 de Taproot.
- **Una WIF**: una cuenta Sol sin cerrojo, con esa clave sola.

Antes de hacer nada, la página enseña la primera dirección de la cuenta, para compararla con la de su otra wallet. Un XAKA con estas hojas sólo verá el bitcoin de esa cuenta en Taproot y, en una cuenta Sol, también el de la dirección bc1q que le enseña la página: lo que tenga en otras direcciones o en otras cuentas, muévalo antes desde su otra wallet. Después, la página le pregunta cuántas hojas, con cuántas se reconstruye la cuenta, y la contraseña de los fragmentos Shamir, que se escribe a mano en una hoja aparte. Cada hoja se imprime sola, en el idioma de la página, y la página lee cada una, por su QR y por sus 22 líneas, antes de enseñársela. Como al recuperar, no se conecta a nada ni guarda nada.

Para llevar la cuenta a un XAKA: la app XAKA Tap, «Restaurar backup Shamir». Compruebe que el XAKA enseña la misma primera dirección.

Su frase semilla, su xprv o su WIF siguen abriendo la cuenta, con XAKA o sin él: quien las tenga tiene su bitcoin.

**Lo probado.** Las hojas, byte a byte contra los vectores de [`tests/vectors-ida.json`](tests/vectors-ida.json), cuyo generador rehace los juegos de demostración de una tarjeta de verdad, y `recover.py` las abre; en Edge y Brave, impresas a PDF y leídas de nuevo.

> Con «Restaurar backup Shamir», en las versiones de la app XAKA Tap que lo incluyan, puede llevar a un XAKA la cuenta de sus hojas. Esta página reconstruye la cuenta desde ellas sin necesidad de la app.

## Lo técnico

- [`FORMAT.es.md`](FORMAT.es.md): el formato de las hojas, byte a byte, y sus respuestas conocidas.
- [`example/`](example/): dos juegos de demostración, hechos por una tarjeta de verdad. No envíe nunca fondos a ellos.
- [`RECOVER-PY.es.md`](RECOVER-PY.es.md): `recover.py`, la misma recuperación en Python, para quien la prefiera.
- [`tests/`](tests/test_page.py): las pruebas de la página, contra `recover.py`, en Edge y Brave, y los vectores de las hojas que hace ([`tests/vectors-ida.json`](tests/vectors-ida.json)).
- [`vendor/`](vendor/SOURCES.es.md): el código de terceros, las listas de palabras de BIP39 y la fuente que van dentro de la página, y de dónde salen.

Si la página falla en otro navegador, cualquiera puede avisar o arreglarlo en este repositorio: el código es abierto.

Apache 2.0: [`LICENSE`](LICENSE) y [`NOTICE`](NOTICE). XAKAMOTO — [xakamoto.com](https://xakamoto.com)
