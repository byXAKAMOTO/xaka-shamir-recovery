[Read in English](RECOVER-PY.md)

# xaka-shamir-recovery

Recupere una wallet de XAKA con los fragmentos de su copia de seguridad en papel: la clave privada de una wallet de una sola dirección, o la cuenta de una wallet HD. **Sin tarjeta. Sin internet. Sin pedir permiso a nadie.**

Existe para que su cuenta nos sobreviva. Un XAKA es un instrumento al portador: si la tarjeta muere y la única forma de volver es otro XAKA, su dinero depende de que una empresa siga existiendo. Eso no es aceptable, así que el formato está publicado entero y esta herramienta no depende de nada.

`recover.py` escribe sus mensajes en inglés. Aquí van tal como los verá, con su explicación en español.

---

> ### 🚨 Si necesita recuperar una cuenta ahora mismo
>
> Vaya directamente a **[Haga esto ahora](#haga-esto-ahora)** y siga los pasos en orden, de arriba abajo. Son unos cinco minutos. No necesita entender nada más de esta página.

---

## Las tres cosas que tiene que tener

Las tres. No hay forma de evitar ninguna, y nadie, nosotros incluidos, puede recuperarle una cuenta si falta una.

| | Qué | Dónde está |
|---|---|---|
| 1 | **Fragmentos suficientes.** Al menos N, donde N es el umbral. En una copia de «2 de 3», dos hojas cualesquiera. | En sus hojas de papel. |
| 2 | **La contraseña de los fragmentos Shamir.** Letras mayúsculas `A`–`Z` en grupos separados por un solo espacio, al menos 24 caracteres. | En su propia hoja, guardada aparte de los fragmentos. **No** está en las hojas de los fragmentos ni **tampoco** en la tarjeta. |
| 3 | **La dirección de la wallet**, el texto largo `bc1p…`. En una cuenta HD es la primera dirección para recibir de la cuenta. | Impresa en las hojas de los fragmentos. |

**Con menos fragmentos que el umbral no se recupera nada.** Ni una clave más débil, ni parte de una clave: nada. Es el esquema de Shamir funcionando bien, no un fallo que se pueda discutir.

**La contraseña de los fragmentos Shamir no es la contraseña de su XAKA.** Son secretos distintos. Si pierde la contraseña de los fragmentos Shamir, la cuenta está perdida aunque tenga todas las hojas sobre la mesa. Nada ni nadie se la puede comprobar.

---

## Haga esto ahora

### Paso 1 — Compruebe que tiene Python

Abra un terminal (en Windows: pulse `Win`, escriba `powershell` y pulse Intro) y ejecute:

```bash
python --version
```

Necesita **Python 3.7 o posterior**. Hecho y probado con Python 3.14.5, en Windows 11.

- Si sale `Python 3.7.x` o más, bien: vaya al paso 2.
- Si Windows dice que no reconoce el término, o abre la Microsoft Store, pruebe con `py --version`. Si eso funciona, use `py` en vez de `python` en todo lo que sigue.
- Si no tiene Python, instálelo desde **https://www.python.org/downloads/**. En Windows, marque **"Add python.exe to PATH"** en la primera pantalla del instalador, y después cierre el terminal y vuelva a abrirlo.

### Paso 2 — Consiga la herramienta

```bash
git clone https://github.com/byXAKAMOTO/xaka-shamir-recovery.git
```

```bash
cd xaka-shamir-recovery
```

**¿No tiene git?** No le hace falta, y tampoco el repositorio entero. `recover.py` es **un solo fichero que lo lleva todo**: descargue sólo ese fichero de https://github.com/byXAKAMOTO/xaka-shamir-recovery, póngalo en cualquier carpeta, y todo lo de abajo funciona salvo la demostración del paso 4. Es a propósito: un fichero se puede imprimir, mandárselo por correo a uno mismo o guardarlo veinte años en una memoria USB.

### Paso 3 — Compruebe que la herramienta no está rota ni manipulada

```bash
python recover.py --selftest
```

Esto comprueba las cuentas de la propia herramienta contra estándares publicados — AES contra FIPS-197, la suma de comprobación contra su valor de prueba, la codificación de las direcciones contra los vectores de BIP350 de Bitcoin, la cuenta HD contra los de BIP86, RIPEMD-160 contra los de sus autores y la dirección `bc1q` contra BIP173 y BIP382 — y abre los dos juegos de demostración de abajo hasta las respuestas que dio una tarjeta de verdad. La última línea tiene que decir:

```
  Every check passed.
```

Significa que han pasado todas las comprobaciones. **Si no dice eso, pare.** No use esta copia. Descárguela otra vez de la dirección de arriba.

### Paso 4 — Compruebe que *su* ordenador funciona, con una cuenta de demostración

Hágalo antes de tocar su propia cuenta. Le cuesta treinta segundos y separa «la herramienta está rota» de «he tecleado algo mal», que es lo más útil que puede saber cuando está nervioso.

```bash
python recover.py --shares-file example/demo-shares.txt --password-hex D02F8E0E819B7E07B9E4BA4B4F1F6EEDE18AF8BB54EF14FD98825BB0DE580DE2
```

Debería ver:

```
  3 shares read, all CRCs good.
  threshold 2 of 3, set id BC7E71DC
  using indices [1, 2]

  MAC verified: the password is right and the shares belong together.

  ====================================================================
  RECOVERED
  ====================================================================
    BIP86 address   bc1pt6y43qal0505j05zt4s5c77jstyxmx6sarnquhhg3d9gl559r6yszlvs34
    bc1q address    bc1qntuguttnduvs7jdqwhzkz7n865rcau27jgkx2m
    public key      64B48BE8E392F15D05FB3E6B0405875611CD7B8E9581328E8E8D6DDEC7317CB5
    wallet flags    0x00

    PRIVATE KEY     L2uSCtcZHyFhT36sgXnHLDy9oayy8FwehUfpvUFoydYXyh5ic2ib   (WIF)

    BIP86 descriptor tr(L2uSCtcZHyFhT36sgXnHLDy9oayy8FwehUfpvUFoydYXyh5ic2ib)#s04c53q8
    bc1q descriptor  wpkh(L2uSCtcZHyFhT36sgXnHLDy9oayy8FwehUfpvUFoydYXyh5ic2ib)#9mkd35cz

  Check the addresses against a block explorer BEFORE trusting this key. If they are
  not the coin you expected, stop: the shares or the password belong to another one.
  The key is in WIF, the form wallets take; each descriptor carries it, and Bitcoin
  Core imports them as they are. The bc1q address is this same key in SegWit
  (P2WPKH): the one the XAKA app shows for a Sol without the BIP86 lock.

  --------------------------------------------------------------------
  XAKA Shamir Shares Recovery Tool  -  by XAKAMOTO(TM), 2026
  https://xakamoto.com   -   Apache-2.0, free to use, fork and mirror.
  --------------------------------------------------------------------
```

El fichero de demostración tiene tres fragmentos y la herramienta sólo necesita dos: por eso dice «3 shares read» (tres fragmentos leídos) y después «using indices [1, 2]» (usa el 1 y el 2). Es lo correcto.

El aviso del final dice que compruebe las direcciones en un explorador de bloques **antes** de fiarse de la clave, y que pare si no son las que esperaba.

Es una clave de verdad, de una tarjeta de verdad de nuestro banco de desarrollo, publicada a propósito para que tenga una respuesta conocida con la que comparar. **Está quemada: no envíe nunca fondos a esa dirección.**

Si le ha salido eso, la herramienta funciona y su Python también. A partir de aquí, todo son sus propios datos.

**Si sus hojas son de una cuenta HD** — se lo dice la herramienta, y también cada fragmento: empieza por `02` en vez de por `01` —, practique también con éste:

```bash
python recover.py --shares-file example/demo-shares-hd.txt --password-hex BDC39B11EA0013447F075FA4E9712B44A62B07188E9583CE45CC51EFAF011185
```

Recupera la **cuenta**, en vez de una clave:

```
  ====================================================================
  RECOVERED  -  the account of an HD wallet, m/86'/0'/0'
  ====================================================================
    first address   bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6
    account xpub    xpub6BemYiVNp19a1EoazPKHHRLdfJ3gbmAQ9cLezbVt35xYpy7qAqifLaGgEbagkHVkwXriDTSRZBwpSTyCeojFCg29kfG9zB338jQBTXZFyiG
    wallet flags    0x0A  (HD, BIP86-locked)

    ACCOUNT XPRV    xprv9xfR9CxUydbGnkj7tMnGvHPu7GDCCJSYnPR4CD6GUkRZxAngdJQQnmxCPJucMSwdJ7qzMuoFra18DEjv5QAFzV7iikJJNPPgNoPiwQD36Rs
```

y, detrás, los descriptores que hay que importar. Esa cuenta también está quemada: no envíe nunca fondos a ninguna de sus direcciones.

### Paso 5 — Teclee sus fragmentos en un fichero

Haga un fichero de texto sin formato — llámelo `my-shares.txt` — y teclee en él cada hoja **tal como está impresa**: sus 22 líneas, cada una con sus ocho caracteres, un espacio y el carácter de control al final. Los números de línea de delante son opcionales.

```
1  AIBAGIUW M
2  TK5QD6YC E
3  JZN6XWQZ R
…
22 …

1  …
```

Las reglas, para que no pierda el tiempo:

- **Teclee cada línea con su carácter de control**, el último. La herramienta comprueba cada línea por separado, así que si una está mal copiada le dice cuál: corrige esa línea, no la hoja entera.
- **O pegue el texto de su código QR**, leído con cualquier app lectora de QR: una línea que empieza por `XAKA-SHAMIR:`. Lleva también la dirección, así que con él puede quitar `--address` en el paso 6. Puede mezclar: unas hojas tecleadas y otras por su QR.
- También acepta el fragmento a secas, sin los caracteres de control: sus 176 letras y dígitos, o 220 en hexadecimal, en una línea o partido en varias.
- Los espacios dentro de una línea no cuentan. En los fragmentos valen mayúsculas o minúsculas; con la contraseña es distinto, como verá en el paso 6.
- Deje una **línea en blanco entre una hoja y la siguiente**, para que usted vea bien dónde acaba cada una.
- Las líneas que empiezan por `#` no cuentan, así que puede escribirse notas.
- Sólo necesita **N** fragmentos, no todos. Teclear uno de más es una comprobación útil: si una hoja tiene una errata, la herramienta dice qué fragmento es.

Guárdelo en la misma carpeta que `recover.py`, o recuerde su ruta completa.

### Paso 6 — Recupere su cuenta

**Si tiene escrita la contraseña de los fragmentos Shamir**: es lo normal. Instale primero el único paquete opcional:

```bash
pip install argon2-cffi
```

(O `pip install -r requirements.txt`, que instala ese mismo paquete. Si no encuentra `pip`, use `python -m pip`.)

> ⚠️ **Instálelo *antes* de desconectarse de internet.** Es lo único de aquí que necesita la red. Si ya está en un ordenador aislado, ejecute `pip download argon2-cffi -d wheels` en uno conectado, lleve la carpeta `wheels` al otro, y allí `pip install --no-index --find-links wheels argon2-cffi`.

Los fragmentos de demostración de una sola dirección se hicieron antes de la regla de la contraseña, y la suya va en minúsculas, así que la herramienta la rechaza tal como se teclea, que es exactamente lo que debe hacer. Los de la cuenta HD cumplen la regla, así que sirven para practicar con una contraseña de verdad: ponga `--address bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6` y teclee `XAKAMOTO DEMO HD ACCOUNT DO NOT FUND` cuando la pida.

Para su propia cuenta, ponga su fichero y su dirección, y teclee su contraseña cuando la pida. No enseña lo que teclea:

```bash
python recover.py --shares-file my-shares.txt --address bc1p_your_address_here
```

Si su fichero tiene el texto de los códigos QR de las hojas, la dirección ya está en él: quite `--address`.

**Teclee la contraseña exactamente como está escrita en su hoja:** letras mayúsculas de la `A` a la `Z`, un espacio entre grupos, ninguno al principio ni al final, al menos 24 caracteres. La herramienta rechaza cualquier otra cosa y le dice qué está mal — una minúscula, un dígito, un acento, un espacio de más, demasiado corta —, y **no se lo arregla**: lo que teclee tiene que ser lo que hay en el papel. Antes de empezar el cálculo largo le dice cuántas letras y cuántos grupos ha leído, para que los compare con la cuenta escrita en la hoja de la contraseña.

**Si ya tiene la contraseña estirada, como 64 caracteres hexadecimales** — es raro, pero si es así no necesita ni el paquete ni la dirección:

```bash
python recover.py --shares-file my-shares.txt --password-hex YOUR_64_HEX_CHARACTERS
```

### Paso 7 — Compruebe la dirección antes de mover un solo satoshi

La herramienta imprime una **dirección BIP86** al lado de su clave, y su **dirección `bc1q`**: la misma clave en SegWit, la que enseña la app de los XAKA para una wallet de una sola dirección sin el cerrojo BIP86. Busque las dos en cualquier explorador de bloques.

- **Es la cuenta que esperaba** → la clave es suya. La herramienta la imprime en WIF, la forma que toman las wallets — nunca en hexadecimal, que algunas wallets leen como otra cosa y convierten, sin decir nada, en otra wallet que está vacía — y con dos descriptores que la llevan: `tr(…)`, para la dirección BIP86, y `wpkh(…)`, para la `bc1q`. Bitcoin Core importa cualquiera de los dos tal cual. Para la dirección BIP86, Sparrow toma la WIF con *Tools → Sweep Private Key*, *Script Type* Taproot (P2TR). Electrum no tiene Taproot, y sólo toma la `bc1q`, como `p2wpkh:` seguido de la WIF. Mueva los fondos a una dirección nueva que controle usted. Dé por hecho que la clave ya es pública.
- **No lo es** → **pare.** Sus fragmentos o su contraseña son de otra cuenta. No importe nada, y vuelva al paso 5.

**Si la herramienta imprime dos direcciones `bc1q`**, la clave tiene la Y impar. Sólo pasa con hojas hechas de una WIF de otra wallet: un XAKA guarda esa clave como n − d, con la misma dirección BIP86 y la primera `bc1q`; la segunda, "as it is" (tal cual), es la que enseñaba la otra wallet, y un XAKA no la ve. Busque las dos, cada una con su propio descriptor.

**En una cuenta HD**, la herramienta imprime la **primera dirección** de la cuenta, `m/86'/0'/0'/0/0`, que es la de las hojas, y después la cuenta. Busque la dirección igual que antes. Después, importe el **descriptor** que imprime, `tr(xprv…/<0;1>/*)`, en una wallet que tome descriptores, y mueva los fondos. Lleva las dos cadenas, la de recibir y la del cambio: una wallet a la que sólo se le da `/0/*` no ve el cambio, que va a `/1/*`. Bitcoin Core pide una suma de comprobación detrás de cada descriptor, y la da su `getdescriptorinfo`.

**Si la herramienta añade “These sheets carry data this version does not use. If any money is missing, write to XAKAMOTO.”** («Estas hojas llevan un dato que esta versión no usa. Si falta dinero, escriba a XAKAMOTO.»), ha recuperado la cuenta igual, con sus dos direcciones. Un campo de esas hojas está reservado, y en ellas no está a cero, como en las hojas de la app.

---

## Cuando se niega

Cada negativa es a propósito. Esta herramienta prefiere parar antes que darle una clave que no puede demostrar que es suya, porque una clave equivocada que parece buena es exactamente como se pierden las cuentas.

| Lo que dice | Lo que significa | Qué hacer |
|---|---|---|
| `cannot read the shares file` | El nombre del fichero está mal, o usted está en otra carpeta. | `dir` en Windows, `ls` en los demás, para ver qué hay de verdad. |
| `line N does not match its check character` | Uno de los nueve caracteres de esa línea está mal copiado, o falta, se repite o está fuera de sitio una línea de más arriba. | Compare esa línea con la hoja y, si está bien, las de más arriba. |
| `the line numbered N is the line M of its sheet` | Falta o se repite una línea más arriba, o hay dos cambiadas. | Compruebe el orden de las líneas con la hoja. |
| `a sheet has 22 lines, and this one has N` | Falta una línea, o se han mezclado las líneas de dos hojas. | Cuente las líneas con la hoja, y deje una línea en blanco entre hojas. |
| `line N is not a line of the sheet` | Esa línea tiene un carácter que ninguna hoja imprime — un `0`, un `1`, un `8` o un `9`, o un símbolo —, o un carácter de más o de menos. | Compárela con la hoja: la letra `O` y el dígito `0` se parecen, y sólo se usa la letra. |
| `that starts like the QR code of a sheet but is not one` | El texto del código QR se cortó o cambió por el camino. | Léalo otra vez, o teclee las líneas de la hoja. |
| `the QR code says version N, and the share inside it is version M` | El código QR de esa hoja no concuerda consigo mismo. | No se fíe de esa hoja. Teclee sus líneas y, si no se abren, use otra hoja. |
| `the QR codes carry different addresses` | Son hojas de dos cuentas distintas. | Use sólo las hojas de una cuenta. |
| `the QR codes carry the address … and you gave …` | La dirección que ha tecleado no es la de las hojas. | Quite `--address`: la llevan los códigos QR. |
| `CRC does not match` | Hay un carácter mal tecleado en ese fragmento. La herramienta lo ha visto antes de hacer ninguna cuenta. | Repase ese fragmento con la hoja. El mensaje dice cuál es. |
| `neither 220 hex characters nor valid Base32` | Eso no es un fragmento: seguramente hay un carácter suelto, o una línea cortada. | Repase esa línea con la hoja. |
| `N bytes, expected 110` | La línea se ha podido leer, pero no tiene la longitud de un fragmento. | Falta o sobra algo. Cuéntelo con la hoja. |
| `runs past 220 characters without ending` | Hay una línea repetida, o falta la línea en blanco entre dos fragmentos. | Compruebe dónde acaba un fragmento y empieza el siguiente. |
| `the last share is incomplete` | Falta una línea al final. | Repase el último fragmento con la hoja. |
| `N shares given and the threshold is M` | No ha tecleado hojas suficientes. | Añada las que faltan. Con menos que el umbral no puede funcionar, nunca. |
| `belongs to a DIFFERENT split` | Ha mezclado hojas de dos copias de seguridad distintas. | Sepárelas por el identificador del reparto y use sólo las de un reparto. Dos repartos no se combinan nunca, ni siquiera de la misma cuenta. |
| `says version 1 and the first says 2` | Ha mezclado hojas de una wallet de una sola dirección y de una cuenta HD, o una hoja no es de este juego. | Use sólo las hojas de un reparto. |
| `the shares say version 2` / `the shares say version 1` … `but the block they open` | La cabecera de las hojas no concuerda con lo que llevan dentro. | No se fíe de ese juego. Una tarjeta XAKA también se niega a restaurarlo. |
| `this tool knows versions 1 and 2` | Una hoja en un formato más nuevo que esta copia de la herramienta. | Consiga la última versión de la herramienta. |
| `two shares have the same index` | Ha tecleado dos veces la misma hoja. Las repetidas no cuentan para el umbral. | Use otra hoja. |
| `the address fails its own checksum` | Al menos un carácter de la dirección está mal. | Vuelva a leerla de la hoja. Esta comprobación existe para que una dirección mal tecleada se diga como tal, en vez de parecer una contraseña equivocada. |
| `the address mixes upper and lower case` | Las direcciones van todas en minúsculas o todas en mayúsculas, nunca mezcladas. | Cópiela otra vez como está impresa. Vale de las dos formas. |
| `that is a SegWit address (the kind that starts bc1q)` | Puede ser perfectamente la `bc1q` de esta cuenta — las hojas de una Sol la pueden llevar, como dirección para recibir —, pero las hojas se comprueban con su dirección de Taproot. | Use la dirección `bc1p…` impresa en las hojas de los fragmentos. |
| `is not a Taproot address` | La dirección ha pasado su suma de comprobación, pero no tiene la forma que debe. | Use la dirección `bc1p…` impresa en las hojas de los fragmentos. |
| `is written with letters from A to Z, in UPPER CASE` | La contraseña que ha tecleado tiene una minúscula, un dígito, un acento o un símbolo. | Tecléela otra vez exactamente como está escrita en su hoja, en mayúsculas. La herramienta no se la arregla, a propósito. |
| `never starts or ends with a space` / `never has two spaces in a row` | Un espacio de más, que no se ve ni en el papel ni en la pantalla. | Tecléela otra vez: un espacio entre grupos, ninguno en los extremos. |
| `has at least 24 characters` | La contraseña que ha tecleado es demasiado corta: seguramente falta un grupo. | Compare las letras y los grupos que dice con la cuenta de la hoja de la contraseña. |
| `THE MAC DOES NOT MATCH` | La contraseña está mal, o los fragmentos no van juntos. No se ha recuperado nada. | Repase primero la contraseña. Para entonces ya se han comprobado sus letras, sus espacios y su longitud, así que busque un grupo equivocado o cambiado de sitio. La dirección también está ya comprobada, así que no es la dirección. |
| `the Shamir fragments password needs --address too` | La dirección es parte del cálculo, y no está dentro de los fragmentos. | Añada `--address bc1p...`, de las hojas de los fragmentos. |
| `needs argon2-cffi` | Teclear la contraseña necesita un paquete. | `pip install argon2-cffi` |
| `Argon2id parameters BELOW the floor` | La hoja declara una copia más débil que cualquiera que haga un XAKA. | No se fíe de esa hoja. Puede que no sea nuestra. |
| `Argon2id memory of 2^N KiB` / `Argon2id could not run` | La hoja pide más memoria de la que puede pedir una hoja, o de la que tiene este ordenador. | La primera significa que la hoja no es conforme. La segunda: pruebe en un ordenador con más memoria. |

**Códigos de salida**, si lo maneja desde un guion: `0`, bien; `1`, cualquiera de las negativas de arriba; `2`, una orden mal escrita. Todo lo que no sea cero significa que no ha dado ninguna clave.

---

## Seguridad

- **La clave privada, o la clave privada extendida de la cuenta, se imprime en su pantalla.** Quien la vea es dueño de la cuenta. Borre después lo que queda en la ventana del terminal.
- **Ejecútelo sin conexión**, en un ordenador que pueda borrar. Esta herramienta no abre conexiones ni envía datos de uso, pero el resto de su ordenador podría hacerlo.
- **No teclee sus fragmentos ni su contraseña en un sitio web.** Ni nuestro ni de nadie. No hay ningún sitio web para esto, ni lo habrá nunca.
- **Deje que la herramienta le pida la contraseña**, en vez de ponerla detrás de `--password`. Todo lo que va en la línea de órdenes se escribe en el historial del terminal, en el disco — PowerShell y bash guardan uno —, y lo ven otros programas mientras la herramienta funciona.
- Después de recuperar, **mueva los fondos a una dirección nueva.** Dé la clave recuperada por quemada.

## Para quien tenga curiosidad

[`FORMAT.es.md`](FORMAT.es.md) describe el formato de los fragmentos byte a byte, y explica por qué cada cosa es como es. No le hace falta nada de eso para recuperar una cuenta. Está ahí para que cualquiera pueda escribir su propia herramienta, y alguien debería hacerlo, porque una vía de recuperación con una sola implementación no es gran cosa como vía de recuperación.

## Licencia

Apache-2.0. Véanse [`LICENSE`](LICENSE) y [`NOTICE`](NOTICE).

XAKAMOTO — [xakamoto.com](https://xakamoto.com)
