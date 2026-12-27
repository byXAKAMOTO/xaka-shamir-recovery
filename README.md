[Leer en español](LEEME.md)

# Recover a XAKA account from its sheets

This tool opens the account of a XAKA from its paper sheets: without the XAKA, without XAKAMOTO and without the internet. It is a single file, `xaka-recovery.html`, that opens in the browser. Nothing is installed. It also makes them, for an account you want to keep in a XAKA: [below](#make-the-sheets-of-an-account-for-a-xaka).

**Tested on Edge and Brave. Other browsers may fail: use one of these two.**

## 1. What you need

- **Your sheets titled “Fragmento Shamir” (Shamir fragment).** Not all of them: as many as your split asks for. The first sheet you show tells you how many.
- **The sheet titled “Contraseña de los fragmentos Shamir” (Shamir fragments password).** It is a separate sheet, kept apart from the fragments.
- **A computer** with Edge or Brave. A camera helps to read the QR codes; without one, you can use a photo of each sheet, or type it.
- **Your new wallet**, where your bitcoin will go. You will need the receiving address of your new wallet.

## 2. Download the file

Download `xaka-recovery.html` from the releases page of this repository: [github.com/byXAKAMOTO/xaka-shamir-recovery/releases](https://github.com/byXAKAMOTO/xaka-shamir-recovery/releases). It is the address printed on your sheets.

## 3. Check that it is the published file

Every published version has a fingerprint, a SHA-256 of 64 characters. It is on the page of the version and on [xakamoto.com/en_us/recover/](https://xakamoto.com/en_us/recover/). Compute the fingerprint of the file you downloaded, and compare the two, character by character. Capital or small letters do not matter.

- **Windows.** Press the Windows key, type `powershell` and press Enter. Paste this and press Enter:

  ```powershell
  Get-FileHash "$HOME\Downloads\xaka-recovery.html" -Algorithm SHA256
  ```

- **Mac.** Open Terminal. Paste this and press Enter:

  ```bash
  shasum -a 256 ~/Downloads/xaka-recovery.html
  ```

- **Linux.** Open a terminal. Paste this and press Enter:

  ```bash
  sha256sum ~/Downloads/xaka-recovery.html
  ```

If the two fingerprints are not the same, **do not open the file**. Download it again.

## 4. Open it and follow the screen

Better first disconnect the computer from the internet: the page does not connect to anything, and does not try to. Then double-click the file. If it opens in another browser, right-click it and open it with Edge or Brave.

The page asks for everything, one step at a time, in Spanish or English:

1. It reads each sheet: its QR code with the camera or from a photo, or typed line by line. If a line is mistyped, it says which.
2. It asks for the Shamir fragments password.
3. It checks the account before it shows anything: if the address it opens is not the one on your sheets, it shows nothing.
4. It shows what your new wallet needs, with the address of your sheets next to it.

It stores nothing. When you close the tab, everything disappears.

## 5. Next, with Sparrow

[Sparrow](https://sparrowwallet.com) is a free wallet for Windows, Mac and Linux. Install it on the same computer. Sparrow needs the internet to see the balance and to send: connect the computer again for this part. The page still connects to nothing.

Taproot, with Sparrow. Electrum has no Taproot: it only works for a `bc1q` address, with `p2wpkh:` in front of the WIF.

**A Sol account: the sheets say “Dirección” (Address)**

1. Open your new wallet in Sparrow, the one that will receive the bitcoin.
2. *Tools → Sweep Private Key*. In *Private Key*, paste the private key (WIF) the page gives you. In *Script Type*, choose *Taproot (P2TR)*.
3. Check that *Address* shows the address on your sheets. If it is not that one, press *Cancel* and stop.
4. In *Sweep to*, Sparrow puts a receiving address of the wallet you have open: check that it is your new wallet. Then *Create Transaction*, and send it.

The page also gives you the bc1q address of that key, the one the XAKA Tap app shows for a Sol without its lock, with its private key; with sheets made from a WIF it may give you two. If you have bitcoin at one of them, repeat steps 2 to 4 with the private key (WIF) of that address and, in *Script Type*, *Native Segwit (P2WPKH)*. If the page says that your sheets carry data this version does not use, the account is open all the same, with its addresses; if any money is missing, write to XAKAMOTO.

**A Luna account: the sheets say “Primera dirección para recibir” (First receive address)**

1. *File → New Wallet*. Give it a name and create it.
2. In its *Settings* tab, next to *Descriptor*, press *Edit…*, paste the descriptor the page gives you, the one with `<0;1>`, and accept. Then press *Apply*.
3. In the *Addresses* tab, the first address must be the one on your sheets. If it is not that one, stop.
4. Send everything to the receiving address of your new wallet.

Sparrow shows that account as a *Master Key* with *Derivation* `m`: that is expected, because the sheets keep the account, not the root of the wallet. The addresses are the right ones.

From then on, never use the old key or the old account again.

**What was tested.** With Sparrow 2.5.6 on Windows, without moving any money: the descriptor of a Luna account makes a wallet whose first address is the one on the sheets, and *Sweep Private Key* shows the address of a Sol account before anything is created. **What was not tested:** sending.

## Make the sheets of an account for a XAKA

If you have a seed phrase, an xprv or a WIF and want to keep that account in a XAKA, the same page makes its Shamir fragment sheets, like the ones a XAKA prints. On its first screen: *Make sheets for a XAKA*.

**This key has already been outside a XAKA. A XAKA will keep it, but it will not be able to say that it was born in its chip.** The safest is to create the account in the XAKA itself: make these sheets only if you already have the key and want to use it with a XAKA.

- **A seed phrase** of 12 to 24 words, in English, Spanish, French, Italian, Portuguese or Czech, with its passphrase if it has one, or **the xprv of the account** `m/86'/0'/0'`: a Luna account, account 0 of Taproot.
- **A WIF**: a Sol account without the lock, with that key alone.

Before making anything, the page shows the first address of the account, to compare with your other wallet. A XAKA with these sheets will only see the bitcoin of that account in Taproot and, for a Sol account, also that of the bc1q address the page shows you: what it has at other addresses or in other accounts, move it first from your other wallet. Then the page asks how many sheets, how many of them rebuild the account, and the Shamir fragments password, which is written by hand on a sheet of its own. Each sheet is printed alone, in the language of the page, and the page reads each one back, from its QR code and from its 22 lines, before it shows it. As with the recovery, it connects to nothing and stores nothing.

To take the account to a XAKA: the XAKA Tap app, “Restore a Shamir backup”. Check that the XAKA shows the same first address.

Your seed phrase, your xprv or your WIF still open the account, with a XAKA or without it: whoever has them has your bitcoin.

**What was tested.** The sheets, byte for byte against the vectors in [`tests/vectors-ida.json`](tests/vectors-ida.json), whose generator remakes the demonstration sets of a real card, and `recover.py` opens them; in Edge and Brave, printed to PDF and read back.

> With “Restore a Shamir backup”, in the versions of the XAKA Tap app that include it, you can take the account on your sheets to a XAKA. This page rebuilds the account from them without the app.

## The technical part

- [`FORMAT.md`](FORMAT.md): the format of the sheets, byte by byte, and its known answers.
- [`example/`](example/): two demonstration sets, made by a real card. Never send funds to them.
- [`RECOVER-PY.md`](RECOVER-PY.md): `recover.py`, the same recovery in Python, for whoever prefers it.
- [`tests/`](tests/test_page.py): the tests of the page, against `recover.py`, in Edge and Brave, and the vectors of the sheets it makes ([`tests/vectors-ida.json`](tests/vectors-ida.json)).
- [`vendor/`](vendor/SOURCES.md): the third-party code, the BIP39 word lists and the font inside the page, and where they come from.

If the page fails in another browser, anyone can report it or fix it in this repository: the code is open.

Apache 2.0: [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). XAKAMOTO — [xakamoto.com](https://xakamoto.com)
