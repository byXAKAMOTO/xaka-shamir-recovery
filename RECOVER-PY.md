[Leer en español](RECOVER-PY.es.md)

# xaka-shamir-recovery

Recover a XAKA wallet from its paper backup shares — the private key of a single-address wallet, or the account of an HD wallet. **No card needed. No internet needed. No permission from anybody needed.**

This exists so that your account outlives us. A XAKA is a bearer instrument: if the card dies and the only way back is another XAKA, then your money depends on a company continuing to exist. That is not acceptable, so the format is published in full and this tool depends on nothing.

---

> ### 🚨 If you need to recover an account right now
>
> Go straight to **[Do this now](#do-this-now)** and follow the steps in order, top to bottom. It takes about five minutes. You do not need to understand anything else on this page.

---

## The three things you must have

All three. There is no way around any of them, and no one — including us — can recover an account for you if one is missing.

| | What | Where it is |
|---|---|---|
| 1 | **Enough shares.** At least N of them, where N is the threshold. On a "2 of 3" backup, any two sheets. | Your paper sheets. |
| 2 | **The Shamir fragments password.** Capital letters `A`–`Z` in groups separated by single spaces, at least 24 characters. | On its own sheet, kept apart from the fragments. It is **not** on the fragment sheets and **not** on the card. |
| 3 | **The wallet's address**, the long `bc1p…` string. For an HD account it is the account's first receive address. | Printed on the fragment sheets. |

**Fewer shares than the threshold recovers nothing at all.** Not a weaker key, not part of a key — nothing. That is Shamir's scheme working correctly, not a bug you can argue with.

**The Shamir fragments password is not your XAKA's password.** They are different secrets. If you lose the Shamir fragments password, the account is lost even with every sheet on the table. Nothing anywhere can check it for you.

---

## Do this now

### Step 1 — Check you have Python

Open a terminal (on Windows: press `Win`, type `powershell`, hit Enter) and run:

```bash
python --version
```

You need **Python 3.7 or newer**. Built and tested on Python 3.14.5, Windows 11.

- If you see `Python 3.7.x` or higher — good, go to Step 2.
- If Windows says the term is not recognised, or opens the Microsoft Store, try `py --version` instead. If that works, use `py` everywhere below instead of `python`.
- If you have no Python at all, install it from **https://www.python.org/downloads/**. On Windows, tick **"Add python.exe to PATH"** on the first screen of the installer, then close and reopen your terminal.

### Step 2 — Get the tool

```bash
git clone https://github.com/byXAKAMOTO/xaka-shamir-recovery.git
```

```bash
cd xaka-shamir-recovery
```

**No git?** You do not need it, and you do not need the whole repository either. `recover.py` is a **single self-contained file** — download just that one file from https://github.com/byXAKAMOTO/xaka-shamir-recovery, put it in any folder, and everything below works except the demo in Step 4. This is deliberate: one file is something you can print, email to yourself, or keep on a USB stick for twenty years.

### Step 3 — Prove the tool is not broken or tampered with

```bash
python recover.py --selftest
```

This checks the tool's own maths against published standards — AES against FIPS-197, the checksum against its standard test value, the address encoding against the Bitcoin BIP350 vectors, the HD account against the BIP86 vectors, RIPEMD-160 against its authors' vectors and the `bc1q` address against BIP173 and BIP382 — and opens the two demo sets below to the answers a real card gave. The last line must read:

```
  Every check passed.
```

**If it does not say that, stop.** Do not use this copy. Download it again from the address above.

### Step 4 — Prove *your* setup works, on a demo account

Do this before touching your own account. It costs you thirty seconds and it separates "the tool is broken" from "I typed something wrong" — which is the single most useful thing you can know when you are stressed.

```bash
python recover.py --shares-file example/demo-shares.txt --password-hex D02F8E0E819B7E07B9E4BA4B4F1F6EEDE18AF8BB54EF14FD98825BB0DE580DE2
```

You should see:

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

The demo file holds three shares and the tool needs only two, which is why it says "3 shares read" and then "using indices [1, 2]". That is correct.

That is a real key from a real card on our development bench, published on purpose so you have a known answer to check against. **It is burned — never send funds to that address.**

If you got that, the tool works and your Python works. Everything from here is your own data.

**If your sheets are of an HD account** — the tool tells you, and so does each share: it starts with `02` instead of `01` — practise on this one too:

```bash
python recover.py --shares-file example/demo-shares-hd.txt --password-hex BDC39B11EA0013447F075FA4E9712B44A62B07188E9583CE45CC51EFAF011185
```

It recovers the **account** instead of one key:

```
  ====================================================================
  RECOVERED  -  the account of an HD wallet, m/86'/0'/0'
  ====================================================================
    first address   bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6
    account xpub    xpub6BemYiVNp19a1EoazPKHHRLdfJ3gbmAQ9cLezbVt35xYpy7qAqifLaGgEbagkHVkwXriDTSRZBwpSTyCeojFCg29kfG9zB338jQBTXZFyiG
    wallet flags    0x0A  (HD, BIP86-locked)

    ACCOUNT XPRV    xprv9xfR9CxUydbGnkj7tMnGvHPu7GDCCJSYnPR4CD6GUkRZxAngdJQQnmxCPJucMSwdJ7qzMuoFra18DEjv5QAFzV7iikJJNPPgNoPiwQD36Rs
```

followed by the descriptors to import. That account is burned too: never send funds to any address of it.

### Step 5 — Type your shares into a file

Make a plain text file — call it `my-shares.txt` — and type each sheet into it **as it is printed**: its 22 lines, each with its eight characters, a space and the check character at the end. The line numbers in front are optional.

```
1  AIBAGIUW M
2  TK5QD6YC E
3  JZN6XWQZ R
…
22 …

1  …
```

Rules, so you do not waste time:

- **Type every line with its check character**, the last one. The tool checks each line on its own, so if one is copied wrong it tells you which: you correct that line, not the whole sheet.
- **Or paste the text of its QR code**, read with any QR reader app: one line that starts `XAKA-SHAMIR:`. It carries the address too, so with it you can leave out `--address` in Step 6. You can mix: some sheets typed, some by their QR code.
- The share itself, without the check characters — its 176 letters and digits, or 220 of hex, in one line or wrapped over several — is accepted too.
- Spaces inside a line are ignored. For the shares, upper or lower case is fine — the password is different, see Step 6.
- Leave a **blank line between one sheet and the next**, so it is obvious to you where each one ends.
- Lines starting with `#` are ignored, so you can write notes to yourself.
- You only need **N** shares, not all of them. Typing an extra one is a useful cross-check: if a sheet has a typo, the tool names which share it is.

Save it in the same folder as `recover.py`, or remember the full path to it.

### Step 6 — Recover your account

**If you have the Shamir fragments password written down** — this is the normal case. First install the one optional package:

```bash
pip install argon2-cffi
```

(Or `pip install -r requirements.txt`, which installs the same one package. If `pip` is not found, use `python -m pip` instead.)

> ⚠️ **Install it *before* you go offline.** It is the only thing here that needs the internet. If you are already on an air-gapped machine, run `pip download argon2-cffi -d wheels` on a connected machine, carry the `wheels` folder across, and then `pip install --no-index --find-links wheels argon2-cffi`.

The single-address demo shares were made before the password rule, and their password is in lower case, so the tool refuses it as typed — which is exactly what it should do. The HD demo shares follow the rule, so they are a practice run with a real password: give `--address bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6` and type `XAKAMOTO DEMO HD ACCOUNT DO NOT FUND` when it asks.

For your own account, give your own file and your own address, and type your password when it asks. It does not show what you type:

```bash
python recover.py --shares-file my-shares.txt --address bc1p_your_address_here
```

If your file has the text of the sheets' QR codes, the address is already in it: leave out `--address`.

**Type the password exactly as it is written on its sheet:** capital letters `A` to `Z`, one space between groups, none at the start or the end, at least 24 characters. The tool refuses anything else and tells you what is wrong — lower case, a digit, an accent, a space too many, too short — and **it does not fix it for you**: what you type has to be what is on the paper. Before it starts the long calculation it tells you how many letters and groups it read, so you can compare them with the count written on the password's sheet.

**If you already hold the password stretched, as 64 hex characters** — rare, but if so you need no package and no address at all:

```bash
python recover.py --shares-file my-shares.txt --password-hex YOUR_64_HEX_CHARACTERS
```

### Step 7 — Check the address before you move a single satoshi

The tool prints a **BIP86 address** next to your key, and its **`bc1q` address**: the same key in SegWit, the one the XAKA app shows for a single-address wallet without the BIP86 lock. Look both up on any block explorer.

- **It is the account you expected** → the key is yours. The tool prints it in WIF, the form wallets take — never in hex, which some wallets read as something else and turn, without a word, into another wallet that is empty — and two descriptors that carry it: `tr(…)` for the BIP86 address and `wpkh(…)` for the `bc1q`. Bitcoin Core imports either as it is; for the BIP86 address, Sparrow takes the WIF with *Tools → Sweep Private Key*, *Script Type* Taproot (P2TR); Electrum has no Taproot, and takes only the `bc1q`, as `p2wpkh:` followed by the WIF. Move the funds to a new address you control. Assume the key is now public.
- **It is not** → **stop.** Your shares or your password belong to a different account. Do not import anything, and go back to Step 5.

**If the tool prints two `bc1q` addresses**, the key has an odd Y. That only happens with sheets made from a WIF of another wallet: a XAKA keeps that key as n − d, with the same BIP86 address and the first `bc1q`; the second, "as it is", is the one the other wallet showed, and a XAKA does not see it. Look up both, each with its own descriptor.

**For an HD account** the tool prints the account's **first address**, `m/86'/0'/0'/0/0` — the one on the sheets — and then the account itself. Look the address up the same way. Then import the **descriptor** it prints, `tr(xprv…/<0;1>/*)`, into a wallet that takes descriptors, and move the funds. It carries both chains, receiving and change: a wallet given only `/0/*` does not see the change, which goes to `/1/*`. Bitcoin Core wants a checksum after each descriptor, and its `getdescriptorinfo` gives it.

**If the tool adds “These sheets carry data this version does not use. If any money is missing, write to XAKAMOTO.”**, it has recovered the account all the same, with its two addresses. A field of those sheets is reserved, and theirs is not zero, as it is on the sheets of the app.

---

## When it refuses

Every refusal is deliberate. This tool would rather stop than hand you a key it cannot prove is yours, because a wrong key that looks right is exactly how accounts get lost.

| What it says | What it means | What to do |
|---|---|---|
| `cannot read the shares file` | The filename is wrong, or you are in a different folder. | `dir` on Windows, `ls` elsewhere, to see what is actually there. |
| `line N does not match its check character` | One of the nine characters of that line was copied wrong — or a line is missing, repeated or out of place above it. | Compare that line with the sheet, and if it is right, the lines above it. |
| `the line numbered N is the line M of its sheet` | A line is missing or repeated above it, or two lines are swapped. | Check the order of the lines against the sheet. |
| `a sheet has 22 lines, and this one has N` | A line is missing, or the lines of two sheets are mixed. | Count the lines against the sheet, and leave a blank line between sheets. |
| `line N is not a line of the sheet` | That line has a character no sheet prints — a `0`, `1`, `8` or `9`, or a symbol — or a character too many or too few. | Compare it with the sheet: the letter `O` and the digit `0` look alike, and only the letter is used. |
| `that starts like the QR code of a sheet but is not one` | The text of the QR code was cut or changed on the way. | Read it again, or type the lines of the sheet instead. |
| `the QR code says version N, and the share inside it is version M` | That sheet's QR code does not agree with itself. | Do not trust that sheet. Type its lines instead, and use another sheet if they do not open. |
| `the QR codes carry different addresses` | Sheets of two different accounts. | Use one account's sheets only. |
| `the QR codes carry the address … and you gave …` | The address you typed is not the one on the sheets. | Leave out `--address`: the QR codes carry it. |
| `CRC does not match` | A character was typed wrong on that share. The tool caught it before doing any maths. | Re-check that share against the sheet. The message names which one. |
| `neither 220 hex characters nor valid Base32` | That is not a share — probably a stray character, or a line cut short. | Re-check that line against the sheet. |
| `N bytes, expected 110` | The line was readable but is the wrong length for a share. | Something was left out or added. Count it against the sheet. |
| `runs past 220 characters without ending` | A line was duplicated, or a blank line is missing between two shares. | Check where one share ends and the next begins. |
| `the last share is incomplete` | A line was left out at the end. | Check the last share against the sheet. |
| `N shares given and the threshold is M` | You have not typed in enough sheets. | Add the missing ones. Fewer than the threshold cannot work, ever. |
| `belongs to a DIFFERENT split` | You have mixed sheets from two different backups. | Sort them by set id and use one split's sheets only. Two splits never combine, even for the same account. |
| `says version 1 and the first says 2` | You mixed sheets of a single-address wallet and of an HD account — or one sheet is not from this set. | Use one split's sheets only. |
| `the shares say version 2` / `the shares say version 1` … `but the block they open` | The header of the sheets does not match what is inside them. | Do not trust that set. A XAKA card refuses to restore it too. |
| `this tool knows versions 1 and 2` | A sheet in a format newer than this copy of the tool. | Get the latest version of the tool. |
| `two shares have the same index` | You typed the same sheet twice. Duplicates do not count towards the threshold. | Use a different sheet. |
| `the address fails its own checksum` | At least one character of the address is wrong. | Re-read it from the sheet. This check exists so that a mistyped address is reported as such, instead of looking like a wrong password. |
| `the address mixes upper and lower case` | Addresses are all-lower or all-upper, never mixed. | Copy it again as printed. Either case works. |
| `that is a SegWit address (the kind that starts bc1q)` | It may well be this account's `bc1q` — the sheets of a Sol can print it, as the address to receive —, but the sheets are checked with its Taproot address. | Use the `bc1p…` address printed on the fragment sheets. |
| `is not a Taproot address` | The address passed its checksum but has the wrong shape. | Use the `bc1p…` address printed on the fragment sheets. |
| `is written with letters from A to Z, in UPPER CASE` | The password you typed has lower case, a digit, an accent or a symbol. | Type it again exactly as written on its sheet, in capitals. The tool does not fix it for you, on purpose. |
| `never starts or ends with a space` / `never has two spaces in a row` | A space too many, which is invisible on paper and on screen. | Type it again: one space between groups, none at the ends. |
| `has at least 24 characters` | The password you typed is too short — a group is probably missing. | Compare the letters and groups it reports with the count on the password's sheet. |
| `THE MAC DOES NOT MATCH` | The password is wrong, or the shares do not belong together. Nothing was recovered. | Check the password first. Its letters, spaces and length have already been checked by then, so look for a wrong or swapped group. The address is already checked too, so it is not the address. |
| `the Shamir fragments password needs --address too` | The address is part of the calculation, and it is not inside the shares. | Add `--address bc1p...` from the fragment sheets. |
| `needs argon2-cffi` | Typing the password needs one package. | `pip install argon2-cffi` |
| `Argon2id parameters BELOW the floor` | The sheet declares a backup weaker than any XAKA ever produces. | Treat that sheet as untrustworthy. It may not be ours. |
| `Argon2id memory of 2^N KiB` / `Argon2id could not run` | The sheet asks for more memory than any sheet can, or than this machine has. | The first means the sheet is not a conforming one. The second: try a machine with more memory. |

**Exit codes**, if you are driving this from a script: `0` success, `1` any refusal above, `2` a malformed command line. Anything non-zero means no key was produced.

---

## Security

- **The private key — or the account's extended private key — is printed on your screen.** Anyone who sees it owns the account. Clear your terminal's scrollback afterwards.
- **Run it offline** on a machine you can wipe. This tool opens no network connections and sends no telemetry — but the rest of your computer might.
- **Do not type your shares or your password into a website.** Not ours, not anyone's. There is no website for this and there never will be.
- **Let the tool ask for the password** instead of putting it after `--password`. Anything on the command line is written to your shell's history file on disk — PowerShell and bash both keep one — and is visible to other programs while the tool runs.
- After recovery, **move the funds to a fresh address.** Treat the recovered key as burned.

## For the curious

[`FORMAT.md`](FORMAT.md) documents the share format byte by byte, and explains why each piece is the way it is. You need none of it to recover an account. It is there so that anyone can write their own tool — and somebody should, because a recovery path with only one implementation is not much of a recovery path.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

XAKAMOTO — [xakamoto.com](https://xakamoto.com)
