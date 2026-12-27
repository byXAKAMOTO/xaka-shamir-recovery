[Leer en español](FORMAT.es.md)

# The XAKA Shamir share format

You need none of this to recover an account — for that, follow [`README.md`](README.md). This document exists so that anyone can write their own implementation, and somebody should: a recovery path with only one implementation is not much of a recovery path.

## The share

A share is exactly **110 bytes**.

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | format version: `1`, a single-address wallet; `2`, the account of an HD wallet |
| 1 | 1 | N — the threshold |
| 2 | 1 | M — the number of shares |
| 3 | 4 | set id — ties the shares of one split together |
| 7 | 1 | share index, 1..M — the *x* of the evaluation |
| 8 | 97 | the encrypted block, evaluated at *x* |
| 105 | 3 | Argon2id parameters |
| 108 | 2 | CRC-16/CCITT-FALSE over bytes 0..107, big-endian |

The 97-byte block, once reconstructed, is:

| Offset | Length | Field |
|---|---|---|
| 0 | 16 | salt |
| 16 | 65 | ciphertext of `d(32) ‖ flags(1) ‖ tail(32)` |
| 81 | 16 | MAC, covering bytes 0..80 — that is, the salt **and** the ciphertext |

**Version 2 is the account of an HD wallet**, `m/86'/0'/0'`, and its block has the same size: `d` is the account's private key, `flags` is exactly `0x0A`, and the last 32 bytes are the account's **chain code**. The card erased the seed and the master when it created the account, so this is all there is, and it is enough: every address of the account derives from it. A reader that knows only version 1 must refuse version 2 rather than take the account key for the key of one address: that is what the version byte is for.

**In version 1, the last 32 bytes are reserved**; they are zero on the sheets of the app. A tool that finds them not zero never stops because of it: see step 6 of the recovery.

The set id matters: shares from two different splits never combine, even when both are of the same account. Each split re-randomises the polynomial, so mixing them yields noise. A conforming tool must refuse the mixture rather than produce a wrong key.

## The printed encoding is not normative

The card returns bytes, and the contract ends there. What gets printed on the sheet belongs to the application that printed it, and that consequence was accepted knowingly: **a sheet may only be restorable through the app that printed it.**

In practice two encodings exist, and `recover.py` reads both:

- **Base32** (RFC 4648, upper case, 176 characters) — recommended. Its alphabet is `A`–`Z` and `2`–`7`, so the digits `0` and `1` never occur and cannot be confused with the letters `O` and `I` by someone reading paper under stress.
- **Hex** — 220 characters.

Separators inside a share — spaces, dashes, colons, line breaks — carry no meaning and are stripped. A share may be wrapped across several lines, because that is how sheets print it.

## Argon2id parameters

The three bytes at offset 105 are `[log2(memory in KiB)] [iterations] [parallelism]`. What one byte can say, and what a host accepts: `log2` from 1 to 30 (2 KiB to 1 TiB), iterations and parallelism from 1 to 255. Anything outside that range is refused as unusable — no conforming host prints it, and no machine could run it.

The profile XAKA prints is **`[16][3][4]`** — 64 MiB, t=3, p=4 — the same profile the card's own passwords use.

**A conforming host must refuse to restore below the floor of `[16][3][1]`.** The encoding is monotone on purpose, so that the check is a comparison and not a lookup table. The reason is not elegance: the sheet in someone's hands might not be one of ours, and a tool that obeys whatever cost a sheet declares is a tool that can be handed a sheet whose password stretch is one cheap iteration in one kilobyte of memory.

The card stores these three bytes opaquely and never reads them. The floor is a **host** rule, and it is the host that must enforce it.

## The Shamir fragments password

**Normative.** The Shamir fragments password is written with **letters `A`–`Z` in upper case and single spaces**, never a space at the start or at the end, and it is **24 to 64 characters long**, spaces included. Nothing else: no digits, no lower case, no accents, no symbols.

It is the rule the XAKA app applies when the password is chosen, and a recovery tool applies the same rule when the password is typed: it **refuses what does not follow the rule, says why, and never corrects it**. Upper-casing, trimming or collapsing spaces on the way in would be a transformation between what the person typed and what gets stretched — the one thing the rule exists to rule out. Someone told "capital letters only" types it again; someone whose input was silently fixed never learns what their paper really says.

The password enters Argon2id as its **ASCII bytes, exactly as written**. Every character the rule allows is already in Unicode NFC, so those bytes are also its UTF-8 and its NFC form: there is nothing left for two implementations to normalise differently.

It is **not** the XAKA's password. It is a different secret, written on its own sheet and kept apart from every fragment: fragments without it recover nothing, and it without enough fragments recovers nothing either.

## Recovery

Domain-separation tags are single bytes: `TAG_ENC = 0x31`, `TAG_MAC = 0x32`, `TAG_NONCE = 0x33`.

**1. Interpolate.** Combine the shares by Lagrange interpolation at *x = 0* over GF(256), byte by byte across the 97-byte block. The field is the AES one: reduction polynomial `0x11B`, generator 3. This reconstructs the block — not the key. Split it into `salt`, `ciphertext`, `mac` as above.

**2. Stretch the password** — its ASCII bytes, exactly as typed — to 32 bytes with Argon2id, using the parameters read from the share and a salt of

```
argon_salt = SHA256("XAKA-shamir-v1" || canonical_address_ascii)
```

**3. Derive three values**, each a SHA-256 over the tag, the block's salt, and the stretched password:

```
k_mac   = SHA256(0x32 || salt || password32)              full 32 bytes
k_enc   = SHA256(0x31 || salt || password32)[0..16]       AES-128 key
nonce   = SHA256(0x33 || salt || password32)[0..16]
```

Note that the CTR nonce is **derived**, not taken from the block. Re-using the salt as the nonce is the obvious wrong guess and produces plausible-looking garbage.

**4. Check the MAC before anything else.**

```
HMAC-SHA256(k_mac, block[0..81])[0..16]  ==  mac
```

Compare in constant time. If it does not verify, return nothing. Do not return a key "in case it is right".

**5. Decrypt** the 65-byte ciphertext with AES-128-CTR under `k_enc`. The counter block is the 16-byte **nonce** with **bytes 14 and 15 overwritten** by a 16-bit big-endian block counter starting at zero. The nonce is not incremented, and the counter is not a full-width add over the whole block. Split the plaintext into `d(32) ‖ flags(1) ‖ tail(32)`.

**6. Validate** `d` as a secp256k1 private key, derive the public key, and compute the BIP86 address. If that address is not the one on the sheet, the recovery is wrong even though every checksum passed.

**In version 2, check the flags first**: `0x0A`, and in version 1 bit 3 — `0x08` — clear. The header of a share is covered by the CRC only and the flags are inside the MAC, so a set whose version disagrees with its flags must be refused, as the card refuses to restore it. Then derive the account's first receive address, `m/86'/0'/0'/0/0` — two non-hardened BIP32 steps from `d` and the chain code, child `0` and child `0` — and compare its BIP86 address with the one on the sheet. Hand the account back as BIP32 serialises it: depth 3, child number `0x80000000`, and parent fingerprint `00000000`, because the card keeps no master key and BIP32 treats that field as informative. With it goes a descriptor carrying **both** chains, `tr(xprv…/<0;1>/*)`: with `/0/*` alone a wallet does not see the change, which goes to `/1/*`.

**In version 1, do not stop if the reserved bytes are not zero.** Recover the account all the same, with its two addresses, and add: “These sheets carry data this version does not use. If any money is missing, write to XAKAMOTO.”

**In version 1, show the `bc1q` address too** (decided 2026-12-10). The app shows a Sol without the BIP86 lock in SegWit as well: the P2WPKH address — BIP141, encoded in bech32 as BIP173 says — of its key with **even Y**, the compressed public key `02 ‖ x`, which is how the card keeps it. Show it with its descriptor, `wpkh(WIF)` of BIP382 with the BIP380 checksum, the WIF being that of the key with even Y. A card always keeps even Y, but sheets made from a WIF of another wallet keep `d` as that wallet had it: when `d·G` has an odd Y, show also the `bc1q` of `d` as it is, `03 ‖ x`, with its own descriptor. That is the address the other wallet showed, and a XAKA does not see it. The BIP86 address is the same for both keys, because Taproot takes x only.

## The address

The salt is defined over the **canonical** address: bech32m, lower case. This matters in two directions, and both cost a real user real time if you get them wrong.

**Fold the case.** A bech32m address is case-insensitive by BIP173, and QR codes carry it in upper case because that is their compact encoding mode. An implementation that hashes the address verbatim will produce a different salt for a perfectly valid transcription, and the failure surfaces as a MAC mismatch — a message that accuses the password of being wrong when the password was right. Reject mixed case, which BIP173 forbids anyway.

**Verify the checksum first.** Without it, one wrong character in the address is indistinguishable from a wrong password: both surface as a MAC failure, and the user cannot tell which to go and re-check. bech32m exists to catch precisely this.

**Require a Taproot address**: bech32m, witness version 1, a 32-byte program. An older SegWit address (bech32, the kind that starts `bc1q`) is a valid address and the wrong one, and a tool should say exactly that rather than report a typo that does not exist.

**For an HD account, the sheet carries the account's first receive address**, `m/86'/0'/0'/0/0` (decided 2026-10-10). An account has an address per payment, and this is the one that exists before the split — the app derives it from the xpub —, comes back from the restored account, and is the same on a copy of the account. It salts the stretch exactly as above.

**Do not restrict the network.** The checksum already covers the prefix, and a test piece has to be restorable on whichever network it used. The XAKA SDK accepts any network here, and a tool that accepts less than the app leaves sheets that open in one and not in the other.

## Why the address is the salt

This is the design decision people question first, so it is worth stating plainly.

The address is a **third required input** that is not in the 110 bytes and cannot be derived from them. That is not an oversight. Nothing else available could serve:

- **The card's identifier cannot.** The card doing the restoring is a different card by construction — the whole point is that the original is gone.
- **Neither the set id nor the block's own salt can**, on chronology alone: the host must send the already-stretched password to the card *before* the card has produced either of them.

What is needed is a per-account value known **before** the split and recoverable **after** it. The printed address is the only such value.

A fixed constant would work mechanically, and must not be used. It would leave the stretch effectively unsalted across every XAKA ever printed, so that a single precomputation would serve against all of them at once.

Use the **address**, not the public key. The address encodes the tweaked output key rather than the internal one, and it carries a checksum.

## Known-answer test

The format above is not a specification written from a document. It was exercised against a real NXP J3R180 running the XAKA applet: a 2-of-3 split on the card, the three shares read off it, and the key reconstructed with no card present. The public key the tool derived matched the one the card declared, and all three pairs of shares produced the same private key.

That distinction matters. Shares generated by the same author who wrote the reader would prove nothing: a misreading of the applet would corrupt the generator and the reader identically, and the test would still pass. The card is the only authority.

The shares are published in [`example/demo-shares.txt`](example/demo-shares.txt), with the production Argon2id profile, so that any independent implementation has something conforming to check itself against:

| | |
|---|---|
| Shamir fragments password | `xakamoto demo coin do not fund` — chosen before the rule, see below |
| Address | `bc1pt6y43qal0505j05zt4s5c77jstyxmx6sarnquhhg3d9gl559r6yszlvs34` |
| Argon2id | `[16][3][4]` — 64 MiB, t=3, p=4 |
| Stretched password | `D02F8E0E819B7E07B9E4BA4B4F1F6EEDE18AF8BB54EF14FD98825BB0DE580DE2` |
| Set id | `BC7E71DC` |
| Public key (x-only) | `64B48BE8E392F15D05FB3E6B0405875611CD7B8E9581328E8E8D6DDEC7317CB5` |
| Private key | `A99F6E042A20E16A0F9478158F497B1258D09E741D1CA899A4C2A148716AF3D4` |

That wallet is burned by publication. Never send funds to it.

**This set predates the password rule.** Its password is in lower case, so a conforming tool refuses it as typed. Everything else in the table is still a valid known answer: the stretched password is the correct Argon2id output for that string, that salt and that profile, and steps 1 and 3 to 6 do not depend on the rule at all. It will be replaced by a set whose password follows the rule, produced the same way — on a card. The version-2 set below already follows it.

### Version 2: an HD account

Produced the same way, on the same card, from the account of an HD wallet: a 2-of-3 split, the three shares read off the card, and the account's private key and chain code read back from the card itself, by `VER_XPRV`, to judge the tool against. `recover.py` gives the same account and the same first address, with the password stretched from the address and with the stretched bytes alike. Its password follows the rule.

The shares are in [`example/demo-shares-hd.txt`](example/demo-shares-hd.txt):

| | |
|---|---|
| Shamir fragments password | `XAKAMOTO DEMO HD ACCOUNT DO NOT FUND` |
| Address — the account's first receive address, `m/86'/0'/0'/0/0` | `bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6` |
| Argon2id | `[16][3][4]` — 64 MiB, t=3, p=4 |
| Stretched password | `BDC39B11EA0013447F075FA4E9712B44A62B07188E9583CE45CC51EFAF011185` |
| Set id | `22969ABB` |
| Account xpub | `xpub6BemYiVNp19a1EoazPKHHRLdfJ3gbmAQ9cLezbVt35xYpy7qAqifLaGgEbagkHVkwXriDTSRZBwpSTyCeojFCg29kfG9zB338jQBTXZFyiG` |
| Account xprv | `xprv9xfR9CxUydbGnkj7tMnGvHPu7GDCCJSYnPR4CD6GUkRZxAngdJQQnmxCPJucMSwdJ7qzMuoFra18DEjv5QAFzV7iikJJNPPgNoPiwQD36Rs` |

That account is burned by publication. Never send funds to any address of it.

### Version 1: the `bc1q` addresses of a Sol

HASH160 and bech32 are anchored to their own standards, which `recover.py --selftest` checks: RIPEMD-160 against the vectors of its authors, P2WPKH against BIP173, and `wpkh()` against BIP382, whose key has an odd Y. The key below is the one of `sol-wif-2of3`, the vector of the sheets made from a WIF (`tests/vectors-ida.json`): its Y is odd, so it has two `bc1q` addresses. `hashlib`, over OpenSSL, gave them for those vectors, and `recover.py`, with its own RIPEMD-160, gives the same.

| | |
|---|---|
| Private key `d`, as its WIF gives it | `FB1A24E977C82202FCCBACE48AF083910FE3082066493F3208F2AFA925C9EE33` |
| Its WIF | `L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6q` |
| Its BIP86 address, the one the sheets print | `bc1pxar99p3k3pv9pjmeudy47ck8usyz2pm54qacp7h5rc5m058gepws0jyqyn` |
| The `bc1q` of the key with even Y, `n − d`: the one a XAKA shows | `bc1q82f2snvkty9rr30xsezzy2vr4av4cy3gpvxwnm` |
| Its descriptor | `wpkh(KwPEPiq33wb37sWfhh5b1Kfp1H9afuj6XNLddEexFxsPPSnPsvmF)#w9lx5jhw` |
| The `bc1q` of `d` as it is: the one the other wallet showed | `bc1q7cjcjvcnrp046ndckkfc76ge2yh9u32mp4hg4u` |
| Its descriptor | `wpkh(L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6q)#9ld2x8p7` |

The key of the version-1 demo set, from a card, has even Y, so it has one: `bc1qntuguttnduvs7jdqwhzkz7n865rcau27jgkx2m`, with `wpkh(L2uSCtcZHyFhT36sgXnHLDy9oayy8FwehUfpvUFoydYXyh5ic2ib)#9mkd35cz`.

Both keys are burned by publication. Never send funds to any address of them.

## The printed sheet

*Added on 2026-11-18.*

What is printed is exactly what the tool reads, and both are checked with the same vectors.

### The printed text

22 lines, each with 8 characters of Base32 (RFC 4648, in upper case), a space and its check character. The line number goes in front, apart, and does not count. When it reads, the tool ignores the spaces, **checks the check character of each line before anything else**, to say which one is copied wrong, and removes it; if the line number is typed, it has to be the one of its place. That is how the page reads the sheets, and `recover.py` since 2026-12-18: before, it only read the 176 characters without the check ones, and it did not open a sheet typed as it is printed.

**The check character** of line `L` (from 1 to 22) is the Base32 character of the value:

`c = L ⊕ α⁸·v₁ ⊕ α⁷·v₂ ⊕ α⁶·v₃ ⊕ α⁵·v₄ ⊕ α⁴·v₅ ⊕ α³·v₆ ⊕ α²·v₇ ⊕ α·v₈`

In the formula:
- `v₁` … `v₈` are the values of the eight characters: `A` = 0 … `Z` = 25, `2` = 26 … `7` = 31.
- The sums are done in the field of 32 elements GF(2⁵), with the polynomial `x⁵ + x² + 1`.
- `α` is `x`, which is 2, and `⊕` is XOR.

It is the idea of the check digit of an IBAN or an ISBN, in the alphabet of the sheets. It does what is asked of it:

- **One changed character is always detected**, because no position weighs zero.
- **Two neighbouring characters swapped are always detected**, the last one with the check character too, because two neighbouring positions never weigh the same.
- **A line in the place of another is always detected**, because the line number is part of the sum.

Checked on 3,000 random lines: the 837,000 changes of one character, the 23,269 swaps of neighbours and the 63,000 lines out of place are all detected. Two errors in the same line get through once in 32 times, and then the CRC-16 of the share stops them.

Example: the first line of fragment 1 of the demonstration Luna is `AIBAGIUW M`.

### The QR code

In alphanumeric mode, and only this:

`XAKA-SHAMIR:<version>:<address>:<share>`

- `<version>` is that of the share's format: `1` for a Sol and `2` for a Luna. The share carries the same one in its first byte, and if they do not match, the sheet is refused.
- `<address>` is the one on the sheet, in upper case, because alphanumeric mode has no lower case. It is the same address.
- `<share>` is the 110 bytes in Base32 and in upper case: 176 characters. They go without the check characters, which a QR code does not need because it corrects its own errors.
- It carries no spaces and no line breaks. If its form ever changes, the prefix changes.
- The tool also reads the text of the QR code, as a QR reader gives it, and takes the address from it: all the QR codes of one set carry the same address, and if a different one is given, it refuses.

That is 253 characters. By the table of the standard, they fit in a QR code of 53 × 53 modules with correction M, or of 61 × 61 with correction Q, which withstands more stains. The QR code of fragment 1 of the demonstration Luna is:

`XAKA-SHAMIR:2:BC1P9C4JA6TY69Z9CAJ5J9VY4GX7ERY8R7M68L82J7YTD2KDVCZ6FM3Q0L45U6:AIBAGIUWTK5QD6YCJZN6XWQZAH6BSN4HKZPR46ZAIWZP6ORWEL53VDGL2ZH2TKVCN4VVPNUTDSF5F2JJYEHD7PBJEZP3DB3DT3XGCVCNSMZQI3KUO2KXGM3UTHU2P4SDZ6LLG7JNM7THM5Y6MMHDBTHHL2QKKGTROZDTOGKRCABQJYWV`

### The addresses on the sheet

The sheet of a Sol carries its Taproot address, and that of a Luna, its first receive address: the one of the salt, and the one the QR code carries. **The sheet of a `bc1q` Sol carries two**: “Address to check the sheets”, the Taproot one, which is still the salt and the one in the QR code, and “Receive address”, its `bc1q`, which is not part of any calculation. The tool asks for the first; if it is given the `bc1q`, it says that it is the receive address and not the salt.

### What the tool gives

- **For a Sol**:
  - the key in WIF, with its QR code, like the app's key sheet;
  - the descriptor `tr(…)`, with its checksum;
  - its address;
  - its `bc1q`, the one of the key with even Y (`02 ‖ x`), the one the app shows for a Sol without the lock, with `wpkh(…)` and its checksum; with an odd Y, also the `bc1q` of the key as it is (`03 ‖ x`), the one shown by the wallet the key came from, with its own descriptor;
  - and, if the 32 reserved bytes are not zero, the notice that the sheets carry data this version does not use.
- **For a Luna**, the same as the key sheet of an HD account, with the same text the SDK gives, character by character:
  - the descriptor of the account, `tr(xprv…/<0;1>/*)`, with its checksum and its QR code;
  - below it, the two of a single chain, `…/0/*` and `…/1/*`, for the wallets that do not read `<0;1>`;
  - the first receive address.
- **For both, the first address goes next to what is imported.** If the first address the wallet shows is that one, it was imported correctly.

### The vectors

They come from a card, never from the tool, which would be checking itself.

- **Two sets, a Sol (v1) and a Luna (v2)**, from a test XAKA. Each one is a 2-of-3 split, with a password that follows the rule. The Sol replaces today's v1 vector, whose password predates the rule.
- **Of each sheet**: the 110 bytes, its 22 printed lines with their check character, and its QR code.
- **Of each set**:
  - what the tool must give;
  - what it must refuse: one character changed, two swapped, a line out of place, and a QR code whose version does not match the share.
- A card reader is needed to make them.
- **The reserved field of version 1** has its own vector, `sol-reserved-2of3` (`tests/vectors-reserved.json`), because the sheets of the app carry it at zero. It is made with `hashlib` and OpenSSL, by the same code that remakes the card's two demonstration sets byte for byte.
- **The `bc1q` addresses of a Sol** do not come from a card either, because it does not compute them: they are anchored to BIP173, BIP382 and the RIPEMD-160 vectors of its authors. Those of `sol-wif-2of3`, with an odd Y, were given by `hashlib` (2026-12-10).

### The words

The same ones on the sheets, in the tool and in the guides:

| Spanish | English |
|---|---|
| Fragmento Shamir 1 de 3 | Shamir fragment 1 of 3 |
| Contraseña de los fragmentos Shamir | Shamir fragments password |
| Dirección *(of a Sol)* | Address |
| Primera dirección para recibir *(of a Luna)* | First receive address |
| Dirección para comprobar las hojas *(of a `bc1q` Sol, the Taproot one)* | Address to check the sheets |
| Dirección para recibir *(of a `bc1q` Sol, its `bc1q`)* | Receive address |

XAKAMOTO — [xakamoto.com](https://xakamoto.com)
