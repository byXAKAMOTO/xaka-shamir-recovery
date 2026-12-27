# -*- coding: utf-8 -*-
#
# Copyright 2026 XAKAMOTO
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Recover a XAKA wallet from Shamir paper shares: the private key of a single-address wallet, or
the account of an HD wallet. No card required.

That last part is the whole point. A XAKA coin can be split into paper shares, and those shares
are meant to still work when there is no card left and no XAKAMOTO to ask. A recovery path that
needs either of those is not a recovery path. So this tool exists, it is open, and you should
mirror it.

    python recover.py --shares-file papers.txt --address bc1p...     (asks for the password)
    python recover.py --share <hex> --share <hex> --password-hex <64 hex>
    python recover.py --selftest

WHAT YOU NEED

  * At least N shares, where N is the threshold printed inside every share. Fewer recovers
    NOTHING - that is Shamir working, not a bug. Type each sheet into the file as it is
    printed, its 22 lines with their check characters, or paste the text of its QR code.
  * The Shamir fragments password. It is NOT the XAKA's password: it is a separate secret, and
    it is the only thing that opens the fragments. It is written with letters A to Z in UPPER
    CASE and single spaces, 24 to 64 characters, and this tool refuses anything else. There is
    no verifier for it anywhere, and there cannot be one, because the card may not exist that
    day. Lose it and the coin is lost even with every share on the table.
  * The wallet's Taproot address, printed on the fragment sheets. It salts the password stretch.
    For an HD account it is the account's FIRST RECEIVE ADDRESS, m/86'/0'/0'/0/0. The QR code of
    a sheet carries it, so with the QR codes it need not be typed.

DEPENDENCIES: none for the recovery itself - SHA-256 comes from the standard library and AES,
secp256k1 and GF(256) are implemented here in a few hundred readable lines. `argon2-cffi` is
needed ONLY to turn the typed password into the 32 bytes; with --password-hex you do not need it
at all.

RUN IT OFFLINE. It prints a private key - for an HD account, the account's extended private key,
which opens every address of the account. Treat the machine accordingly.
"""
import argparse
import base64
import hashlib
import hmac
import re
import sys

# --------------------------------------------------------------------------- the share format
#
# A share is exactly 110 bytes:
#
#   off  len  field
#     0    1  version: 1, a single-address wallet; 2, the account of an HD wallet
#     1    1  N, the THRESHOLD - how many shares are needed
#     2    1  M, the TOTAL number of shares that were produced
#     3    4  set id - identifies the split; shares from two splits never mix
#     7    1  index, 1-based. This is the x coordinate in the interpolation
#     8   97  the evaluation of the 97-byte block at x = index
#   105    3  Argon2id parameters: log2(memory KiB), iterations, parallelism
#   108    2  CRC-16/CCITT-FALSE over bytes 0..107, big-endian
#
# And the 97-byte block, once reconstructed, is:
#
#   off  len  field
#     0   16  salt
#    16   65  ciphertext: AES-128-CTR of  d(32) || flags(1) || tail(32)
#             In version 2, d is the ACCOUNT private key of m/86'/0'/0', flags is exactly 0x0A, and
#             the tail is the account CHAIN CODE. In version 1 the tail is RESERVED: zero on the
#             sheets of the app, and this tool does not use it.
#    81   16  HMAC-SHA256(k_mac, block[0..81])[0..16]   <- covers the salt AND the ciphertext
#
LEN_SHARE = 110
OFF_VER, OFF_N, OFF_M, OFF_SETID, OFF_IDX = 0, 1, 2, 3, 7
OFF_EVAL, OFF_ARGON, OFF_CRC = 8, 105, 108
LEN_BLOCK = 97
LEN_SALT, LEN_CT, LEN_MAC = 16, 65, 16
SH_VERSION, SH_VERSION_HD = 1, 2
FLAG_HD, HD_FLAGS = 0x08, 0x0A      # the HD bit, and the whole flags byte of an HD account
MAX_SHARES = 7

# Domain separation tags. The key for each purpose is SHA256(tag || salt || password32).
TAG_ENC, TAG_MAC, TAG_NONCE = 0x31, 0x32, 0x33

N_CURVE = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# ------------------------------------------------------------------------------------ GF(256)
#
# Polynomial 0x11B - the AES one - with 3 as the generator of the multiplicative group. Getting
# either wrong produces garbage that still looks like bytes, so it is worth being explicit.

def _gf_tables():
    exp, log, x = [0] * 512, [0] * 256, 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x = ((x << 1) ^ x) ^ (0x11B if x & 0x80 else 0)
        x &= 0xFF
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


GF_EXP, GF_LOG = _gf_tables()


def gf_mul(a, b):
    return 0 if (a == 0 or b == 0) else GF_EXP[GF_LOG[a] + GF_LOG[b]]


def gf_div(a, b):
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    return 0 if a == 0 else GF_EXP[(GF_LOG[a] - GF_LOG[b]) % 255]


def lagrange_at_zero(shares):
    """Interpolate at x = 0, byte by byte. `shares` is [(x, bytes), ...] with distinct x."""
    out = bytearray(LEN_BLOCK)
    for k in range(LEN_BLOCK):
        acc = 0
        for i, (xi, yi) in enumerate(shares):
            num = den = 1
            for j, (xj, _) in enumerate(shares):
                if i != j:
                    num = gf_mul(num, xj)
                    den = gf_mul(den, xi ^ xj)
            acc ^= gf_mul(yi[k], gf_div(num, den))
        out[k] = acc
    return bytes(out)


# ---------------------------------------------------------------------------------------- AES
#
# AES-128 encryption only, which is all CTR needs. Implemented here so the tool has no
# dependency for the part that matters: a recovery tool that cannot run without pip is not a
# recovery tool.

_SBOX = None


def _mk_sbox():
    p = q = 1
    sbox = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        v = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) \
            ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (v ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def aes128_encrypt_block(key, block):
    """One AES-128 block, forward direction."""
    global _SBOX
    if _SBOX is None:
        _SBOX = _mk_sbox()
    s = _SBOX
    # key schedule
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [s[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    st = [list(block[i::4]) for i in range(4)]   # column-major -> row-major

    def addrk(r):
        for c in range(4):
            for row in range(4):
                st[row][c] ^= w[r * 4 + c][row]

    addrk(0)
    for rnd in range(1, 11):
        for row in range(4):
            for c in range(4):
                st[row][c] = s[st[row][c]]
        for row in range(1, 4):
            st[row] = st[row][row:] + st[row][:row]
        if rnd != 10:
            for c in range(4):
                a = [st[r][c] for r in range(4)]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                for r in range(4):
                    st[r][c] = a[r] ^ t ^ _xtime(a[r] ^ a[(r + 1) % 4])
        addrk(rnd)
    return bytes(st[r][c] for c in range(4) for r in range(4))


def aes_ctr(key, nonce16, data):
    """CTR as the card does it, and this is the part an outside implementation gets wrong.

    The counter block is the 16-byte nonce with bytes 14 and 15 OVERWRITTEN by a 16-bit
    big-endian block counter starting at ZERO. The nonce is not incremented, and the counter is
    not a full-width add over the whole block.
    """
    out = bytearray()
    for blk, off in enumerate(range(0, len(data), 16)):
        ctr = bytearray(nonce16)
        ctr[14] = (blk >> 8) & 0xFF
        ctr[15] = blk & 0xFF
        ks = aes128_encrypt_block(key, bytes(ctr))
        chunk = data[off:off + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


# ------------------------------------------------------------------------------------ secp256k1
# Only needed to show you the address, so you can check the recovered key is the right coin.

_P = 2**256 - 2**32 - 977
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _padd(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % _P == 0:
        return None
    if p == q:
        lam = 3 * p[0] * p[0] % _P * pow(2 * p[1], _P - 2, _P) % _P
    else:
        lam = (q[1] - p[1]) % _P * pow((q[0] - p[0]) % _P, _P - 2, _P) % _P
    x = (lam * lam - p[0] - q[0]) % _P
    return (x, (lam * (p[0] - x) - p[1]) % _P)


def _pmul(p, k):
    r = None
    while k:
        if k & 1:
            r = _padd(r, p)
        p = _padd(p, p)
        k >>= 1
    return r


def _even(pt):
    return pt if pt[1] % 2 == 0 else (pt[0], _P - pt[1])


def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def taproot_address(d, hrp="bc"):
    """The BIP86 address of a private key, so you can look it up in an explorer.

    Mainnet unless told otherwise: with an address given, it is encoded for that address's network,
    so the two can be compared character by character.
    """
    P = _even(_pmul(_G, int.from_bytes(d, "big")))
    xp = P[0].to_bytes(32, "big")
    Q = _even(_padd(P, _pmul(_G, int.from_bytes(_tagged("TapTweak", xp), "big"))))
    return _bech32m(Q[0].to_bytes(32, "big"), hrp), xp


# ------------------------------------------------------------------------------ the HD account
#
# A version-2 set holds the ACCOUNT of an HD wallet, m/86'/0'/0': its private key and its chain
# code. The card erased the seed and the master when it created the account, so this is all there
# is - and it is enough, because every address of the account derives from it. The addresses are
# m/86'/0'/0'/change/index, with change 0 for receiving and 1 for change.

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
XPRV, XPUB = 0x0488ADE4, 0x0488B21E     # mainnet
TPRV, TPUB = 0x04358394, 0x043587CF     # every other network: testnet, signet, regtest
HARDENED = 0x80000000


def _b58check(raw):
    raw = raw + hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + out


def _ser_p(pt):
    """A point compressed, with its REAL parity: BIP32 hashes it like that, not as x only."""
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def ckd_priv(k, c, i):
    """One non-hardened BIP32 step, child i of (k, c): the same child the app derives from the xpub."""
    K = _ser_p(_pmul(_G, int.from_bytes(k, "big")))
    I = hmac.new(c, K + i.to_bytes(4, "big"), hashlib.sha512).digest()
    il = int.from_bytes(I[:32], "big")
    ki = (il + int.from_bytes(k, "big")) % N_CURVE
    if il >= N_CURVE or ki == 0:
        raise Problem("BIP32 declares child %d of this account invalid - a 2^-127 event. The "
                      "account is fine; a wallet skips to the next index." % i)
    return ki.to_bytes(32, "big"), I[32:]


def extended_key(k, c, private, hrp="bc", parent=b"\x00\x00\x00\x00"):
    """The account m/86'/0'/0' as BIP32 serialises it: depth 3, child 0'.

    The PARENT FINGERPRINT IS ZERO, and that is the truth rather than a placeholder: the card keeps
    no master key - it erased it when it created the account -, and BIP32 treats the field as
    informative. Nothing a wallet derives depends on it."""
    if hrp == "bc":
        version = XPRV if private else XPUB
    else:
        version = TPRV if private else TPUB
    key = b"\x00" + k if private else _ser_p(_pmul(_G, int.from_bytes(k, "big")))
    return _b58check(version.to_bytes(4, "big") + bytes([3]) + parent
                     + HARDENED.to_bytes(4, "big") + c + key)


def first_receive_address(k, c, hrp="bc"):
    """m/86'/0'/0'/0/0: the address the sheets of an HD account print, and the one that salts the
    password stretch (decided 2026-10-10). It exists before the split - the app derives it from the
    xpub - and comes back from the restored account, and a copy of the account has the same one."""
    k0, c0 = ckd_priv(k, c, 0)
    k00, _ = ckd_priv(k0, c0, 0)
    return taproot_address(k00, hrp)[0]


# -------------------------------------------------------------------------- the key of a Sol

# What a version-1 set gets if its reserved field is not zero. It never stops the recovery.
RESERVED_NOTICE = ("These sheets carry data this version does not use. If any money is missing, "
                   "write to XAKAMOTO.")


def even_key(d):
    """d, or n - d when d*G has an odd Y: the key as the card keeps a Sol's. The Taproot address is
    the same either way, but the bc1q address is not: it hashes the public key with its parity."""
    k = int.from_bytes(d, "big")
    return d if _pmul(_G, k)[1] % 2 == 0 else (N_CURVE - k).to_bytes(32, "big")


def _bech32m(prog, hrp="bc"):
    return _segwit(1, prog, hrp)


def _segwit(ver, prog, hrp="bc"):
    """A SegWit address: bech32 for witness version 0 (BIP173), bech32m from version 1 (BIP350)."""
    CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    def poly(v):
        gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
        c = 1
        for dd in v:
            b = c >> 25
            c = ((c & 0x1FFFFFF) << 5) ^ dd
            for i in range(5):
                c ^= gen[i] if (b >> i) & 1 else 0
        return c

    acc, bits, conv = 0, 0, []
    for b in prog:
        acc, bits = (acc << 8) | b, bits + 8
        while bits >= 5:
            bits -= 5
            conv.append((acc >> bits) & 31)
    if bits:
        conv.append((acc << (5 - bits)) & 31)
    data = [ver] + conv
    exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    chk = poly(exp + data + [0] * 6) ^ (1 if ver == 0 else 0x2BC830A3)
    return hrp + "1" + "".join(CH[x] for x in data + [(chk >> 5 * (5 - i)) & 31 for i in range(6)])


# ------------------------------------------------------------------ the bc1q address of a Sol
#
# The app shows a Sol without the BIP86 lock in SegWit too (decided 2026-12-10): the P2WPKH address
# of its key, bc1q. A card keeps a Sol's key with even Y, so that address is the one of 02 || x. A
# key brought from another wallet - a WIF, through the page's "Make sheets for a XAKA" - may have an
# odd Y: that wallet showed the bc1q of 03 || x, which a XAKA does not see. This tool shows both.
#
# HASH160 needs RIPEMD-160, and hashlib has it only if the OpenSSL under it was built with it. So
# it is here, in plain Python, and --selftest checks it against the vectors of its authors.

_RMD_R1 = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
           7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
           3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
           1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
           4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13)
_RMD_R2 = (5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
           6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
           15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
           8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
           12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11)
_RMD_S1 = (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
           7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
           11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
           11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
           9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6)
_RMD_S2 = (8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
           9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
           9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
           15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
           8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11)
_RMD_K1 = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RMD_K2 = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rmd_f(j, x, y, z):
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rol(x, n):
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def ripemd160(data):
    """RIPEMD-160 (Dobbertin, Bosselaers and Preneel, 1996): two lines of 80 steps, little-endian."""
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "little")
    for o in range(0, len(msg), 64):
        X = [int.from_bytes(msg[o + 4 * i:o + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = _rol(al + _rmd_f(j, bl, cl, dl) + X[_RMD_R1[j]] + _RMD_K1[j // 16], _RMD_S1[j]) + el
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t & 0xFFFFFFFF
            t = _rol(ar + _rmd_f(79 - j, br, cr, dr) + X[_RMD_R2[j]] + _RMD_K2[j // 16], _RMD_S2[j]) + er
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t & 0xFFFFFFFF
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h[1] = (h[2] + dl + er) & 0xFFFFFFFF
        h[2] = (h[3] + el + ar) & 0xFFFFFFFF
        h[3] = (h[4] + al + br) & 0xFFFFFFFF
        h[4] = (h[0] + bl + cr) & 0xFFFFFFFF
        h[0] = t
    return b"".join(x.to_bytes(4, "little") for x in h)


def hash160(b):
    return ripemd160(hashlib.sha256(b).digest())


def p2wpkh_address(k, hrp="bc"):
    """The bc1q address of a private key: P2WPKH (BIP141, BIP173) of its compressed public key, with
    the key's OWN parity, as wpkh() of BIP382 takes it. For n - k it is another address."""
    return _segwit(0, hash160(_ser_p(_pmul(_G, int.from_bytes(k, "big")))), hrp)


def wif(k, hrp="bc"):
    """The key in Wallet Import Format, compressed: what wpkh() and the wallets take."""
    return _b58check((b"\x80" if hrp == "bc" else b"\xef") + k + b"\x01")


_DESC_INPUT = ("0123456789()[],'/*abcdefgh@:$%{}"
               "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
               "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ")
_DESC_GEN = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)


def descriptor_checksum(desc):
    """The descriptor with its BIP380 checksum after a '#': Bitcoin Core refuses one without it.

    Every character has a position in _DESC_INPUT. Each group of three characters - the last one may
    be shorter - gives its positions modulo 32, one symbol each, and then one symbol more: their
    quotients by 32, read as a number in base 3. The checksum is the remainder of those symbols, and
    eight zeros after them, in the BCH code of BIP380."""
    symbols = []
    for start in range(0, len(desc), 3):
        quotients = 0
        for ch in desc[start:start + 3]:
            pos = _DESC_INPUT.find(ch)
            if pos < 0:
                raise Problem("%r cannot go in a descriptor" % ch)
            symbols.append(pos % 32)
            quotients = 3 * quotients + pos // 32
        symbols.append(quotients)
    rest = 1
    for symbol in symbols + [0] * 8:
        high, rest = rest >> 35, ((rest & (1 << 35) - 1) << 5) ^ symbol
        for bit, generator in enumerate(_DESC_GEN):
            if high >> bit & 1:
                rest ^= generator
    rest ^= 1
    return desc + "#" + "".join(BECH32_CH[rest >> shift & 31] for shift in range(35, -1, -5))


def sol_segwit(d, hrp="bc"):
    """The bc1q addresses of a Sol, each with its wpkh() descriptor: first the one a XAKA shows - the
    key with even Y -, then, only if d has an odd Y, the one of d as it is."""
    even = even_key(d)
    keys = [even] + ([d] if even != d else [])
    return [(p2wpkh_address(k, hrp), descriptor_checksum("wpkh(%s)" % wif(k, hrp))) for k in keys]


# ---------------------------------------------------------------------------------------- CRC

def crc16_ccitt(data):
    """CRC-16/CCITT-FALSE: init 0xFFFF, poly 0x1021, no reflection, no final xor."""
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


# ------------------------------------------------------------------------------------ parsing

class Problem(Exception):
    pass


SEPARATORS = " \t\r\n-_:"
# The two complete lengths a share can have once separators are stripped. Used to rejoin a share
# that was typed across several lines.
COMPLETE_LENGTHS = (LEN_SHARE * 2, 176)     # 220 hex characters, or 176 of Base32


def squeeze(text):
    return "".join(c for c in text if c not in SEPARATORS).upper()


def join_wrapped(lines):
    """Rejoin shares that were typed across several lines.

    Sheets print a share wrapped into short groups, because that is what a human can copy without
    losing their place. Demanding one share per line would punish the most natural way to type
    them in, at the exact moment somebody is recovering money under stress.

    The simple reading comes first: if every line is already a whole share, use it, because that
    keeps the good error messages - a single mistyped character then reports as a CRC failure on
    that line instead of poisoning its neighbour. Only when some line is NOT a whole share does
    this accumulate until the buffer reaches a complete length. A share has a known size, so this
    is unambiguous, and the CRC is still the backstop underneath.
    """
    cleaned = [squeeze(l) for l in lines]
    if all(len(c) in COMPLETE_LENGTHS for c in cleaned):
        return list(lines)
    out, buf = [], ""
    for c in cleaned:
        buf += c
        if len(buf) in COMPLETE_LENGTHS:
            out.append(buf)
            buf = ""
        elif len(buf) > max(COMPLETE_LENGTHS):
            raise Problem(
                "share %d runs past %d characters without ending. Check for a missing or "
                "duplicated line: a share is %d characters of Base32, or %d of hex."
                % (len(out) + 1, max(COMPLETE_LENGTHS), 176, LEN_SHARE * 2))
    if buf:
        raise Problem(
            "the last share is incomplete: %d characters, and a share is %d of Base32 or %d of "
            "hex. Something was left out." % (len(buf), 176, LEN_SHARE * 2))
    return out


def parse_share(text, where=""):
    """One share from however it was written down: spaces, newlines and case are all fine."""
    clean = squeeze(text)
    # THE PAPER ENCODING IS NOT NORMATIVE. The card returns bytes and the contract ends there:
    # the sheet encoding belongs to the app that printed it, and that consequence was accepted
    # knowingly - a sheet may only be restorable through the app that printed it. So this reads
    # both encodings that exist in practice: hex, and the recommended Base32 (RFC 4648, 176
    # characters, upper case; its alphabet is A-Z and 2-7, so the digits 0 and 1 never appear
    # and cannot be confused with the letters O and I).
    b = None
    if len(clean) == LEN_SHARE * 2:
        try:
            b = bytes.fromhex(clean)
        except ValueError:
            b = None
    if b is None:
        import base64
        try:
            b = base64.b32decode(clean + "=" * (-len(clean) % 8))
        except Exception:
            b = None
    if b is None:
        raise Problem("%sneither %d hex characters nor valid Base32." % (where, LEN_SHARE * 2))
    if len(b) != LEN_SHARE:
        raise Problem("%s%d bytes, expected %d. A share is exactly %d bytes of hex."
                      % (where, len(b), LEN_SHARE, LEN_SHARE))
    want = crc16_ccitt(b[:OFF_CRC])
    got = (b[OFF_CRC] << 8) | b[OFF_CRC + 1]
    if want != got:
        raise Problem("%sCRC does not match (computed %04X, share says %04X). A digit was "
                      "copied wrong - check it before going any further." % (where, want, got))
    if b[OFF_VER] not in (SH_VERSION, SH_VERSION_HD):
        raise Problem("%sversion %d, and this tool knows versions %d and %d."
                      % (where, b[OFF_VER], SH_VERSION, SH_VERSION_HD))
    n, m, idx = b[OFF_N], b[OFF_M], b[OFF_IDX]
    if not (1 <= n <= m <= MAX_SHARES):
        raise Problem("%sthreshold/total out of range (N=%d, M=%d)." % (where, n, m))
    if not (1 <= idx <= m):
        raise Problem("%sindex %d outside 1..%d." % (where, idx, m))
    return {"raw": b, "ver": b[OFF_VER], "n": n, "m": m, "idx": idx,
            "setid": b[OFF_SETID:OFF_SETID + 4], "eval": b[OFF_EVAL:OFF_EVAL + LEN_BLOCK],
            "argon": b[OFF_ARGON:OFF_ARGON + 3]}


# ------------------------------------------------------------------------- the printed sheet
#
# HOW THE XAKA APP PRINTS A SHARE (FORMAT.md, "The printed sheet"), and how the page makes the
# sheets of its other way: 22 lines of 8 Base32 characters, a space and a CHECK CHARACTER, with the
# line number in front; and a QR code, XAKA-SHAMIR:<version>:<ADDRESS>:<the 176 characters>.
#
# What a sheet prints has to be what this tool reads. Until 2026-12-18 it read only the bare 176
# characters, and a sheet typed as printed - the commonest input of all - was refused as "runs
# past 220 characters". It reads all three now: the lines as printed, the text of the QR code, and
# the share itself, wrapped or not.

B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
SHEET_LINES = 22
QR_PREFIX = "XAKA-SHAMIR:"
_QR_TEXT = re.compile(r"^XAKA-SHAMIR:([0-9]+):([0-9A-Z]+):([A-Z2-7]{176})$")
_NUMBERED = re.compile(r"^\s*(\d{1,2})[\s.:)]+(\S.*)$")


def _gf32_mul(a, b):
    """The product in GF(2^5), the field of 32 elements, with the polynomial x^5 + x^2 + 1."""
    r = 0
    for i in range(5):
        if (b >> i) & 1:
            r ^= a << i
    for i in range(9, 4, -1):
        if (r >> i) & 1:
            r ^= 0b100101 << (i - 5)
    return r


_GF32_POWERS = [1]                  # alpha^0 .. alpha^8, alpha = x = 2
for _ in range(8):
    _GF32_POWERS.append(_gf32_mul(_GF32_POWERS[-1], 2))


def line_check(number, eight):
    """The check character of line `number`, 1 to 22: the Base32 character of

        c = L ^ a^8*v1 ^ a^7*v2 ^ a^6*v3 ^ a^5*v4 ^ a^4*v5 ^ a^3*v6 ^ a^2*v7 ^ a*v8

    in GF(2^5), where v1..v8 are the values of the eight characters (A = 0 ... Z = 25, 2 = 26 ...
    7 = 31) and a = x = 2. No position weighs zero and no two neighbours weigh the same, so one
    character changed, two neighbours swapped - the last one with the check character too - and a
    line in the place of another are always caught. Two errors in one line pass one time in 32,
    and then the CRC-16 of the share stops them."""
    c = number
    for i, ch in enumerate(eight):
        c ^= _gf32_mul(_GF32_POWERS[8 - i], B32_ALPHABET.index(ch))
    return B32_ALPHABET[c]


def printed_lines(raw):
    """The 22 lines a sheet prints for the 110 bytes of a share: eight characters, a space and the
    check character. The line number goes in front, apart, and does not count."""
    text = base64.b32encode(raw).decode()
    return ["%s %s" % (text[8 * i:8 * i + 8], line_check(i + 1, text[8 * i:8 * i + 8]))
            for i in range(SHEET_LINES)]


def printed_line(text):
    """(number, nine) if `text` is one line of a sheet as printed - its eight characters and its
    check character, whatever the spaces -, the number being the line number typed in front of
    it, or None. None if it is not such a line.

    The two readings cannot be confused: a number in front makes the line longer than nine."""
    s = squeeze(text)
    if len(s) == 9 and all(c in B32_ALPHABET for c in s):
        return None, s
    m = _NUMBERED.match(text)
    if m:
        rest = squeeze(m.group(2))
        if len(rest) == 9 and all(c in B32_ALPHABET for c in rest):
            return int(m.group(1)), rest
    return None


def share_of_the_lines(lines, where=""):
    """The share of one sheet from its 22 printed lines, as (number, nine). Each line is checked on
    its own before anything else, so that a refusal names the line instead of the whole share."""
    out = ""
    for place, (number, nine) in enumerate(lines, 1):
        if number is not None and number != place:
            raise Problem(
                "%sthe line numbered %d is the line %d of its sheet: a line is missing or repeated "
                "above it,\n      or two lines are swapped. Check them against the sheet."
                % (where, number, place))
        if line_check(place, nine[:8]) != nine[8]:
            raise Problem(
                "%sline %d does not match its check character, the last one of the line. One of "
                "its nine\n      characters was copied wrong - or a line is missing, repeated or "
                "out of place above it." % (where, place))
        out += nine[:8]
    return out


def parse_qr(text, where=""):
    """(share, address) from the text of a sheet's QR code, as a QR reader gives it:
    XAKA-SHAMIR:<version>:<ADDRESS>:<the 176 characters>. The version has to be the one inside the
    share - the header of a share is covered only by its CRC, which authenticates nothing -, and
    the address, a Taproot address: it is the salt."""
    m = _QR_TEXT.match(text.strip().upper())
    if not m:
        raise Problem(
            "%sthat starts like the QR code of a sheet but is not one. Its text is\n"
            "      XAKA-SHAMIR:<version>:<address>:<176 characters>, with no spaces. Read it again, "
            "or type\n      the lines of the sheet instead." % where)
    share = parse_share(m.group(3), where)
    if m.group(1) != str(share["ver"]):
        raise Problem(
            "%sthe QR code says version %s, and the share inside it is version %d. A sheet whose "
            "QR code\n      does not agree with itself is not to be trusted."
            % (where, m.group(1), share["ver"]))
    return m.group(3), canonical_address(m.group(2))


def read_shares(lines):
    """Every share in some lines - a shares file, or a --share -, however each was written down:
    the 22 lines of a sheet as printed, the text of its QR code, or the share itself, 176
    characters of Base32 or 220 of hex, wrapped over several lines or not. Blank lines and lines
    starting with # are skipped; a blank line also ends a sheet typed as printed.

    Returns a list of (text, address): the 176 or 220 characters for parse_share, and the address
    a QR code carries, or None."""
    out, plain, sheet = [], [], []

    def where():
        return "share %d: " % (len(out) + 1)

    def end_of_sheet():
        if sheet:
            raise Problem(
                "%sa sheet has 22 lines, and this one has %d. A line is missing, or the lines of\n"
                "      two sheets are mixed. Check it against the sheet." % (where(), len(sheet)))

    def end_of_plain():
        if plain:
            out.extend((t, None) for t in join_wrapped(plain))
            del plain[:]

    for line in lines:
        if not line.strip():
            end_of_sheet()
            continue
        if line.lstrip().startswith("#"):
            continue
        if line.strip().upper().startswith(QR_PREFIX):
            end_of_sheet()
            end_of_plain()
            out.append(parse_qr(line, where()))
            continue
        p = printed_line(line)
        # A line of nine is a printed line, unless it continues a share being typed wrapped.
        if p is not None and (sheet or not plain or _whole_shares(plain)):
            end_of_plain()
            sheet.append(p)
            if len(sheet) == SHEET_LINES:
                out.append((share_of_the_lines(sheet, where()), None))
                del sheet[:]
            continue
        if sheet:
            raise Problem(
                "%sline %d is not a line of the sheet: those are eight characters, a space and the "
                "check\n      character, with the letters A to Z and the digits 2 to 7 - never 0, "
                "1, 8 or 9. Check it\n      against the sheet." % (where(), len(sheet) + 1))
        plain.append(line)
    end_of_sheet()
    end_of_plain()
    return out


def _whole_shares(lines):
    """Whether these lines are whole shares, wrapped or not, with nothing left half typed."""
    try:
        join_wrapped(lines)
    except Problem:
        return False
    return True


def address_of_the_qr_codes(read, given):
    """The address to salt with: the one given, or the one the QR codes carry. Every QR code
    carries the same, and it has to be the one given, if one was."""
    qr = sorted(set(a for _, a in read if a))
    if len(qr) > 1:
        raise Problem("the QR codes carry different addresses (%s): they are not the sheets of "
                      "one account." % ", ".join(qr))
    if qr and given is not None and qr[0] != given:
        raise Problem(
            "the QR codes carry the address %s,\n      and you gave %s. The sheets print "
            "the one to use; with their QR codes,\n      --address can be left out."
            % (qr[0], given))
    return given if given is not None else (qr[0] if qr else None)


def check_set(shares):
    """The shares form ONE set, and enough of it. Returns (n, m, set id, argon bytes).

    Everything here is checked before any stretching, because a set that cannot open should not
    cost a minute of Argon2id first. A genuine set cannot disagree on any of these: the card prints
    the same threshold, total, set id and Argon2id bytes on every sheet of one split.
    """
    first = shares[0]
    n, m, setid, argon = first["n"], first["m"], first["setid"], first["argon"]
    for i, s in enumerate(shares):
        if s["setid"] != setid:
            raise Problem(
                "share %d belongs to a DIFFERENT split (set id %s vs %s). Shares from two\n"
                "      splits never combine, even from the same coin: each split has its own\n"
                "      salt and its own encryption."
                % (i + 1, s["setid"].hex().upper(), setid.hex().upper()))
        if s["ver"] != first["ver"]:
            raise Problem("share %d says version %d and the first says %d. The shares of one "
                          "split all carry the same version." % (i + 1, s["ver"], first["ver"]))
        if s["n"] != n or s["m"] != m:
            raise Problem("share %d disagrees about the split (%d of %d, and the first says %d of "
                          "%d). Shares of one split all say the same." % (i + 1, s["n"], s["m"], n, m))
        if s["argon"] != argon:
            raise Problem("share %d declares different Argon2id parameters from the first share "
                          "(%s vs %s). Shares of one split all carry the same three bytes."
                          % (i + 1, s["argon"].hex().upper(), argon.hex().upper()))
    idxs = [s["idx"] for s in shares]
    if len(set(idxs)) != len(idxs):
        raise Problem("two shares have the same index %s. Duplicates do not count towards the "
                      "threshold." % sorted(idxs))
    if len(shares) < n:
        raise Problem("%d shares given and the threshold is %d. Fewer than the threshold "
                      "recovers NOTHING - that is Shamir working." % (len(shares), n))
    return n, m, setid, argon


# ------------------------------------------------------------ the Shamir fragments password
#
# NORMATIVE, and the same rule the XAKA app enforces when the password is chosen: letters A to Z in
# UPPER CASE and single spaces, never at the start or the end, 24 to 64 characters counting the
# spaces. No digits, no lower case, no accents, no symbols.
#
# It exists so that what is written on the paper is EXACTLY what opens the fragments, twenty years
# from now, typed by anyone on any keyboard. That is also why this tool REFUSES and never corrects:
# upper-casing or trimming here would be a transformation between what the person typed and what
# gets stretched, which is precisely what the rule rules out. Someone told "capitals only" types
# it again; someone whose input was silently changed never learns what their paper really says.
#
# And it settles the Unicode question by construction. Every character the rule allows is already
# in NFC, so the password's bytes are its ASCII bytes - identical to its UTF-8 and to its NFC form.
# There is nothing left for two implementations to normalise differently.
PASSWORD_MIN, PASSWORD_MAX = 24, 64


def password_counts(pw):
    """Letters and groups: the count written on the password's own sheet, to compare against."""
    return sum(1 for c in pw if c != " "), len([w for w in pw.split(" ") if w])


def check_password(pw):
    """The password, unchanged, if it follows the rule. Otherwise a Problem that says why.

    It never echoes the password nor any character of it: the refusal names the kind of mistake,
    not the text, so nothing of the secret ends up in the terminal's scrollback.
    """
    if not pw:
        raise Problem("the Shamir fragments password is empty.")
    if any(not ("A" <= c <= "Z" or c == " ") for c in pw):
        what = []
        if any("a" <= c <= "z" for c in pw):
            what.append("lower-case letters")
        if any(c.isdigit() for c in pw):
            what.append("digits")
        if any(not ("A" <= c <= "Z" or "a" <= c <= "z" or c.isdigit() or c == " ") for c in pw):
            what.append("other characters - accents, symbols or tabs")
        raise Problem(
            "the Shamir fragments password is written with letters from A to Z, in UPPER CASE.\n"
            "      What you typed contains %s. Type it again exactly as it is written on its "
            "sheet:\n      capital letters, one space between groups. This tool does not fix it "
            "for you." % " and ".join(what))
    if pw[0] == " " or pw[-1] == " ":
        raise Problem("the Shamir fragments password never starts or ends with a space, and what "
                      "you typed %s with one. Type it again." % ("starts" if pw[0] == " " else "ends"))
    if "  " in pw:
        raise Problem("the Shamir fragments password never has two spaces in a row: one space "
                      "between groups. Type it again.")
    if len(pw) < PASSWORD_MIN:
        letters, groups = password_counts(pw)
        raise Problem("the Shamir fragments password has at least %d characters, and what you "
                      "typed has %d:\n      %d letters in %d groups. Compare with the count on its "
                      "sheet - a group is probably missing." % (PASSWORD_MIN, len(pw), letters, groups))
    if len(pw) > PASSWORD_MAX:
        raise Problem("the Shamir fragments password has at most %d characters, and what you "
                      "typed has %d. Check for a group typed twice." % (PASSWORD_MAX, len(pw)))
    return pw


# The Argon2id parameter floor. A host must REFUSE to restore below it. The encoding is monotone
# on purpose so this check is a comparison and not a table: the sheet in your hands might not be
# one of ours, and obeying whatever it declares would let someone hand you a sheet with a cost of
# one iteration and 1 KiB of memory.
ARGON_FLOOR = (16, 3, 1)      # log2(64 MiB), t=3, p=1

# And the ceiling of what one byte of log2 may say, the same as the XAKA SDK: 2^30 KiB, 1 TiB.
# Above it a sheet asks for memory no machine has, and the answer must be a sentence, not a
# traceback or a machine that stops responding.
ARGON_LOG2_MAX = 30


BECH32_CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_poly(v):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    c = 1
    for dd in v:
        b = c >> 25
        c = ((c & 0x1FFFFFF) << 5) ^ dd
        for i in range(5):
            c ^= gen[i] if (b >> i) & 1 else 0
    return c


BECH32_CONST, BECH32M_CONST = 1, 0x2BC830A3
TAPROOT_WITNESS_VERSION, TAPROOT_PROGRAM_LEN = 1, 32


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convert_bits(data, frombits, tobits):
    """Regroup bits without padding, as BIP173 decodes a witness program. None if it does not fit."""
    acc, bits, out, maxv = 0, 0, [], (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return out


def canonical_address(address):
    """The address in the form the salt is defined over, once it is known to be a Taproot address.

    Four things happen here and all of them earn their keep.

    CASE. A bech32m address is case-insensitive by BIP173, and it is printed in UPPER CASE inside
    QR codes because that is the compact encoding mode. The salt is defined over the CANONICAL
    address, which is the lower-case one. Without folding the case here, somebody who read their
    address off a QR would get "THE MAC DOES NOT MATCH" - a message that accuses their password of
    being wrong when the password was perfectly right. Mixed case is rejected outright, because
    BIP173 makes it invalid and it is the signature of a bad transcription.

    CHECKSUM. Without it, one wrong character in the address is indistinguishable from a wrong
    password: both surface as a MAC failure, and the user has no way to tell which of the two to go
    and re-check. bech32m was designed to catch exactly this, so it would be perverse not to use
    it. Checking it turns a silent wrong answer into a precise complaint about the address.

    TAPROOT. The salt is the wallet's Taproot address: bech32m, witness version 1, a 32-byte key.
    A perfectly valid older address (bc1q...) is not it, and saying "a character is wrong" about
    it would send the person hunting for a typo that does not exist.

    NETWORK. Not checked, on purpose, exactly as the XAKA SDK does not check it: the prefix is
    covered by the checksum, and a test piece has to be restorable on whatever network it used.
    A tool that accepted less than the app would leave sheets that open in one and not the other.
    """
    a = address.strip()
    if a != a.lower() and a != a.upper():
        raise Problem("the address mixes upper and lower case, which BIP173 does not allow. "
                      "Copy it again exactly as printed.")
    a = a.lower()
    pos = a.rfind("1")
    if pos < 1 or len(a) - pos - 1 < 7:
        raise Problem("that is not a Bitcoin address: the wallet's address starts with bc1p and "
                      "is 62 characters long. Got %r." % address.strip()[:20])
    hrp, body = a[:pos], a[pos + 1:]
    if any(c not in BECH32_CH for c in body):
        bad = [c for c in body if c not in BECH32_CH]
        raise Problem("the address contains %s, which cannot appear in an address. The letters "
                      "'b', 'i', 'o' and the digit '1' are never used, precisely so they cannot "
                      "be confused - check for a mistyped character." % ", ".join(
                          "'%s'" % c for c in sorted(set(bad))))
    data = [BECH32_CH.index(c) for c in body]
    const = _bech32_poly(_hrp_expand(hrp) + data)
    if const == BECH32_CONST:
        raise Problem(
            "that is a SegWit address (the kind that starts bc1q), and the salt of a XAKA backup "
            "is\n      the wallet's Taproot address, the one that starts bc1p, printed on every "
            "fragment sheet.\n      The sheets of a Sol may print its bc1q too, as the address to "
            "receive: that one is not\n      the salt.")
    if const != BECH32M_CONST:
        raise Problem(
            "the address fails its own checksum, so at least one character is wrong.\n"
            "      Re-read it from the sheet. This check exists so that a mistyped address is "
            "reported as a mistyped address, instead of looking like a wrong password.")
    program = _convert_bits(data[1:-6], 5, 8)
    if data[0] != TAPROOT_WITNESS_VERSION or program is None or len(program) != TAPROOT_PROGRAM_LEN:
        raise Problem(
            "that address has a good checksum but is not a Taproot address - a version 1 witness\n"
            "      program of 32 bytes. The salt of a XAKA backup is the wallet's Taproot address, "
            "printed on the fragment sheets.")
    return a


def address_network(canonical):
    """The human-readable part of a canonical address: 'bc' on mainnet, 'tb' on testnet."""
    return canonical[:canonical.rfind("1")]


def argon_salt(address):
    """The Argon2id salt is the wallet's Taproot address, as an ASCII string.

        argon_salt = SHA256("XAKA-shamir-v1" || address_ascii)

    NORMATIVE, and this is why the address is a THIRD input you cannot do without: it is not in
    the 110 bytes and cannot be derived from them. Nothing else could serve. The xaka_id cannot,
    because the restoring card is a different one by construction. The set id and the block's own
    salt cannot either, on chronology alone: the host must send the already-stretched password
    before the card has produced either of them. That leaves a per-coin value known BEFORE the
    split and recoverable AFTER it, and the printed address is the only one.

    A fixed constant would work mechanically and must not be used: it leaves the stretch
    effectively unsalted across every XAKA ever printed, so one precomputation serves against all
    of them.

    Use the address string EXACTLY AS PRINTED - not "the public key". The address encodes the
    tweaked output key, not the internal one, and its bech32m checksum turns a mistyped address
    into a detected error instead of a silently wrong stretch.
    """
    return hashlib.sha256(
        b"XAKA-shamir-v1" + canonical_address(address).encode("ascii")).digest()


def _memory(kib):
    for unit, size in (("TiB", 1 << 30), ("GiB", 1 << 20), ("MiB", 1 << 10)):
        if kib >= size:
            return "%d %s" % (kib // size, unit)
    return "%d KiB" % kib


def stretch(password, argon, address):
    """The password to 32 bytes with Argon2id: parameters from the share, salt from the address.

    The password goes in as its ASCII bytes, exactly as typed. The rule guarantees there is
    nothing else it could be: no case to fold, no spaces to trim, nothing for NFC to change.
    """
    check_password(password)
    salt = argon_salt(address)
    m_log, t_cost, par = argon[0], argon[1], argon[2]
    fl_m, fl_t, fl_p = ARGON_FLOOR
    if m_log < fl_m or t_cost < fl_t or par < fl_p:
        raise Problem(
            "the share declares Argon2id parameters BELOW the floor: [%d][%d][%d], and the "
            "floor is [%d][%d][%d] (64 MiB, t=3, p=1).\n"
            "      Refusing. The sheet in your hands might not be a XAKA one, and obeying "
            "whatever it declares is how a cheap stretch gets handed to you."
            % (m_log, t_cost, par, fl_m, fl_t, fl_p))
    if m_log > ARGON_LOG2_MAX:
        raise Problem(
            "the share declares Argon2id memory of 2^%d KiB, and one byte on a sheet can only "
            "mean up to 2^%d KiB (1 TiB).\n"
            "      Refusing: no conforming host prints that, and no machine could run it."
            % (m_log, ARGON_LOG2_MAX))
    try:
        from argon2.low_level import hash_secret_raw, Type
        from argon2.exceptions import HashingError
    except ImportError:
        raise Problem(
            "typing the password needs argon2-cffi:  pip install argon2-cffi\n"
            "      If you already have the 32 stretched bytes, use --password-hex and this tool "
            "needs no dependency at all.")
    try:
        return hash_secret_raw(secret=password.encode("ascii"), salt=salt,
                               time_cost=t_cost, memory_cost=1 << m_log, parallelism=par,
                               hash_len=32, type=Type.ID)
    except (HashingError, MemoryError, OverflowError) as e:
        raise Problem(
            "Argon2id could not run with the parameters on this share, [%d][%d][%d]: they ask for "
            "%s of memory,\n      and this machine could not provide it (%s). Try a machine "
            "with more memory." % (m_log, t_cost, par, _memory(1 << m_log), e.__class__.__name__))


# ------------------------------------------------------------------------------------ recovery

def recover(shares, stretched, verbose=True):
    def say(s=""):
        if verbose:
            print(s)

    n, m, setid, _ = check_set(shares)
    used = shares[:n]

    say("  threshold %d of %d, set id %s" % (n, m, setid.hex().upper()))
    say("  using indices %s" % sorted(s["idx"] for s in used))
    say()

    block = lagrange_at_zero([(s["idx"], s["eval"]) for s in used])
    salt, ct, mac = block[:LEN_SALT], block[LEN_SALT:LEN_SALT + LEN_CT], block[LEN_SALT + LEN_CT:]

    k_mac = hashlib.sha256(bytes([TAG_MAC]) + salt + stretched).digest()
    want = hmac.new(k_mac, block[:LEN_SALT + LEN_CT], hashlib.sha256).digest()[:LEN_MAC]
    if not hmac.compare_digest(want, mac):
        raise Problem(
            "THE MAC DOES NOT MATCH. Exactly one of two things is true:\n"
            "        - the Shamir fragments password is wrong, or\n"
            "        - the shares do not belong together / one was mistyped past its CRC.\n"
            "      Nothing has been recovered. The tool refuses to hand you a key it cannot\n"
            "      prove is yours: a wrong key that looks right is how coins get lost.")
    say("  MAC verified: the password is right and the shares belong together.")

    k_enc = hashlib.sha256(bytes([TAG_ENC]) + salt + stretched).digest()[:16]
    nonce = hashlib.sha256(bytes([TAG_NONCE]) + salt + stretched).digest()[:16]
    plain = aes_ctr(k_enc, nonce, ct)
    d, flags, tail = plain[:32], plain[32], plain[33:65]

    di = int.from_bytes(d, "big")
    if not (0 < di < N_CURVE):
        raise Problem("the recovered scalar is not a valid secp256k1 key. The format matched "
                      "but the contents did not; do not trust this result.")
    return d, flags, tail


# ----------------------------------------------------------------------------------- selftest

def selftest():
    """Checks the pieces an outside implementation gets wrong, against known answers."""
    ok = True

    def chk(name, got, want):
        nonlocal ok
        good = got == want
        ok = ok and good
        print("  %-44s %s" % (name, "ok" if good else "FAIL\n      got  %r\n      want %r"
                              % (got, want)))

    # AES-128 against the FIPS-197 worked example
    chk("AES-128 (FIPS-197 vector)",
        aes128_encrypt_block(bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
                             bytes.fromhex("00112233445566778899aabbccddeeff")).hex(),
        "69c4e0d86a7b0430d8cdb78070b4c55a")
    # CRC-16/CCITT-FALSE against the standard check value
    chk("CRC-16/CCITT-FALSE(\"123456789\")", "%04X" % crc16_ccitt(b"123456789"), "29B1")
    # GF(256): 3 is the generator, and the tables must round-trip
    chk("GF(256) generator is 3", GF_EXP[1], 3)
    chk("GF(256) 0x57*0x83 = 0xC1 (AES poly)", gf_mul(0x57, 0x83), 0xC1)
    chk("GF(256) log/exp round-trip", all(GF_EXP[GF_LOG[x]] == x for x in range(1, 256)), True)
    # bech32m against the BIP350 vector
    chk("bech32m (BIP350 vector)",
        _bech32m(bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb"
                               "2dce28d959f2815b16f81798")),
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
    # The bc1q address of a Sol: RIPEMD-160 against the vectors of its authors; HASH160 and bech32
    # against the P2WPKH of BIP173; the WIF of the key 1; wpkh() of BIP382, whose key has an odd Y,
    # so its bc1q is the one of 03 || x; and the descriptor checksum against the vector of BIP380
    for m, want in ((b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
                    (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
                    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                     "12a053384a9c0c88e405a06c27dcf49ada62eb2b")):
        chk("RIPEMD-160, %d bytes (its authors' vector)" % len(m), ripemd160(m).hex(), want)
    one = (1).to_bytes(32, "big")
    chk("P2WPKH, bc1q (BIP173 vector)", p2wpkh_address(one),
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    chk("P2WPKH, testnet (BIP173 vector)", p2wpkh_address(one, "tb"),
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
    chk("WIF of the key 1, compressed", wif(one), "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")
    chk("WIF of the key 1, testnet", wif(one, "tb"), "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA")
    k = bytes.fromhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    chk("wpkh() of an odd-Y key (BIP382): its WIF", wif(k),
        "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1")
    chk("wpkh() of an odd-Y key (BIP382): its bc1q", p2wpkh_address(k),
        _segwit(0, bytes.fromhex("9a1c78a507689f6f54b847ad1cef1e614ee23f1e")))
    chk("descriptor checksum (BIP380 vector)", descriptor_checksum("raw(deadbeef)"),
        "raw(deadbeef)#89f8spxm")
    # Lagrange: split a known secret 2-of-3 with fixed coefficients and put it back
    secret = bytes(range(LEN_BLOCK))
    coef = bytes((i * 7 + 11) & 0xFF for i in range(LEN_BLOCK))
    ev = {}
    for x in (1, 2, 3):
        ev[x] = bytes(secret[k] ^ gf_mul(coef[k], x) for k in range(LEN_BLOCK))
    for pair in ((1, 2), (1, 3), (2, 3)):
        chk("Lagrange from shares %s" % (pair,),
            lagrange_at_zero([(x, ev[x]) for x in pair]), secret)

    def refused(f, arg):
        try:
            f(arg)
            return False
        except Problem:
            return True

    # The Shamir fragments password: A-Z in upper case and single spaces, 24 to 64 characters
    good = "XAKAMOTO DEMO COIN DO NOT FUND"
    chk("password rule: the demo password", refused(check_password, good), False)
    for what, pw in (("lower case", good.lower()),
                     ("a digit", good[:-1] + "1"),
                     ("an accent", good[:-1] + "É"),
                     ("two spaces in a row", good.replace(" ", "  ", 1)),
                     ("a leading space", " " + good),
                     ("a trailing space", good + " "),
                     ("23 characters", "ABCD EFGH IJKL MNOP QRS"),
                     ("65 characters", "ABCD " * 12 + "ABCDE")):
        chk("password rule refuses %s" % what, refused(check_password, pw), True)
    import unicodedata
    chk("NFC changes nothing the rule allows",
        all(unicodedata.normalize("NFC", c) == c for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ "), True)
    # The address: a Taproot address, bech32m, on any network - and nothing else
    for what, addr, want in (
            ("Taproot, mainnet (BIP350)",
             "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", False),
            ("Taproot, testnet (BIP350)",
             "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", False),
            ("Taproot, in upper case", "BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0",
             False),
            ("SegWit v0 refused (BIP173)", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", True),
            ("40-byte v1 refused (BIP350)", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5"
                                            "r3zarvary0c5xw7kt5nd6y", True),
            ("one wrong character refused",
             "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj2", True)):
        chk("address: %s" % what, refused(canonical_address, addr), want)
    # BIP32 and BIP86 against the vectors of BIP86 itself: the account m/86'/0'/0' of its test
    # mnemonic, serialised with the parent fingerprint the vector carries, and its first address -
    # the one the sheets of an HD account print
    k = bytes.fromhex("9043214d33a3c162a9a825d26b2a1c381455a72306ed17857f55ea65b7dd20da")
    c = bytes.fromhex("c61a8f27e98182314d2444da3e600eb5836ec8ad183c86c311f95df8082b18aa")
    fp = bytes.fromhex("035270da")
    chk("BIP32 xprv of the BIP86 account", extended_key(k, c, True, parent=fp),
        "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9y"
        "RqyaZVz6TYYhX98VjsUk")
    chk("BIP32 xpub of the BIP86 account", extended_key(k, c, False, parent=fp),
        "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49"
        "yfdDEHGCtMMj92pReUsQ")
    chk("BIP86 first receive address (0/0)", first_receive_address(k, c),
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
    # The two demonstration sets, produced by a real card, open to what that card declared: the
    # single-address one (version 1) to its published key, and the HD one (version 2) to the
    # account the card gave by VER_XPRV and GET_XPUB, and to its first address. Two shares of each,
    # the first and the third, so an x other than 1 and 2 goes through the interpolation.

    def opens(texts, stretched_hex):
        shares = [parse_share(t) for t in texts]
        check_set(shares)
        return shares[0]["ver"], recover(shares, bytes.fromhex(stretched_hex), verbose=False)

    ver, (d, flags, third) = opens(("010203BC7E71DC01F33CCC2F3B4BC5E44A10710EC0E5E6726656851D0A5CCCB9504EDEC32D985600C2177739D5FFA672630EC1CDA02DD6"
                                    "8D9D393A5C7C6E0F2E5E8EB674DDA4E020B5E86D91698C9F22FC1F47C6D8F8F3873E4102370E207BF147CC81C0C2E701052910030490BD",
                                    "010203BC7E71DC03DD40FF015F5101F1E7AFFEB136F76A212C52E0D7C7EA173BBDF74C227691B61E3821D593EF9670A0AE294536E3797C"
                                    "FDC970C2E936F6C19BAAA2DAF8D15ADDBD252521239270D36EE4AB29C611715E8CEDFB1F17B3B933BAEA4A9792F5D35D6104100304E7E0"),
                                   "D02F8E0E819B7E07B9E4BA4B4F1F6EEDE18AF8BB54EF14FD98825BB0DE580DE2")
    chk("demo set, version 1: its published key", (ver, d.hex().upper()),
        (1, "A99F6E042A20E16A0F9478158F497B1258D09E741D1CA899A4C2A148716AF3D4"))
    ver, (d, flags, third) = opens(("02020322969ABB01FB024E5BEBDA1901FC193787565F1E7B2045B2FF3A3622FBBA8CCBD64FA9AAA26F2B57B6931C8BD2E929C10E3FBC29"
                                    "265FB187639EEE61544D9333046D54769573337499E9A7F243CF96B37D2D67E676771E630E30CCE75EA0A51A717647371951100304E2D5",
                                    "02020322969ABB032F5D7878BB2BD9592C9687AB7254CD9419F1BAA317BCE87575C799F01C7528461D3B5E56AFEB560F6ECA5BC7BCAAAF"
                                    "F01F639761CEA32D9E98E056692A7557E9401A18FB4C24F686132D2F99C5FB5DE97EB91AF218AC3F53C54188E21CD4A6F7B9100304605E"),
                                   "BDC39B11EA0013447F075FA4E9712B44A62B07188E9583CE45CC51EFAF011185")
    chk("demo set, version 2: the card's account", (ver, flags, extended_key(d, third, False)),
        (2, 0x0A, "xpub6BemYiVNp19a1EoazPKHHRLdfJ3gbmAQ9cLezbVt35xYpy7qAqif"
                  "LaGgEbagkHVkwXriDTSRZBwpSTyCeojFCg29kfG9zB338jQBTXZFyiG"))
    chk("demo set, version 2: its first address", first_receive_address(d, third),
        "bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6")
    # The reserved field of version 1, not zero (tests/vectors-reserved.json): the account comes out all
    # the same, with its two addresses, and main() adds RESERVED_NOTICE.
    ver, (d, flags, tail) = opens(("010203305EEC1F014C2255F7C532A5E81102A38BDA792CC97C54F58BFED5E87113AA68B5836940AD834D3FD8C5696123E26B2F59CD7BE6"
                                   "534679CBD7436901088EE6D6D4927DE8DE66B321F30D8950C9EA4A391D9094DA187A604F1CB77928DC08C0B7D3F5CCAEB3E91003049082",
                                   "010203305EEC1F03906EB438BC0BDBC818AD5AEB476A9964B52D8C3F79DB53C9D36B9C75714AD9310E04DCF1F0228A7C0D19BA79352C7A"
                                   "1C6219787AFA33420EC01D3B3601E861F91420D4A65CF04213EDB2E66388EBD289496AA3C9767AD9F57E164B6B8CE7DBDADE100304A66D"),
                                  "44F3FEAFF6A2D8FF4CE6A8D2E558EE336D4BFFDE23A8C1BEA6FEA1BBFB07321F")
    chk("the reserved field not zero: the account all the same", (ver, taproot_address(d)[0], sol_segwit(d)[0][0]),
        (1, "bc1pvfklek3thlzr06825fwevg75t98est82whuskxauw36yduws00jqdepx80",
         "bc1q4qt6evjla4k0py9e67n0l8g9cpxxndvn3596k0"))
    chk("the reserved field not zero: it is seen", tail.hex(), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    # The bc1q addresses of a Sol (decided 2026-12-10), from the vectors of the sheets made from a
    # WIF, sol-wif-2of3, whose key has an odd Y: first the bc1q of n - d, the one a XAKA shows, then
    # the one of d as it is. hashlib and the page gave the same two. The demo card's key, even, has one.
    sw = sol_segwit(bytes.fromhex("fb1a24e977c82202fccbace48af083910fe3082066493f3208f2afa925c9ee33"))
    chk("a Sol with odd Y: the bc1q a XAKA shows", sw[0],
        ("bc1q82f2snvkty9rr30xsezzy2vr4av4cy3gpvxwnm",
         "wpkh(KwPEPiq33wb37sWfhh5b1Kfp1H9afuj6XNLddEexFxsPPSnPsvmF)#w9lx5jhw"))
    chk("a Sol with odd Y: the bc1q of d as it is", sw[1:],
        [("bc1q7cjcjvcnrp046ndckkfc76ge2yh9u32mp4hg4u",
          "wpkh(L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6q)#9ld2x8p7")])
    chk("a Sol with even Y has one bc1q", len(sol_segwit(bytes.fromhex(
        "A99F6E042A20E16A0F9478158F497B1258D09E741D1CA899A4C2A148716AF3D4"))), 1)
    # The key of a Sol, in WIF and in tr(WIF), never in hex. The checksums,
    # from BIP380's reference as Bitcoin Core's test framework writes it, not from this code; the
    # same algorithm gives FORMAT.md's wpkh() of the demo card's key, #9mkd35cz.
    for hexkey, want in (
            ("A99F6E042A20E16A0F9478158F497B1258D09E741D1CA899A4C2A148716AF3D4",
             "tr(L2uSCtcZHyFhT36sgXnHLDy9oayy8FwehUfpvUFoydYXyh5ic2ib)#s04c53q8"),
            ("FB1A24E977C82202FCCBACE48AF083910FE3082066493F3208F2AFA925C9EE33",
             "tr(L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6q)#nhzcge9r")):
        chk("a Sol's tr(WIF), %s..." % hexkey[:8], descriptor_checksum(
            "tr(%s)" % wif(bytes.fromhex(hexkey))), want)
    # The printed sheet (FORMAT.md, "The printed sheet"): the check character of its example;
    # the QR code of its example, which is the first share of the HD demo set and carries its
    # address; the 22 lines of that share read back, with and without their numbers; and what has
    # to be refused - one character changed, two neighbours swapped, the last one with the check
    # character, a line out of place, a line missing, and a QR code whose version is not its share's.
    chk("check character: FORMAT.md's example", line_check(1, "AIBAGIUW"), "M")
    hd1 = bytes.fromhex(
        "02020322969ABB01FB024E5BEBDA1901FC193787565F1E7B2045B2FF3A3622FBBA8CCBD64FA9AAA26F2B57B693"
        "1C8BD2E929C10E3FBC29265FB187639EEE61544D9333046D54769573337499E9A7F243CF96B37D2D67E676771E"
        "630E30CCE75EA0A51A717647371951100304E2D5")
    hd_address = "bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6"
    qr = ("XAKA-SHAMIR:2:BC1P9C4JA6TY69Z9CAJ5J9VY4GX7ERY8R7M68L82J7YTD2KDVCZ6FM3Q0L45U6:"
          "AIBAGIUWTK5QD6YCJZN6XWQZAH6BSN4HKZPR46ZAIWZP6ORWEL53VDGL2ZH2TKVCN4VVPNUTDSF5F2JJYEHD7P"
          "BJEZP3DB3DT3XGCVCNSMZQI3KUO2KXGM3UTHU2P4SDZ6LLG7JNM7THM5Y6MMHDBTHHL2QKKGTROZDTOGKRCABQJYWV")
    got = read_shares([qr])
    chk("FORMAT.md's QR code: the HD demo share 1", parse_share(got[0][0])["raw"], hd1)
    chk("FORMAT.md's QR code: its address", got[0][1], hd_address)
    lines = printed_lines(hd1)
    chk("a sheet's first line, as printed", lines[0], "AIBAGIUW M")
    chk("the 22 lines of a sheet, read back", [parse_share(t)["raw"] for t, _ in
                                               read_shares(lines)], [hd1])
    chk("the same, with their numbers in front", [parse_share(t)["raw"] for t, _ in read_shares(
        ["%2d  %s" % (i + 1, l) for i, l in enumerate(lines)])], [hd1])

    def refused(these):
        try:
            read_shares(these)
        except Problem:
            return True
        return False

    def changed(i, new):
        out = list(lines)
        out[i] = new
        return out
    line = lines[5]
    j = next(k for k in range(7) if line[k] != line[k + 1])
    other = B32_ALPHABET[(B32_ALPHABET.index(line[0]) + 1) % 32]
    chk("refused: one character changed", refused(changed(5, other + line[1:])), True)
    chk("refused: two neighbours swapped", refused(changed(
        5, line[:j] + line[j + 1] + line[j] + line[j + 2:])), True)
    last = lines[9]
    if last[7] != last[9]:
        chk("refused: last one and check one swapped", refused(changed(
            9, last[:7] + last[9] + " " + last[7])), True)
    chk("refused: a line out of place", refused(lines[:3] + [lines[4], lines[3]] + lines[5:]), True)
    chk("refused: a line missing", refused(lines[:7] + lines[8:]), True)
    chk("refused: a line with a 0 in it", refused(changed(5, "0" + line[1:])), True)
    chk("refused: a QR version that is not its share's",
        refused([qr.replace("XAKA-SHAMIR:2:", "XAKA-SHAMIR:1:")]), True)
    print()
    print("  %s" % ("Every check passed." if ok else "SOMETHING FAILED - do not use this build."))
    return 0 if ok else 1


# --------------------------------------------------------------------------------------- main

def ask_password():
    """Ask without echoing, so the password reaches neither the screen nor the shell's history.

    Typed on the command line instead, it would be written to disk by the shell - PowerShell and
    bash both keep a history file - and be visible to anything listing processes while this runs.
    """
    import getpass
    try:
        return getpass.getpass("  Shamir fragments password (it will not be shown): ")
    except (EOFError, KeyboardInterrupt):
        raise Problem("no password was typed.")


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--share", action="append", default=[], metavar="SHARE",
                    help="one share: its 176 characters, its hex, or the text of its sheet's QR "
                         "code; repeat for each")
    ap.add_argument("--shares-file", metavar="FILE",
                    help="a file with the shares: each sheet's 22 lines as printed, the text of "
                         "its QR code, or the share itself, wrapped or not (blank lines and # "
                         "comments ignored)")
    ap.add_argument("--password", metavar="TEXT",
                    help="the Shamir fragments password, as text (needs argon2-cffi). Better "
                         "left out: then the tool asks for it without showing it, and it stays "
                         "out of your shell's history")
    ap.add_argument("--password-hex", metavar="HEX",
                    help="the password already stretched: 32 bytes in hex. Needs no package and "
                         "no address")
    ap.add_argument("--address", metavar="BC1P",
                    help="the wallet's Taproot address, exactly as printed on the fragment "
                         "sheets. REQUIRED unless --password-hex, or the shares come with their "
                         "QR codes, which carry it: it is the Argon2id salt and it is not in the "
                         "shares")
    ap.add_argument("--selftest", action="store_true", help="check this build against known vectors")
    a = ap.parse_args()

    if a.selftest:
        return selftest()

    try:
        # Each --share is one share: the share itself, or the text of a sheet's QR code.
        read = [r for t in a.share for r in read_shares([t])]
        if a.shares_file:
            # Read it here, inside the handler: a mistyped filename is the commonest slip of all,
            # and a raw Python traceback at that moment reads like a broken tool.
            try:
                with open(a.shares_file, encoding="utf-8") as f:
                    lineas = f.read().splitlines()
            except IOError as e:
                raise Problem(
                    "cannot read the shares file %r: %s.\n"
                    "      Check the name and that you are in the right folder. On Windows, "
                    "`dir` lists the files here; elsewhere, `ls`."
                    % (a.shares_file, e.strerror or e))
            if not any(l.strip() and not l.lstrip().startswith("#") for l in lineas):
                raise Problem("the shares file %r has no shares in it - only blank lines and "
                              "comments." % a.shares_file)
            read += read_shares(lineas)
        if not read:
            ap.print_help()
            return 1

        shares = [parse_share(t, "share %d: " % (i + 1)) for i, (t, _) in enumerate(read)]
        check_set(shares)
        # The address is checked BEFORE the password is asked for: a mistyped address should not
        # cost anybody the typing of a long password they cannot see. A sheet's QR code carries
        # it too, and then it has to be the same on every sheet, and the one given, if one was.
        given = canonical_address(a.address) if a.address else None
        given = address_of_the_qr_codes(read, given)
        source = "the one you gave" if a.address else "the one on the QR codes"
        print()
        print("  %d shares read, all CRCs good." % len(shares))
        if a.password_hex is not None:
            try:
                stretched = bytes.fromhex(a.password_hex.strip().replace(" ", ""))
            except ValueError:
                stretched = b""
            if len(stretched) != 32:
                raise Problem("--password-hex must be 32 bytes, written as 64 hex characters.")
        else:
            if given is None:
                raise Problem(
                    "the Shamir fragments password needs --address too. The Argon2id salt is the\n"
                    "      wallet's Taproot address as printed on the fragment sheets, and it is NOT "
                    "inside the\n      shares: without it the password stretches to the wrong 32 "
                    "bytes and nothing recovers.\n      It is a third input, by design. The text of "
                    "a sheet's QR code carries it, so with\n      the QR codes it need not be typed.")
            password = a.password if a.password is not None else ask_password()
            check_password(password)
            letters, groups = password_counts(password)
            print("  password: %d letters in %d groups - compare with the count on its sheet."
                  % (letters, groups))
            print("  stretching it with Argon2id, which takes a few seconds...")
            stretched = stretch(password, shares[0]["argon"], given)
        d, flags, tail = recover(shares, stretched)
        hrp = address_network(given) if given else "bc"
        # THE VERSION ON THE PAPER HAS TO AGREE WITH THE FLAGS IN THE BLOCK. The header is covered by
        # the CRC only, which authenticates nothing; the flags are inside the MAC. A sheet that
        # disagrees is refused, as the card refuses to restore it, rather than read the wrong way.
        hd = shares[0]["ver"] == SH_VERSION_HD
        if hd and flags != HD_FLAGS:
            raise Problem(
                "the shares say version 2 - the account of an HD wallet - but the block they open\n"
                "      carries flags 0x%02X, and an HD account carries 0x0A. The header of these "
                "sheets does\n      not match what is inside them. Do not trust this set." % flags)
        if not hd and flags & FLAG_HD:
            raise Problem(
                "the shares say version 1 - a single-address wallet - but the block they open is the\n"
                "      account of an HD wallet (flags 0x%02X). Read as version 1 it would hand you the\n"
                "      account key as if it were the key of one address. A XAKA card refuses to\n"
                "      restore this set too. Do not trust it." % flags)
        if hd:
            addr = first_receive_address(d, tail, hrp)
        else:
            addr, xp = taproot_address(d, hrp)
        if given is None:
            note = ""
        elif addr == given:
            note = "   <- matches %s" % source
        else:
            note = ("\n                    NOT %s. The shares opened, but this key's address\n"
                    "                    is a different one: check both before trusting either."
                    % source.replace("the one", "the address"))
        print()
        print("  " + "=" * 68)
        if hd:
            xprv = extended_key(d, tail, True, hrp)
            print("  RECOVERED  -  the account of an HD wallet, m/86'/0'/0'")
            print("  " + "=" * 68)
            print("    first address   %s%s" % (addr, note))
            print("    account xpub    %s" % extended_key(d, tail, False, hrp))
            print("    wallet flags    0x%02X  (HD, BIP86-locked)" % flags)
            print()
            print("    ACCOUNT XPRV    %s" % xprv)
            print()
            print("    descriptor      tr(%s/<0;1>/*)" % xprv)
            print("    or one chain    tr(%s/0/*)   receive" % xprv)
            print("    at a time       tr(%s/1/*)   change" % xprv)
            print()
            print("  The first address is m/86'/0'/0'/0/0, the one the sheets print. Check it against")
            print("  a block explorer BEFORE trusting this account: if it is not the one you expected,")
            print("  stop - the shares or the password belong to another one.")
            print("  Import BOTH chains: with /0/* alone a wallet does not see the change, which goes")
            print("  to /1/*. The parent fingerprint in these keys is 00000000: the card keeps no")
            print("  master key, and BIP32 treats that field as informative. Bitcoin Core wants a")
            print("  checksum after each descriptor: its getdescriptorinfo gives it.")
        else:
            sw = sol_segwit(d, hrp)
            print("  RECOVERED")
            print("  " + "=" * 68)
            print("    BIP86 address   %s%s" % (addr, note))
            print("    bc1q address    %s" % sw[0][0])
            if len(sw) > 1:
                print("    bc1q, as it is  %s" % sw[1][0])
            print("    public key      %s" % xp.hex().upper())
            print("    wallet flags    0x%02X%s" % (flags, "  (BIP86-locked)" if flags & 0x02 else ""))
            print()
            # IN WIF, NEVER IN HEX. Electrum takes a key in hex for an old
            # Electrum seed, and Bitcoin Core, inside tr(), for a public key: each makes another
            # wallet, empty, and says nothing. The WIF is the one of d as the sheets hold it, as the
            # page gives it: its BIP86 address is the same as that of n - d.
            w = wif(d, hrp)
            print("    PRIVATE KEY     %s   (WIF)" % w)
            print()
            print("    BIP86 descriptor %s" % descriptor_checksum("tr(%s)" % w))
            print("    bc1q descriptor  %s" % sw[0][1])
            if len(sw) > 1:
                print("    as it is         %s" % sw[1][1])
            print()
            print("  Check the addresses against a block explorer BEFORE trusting this key. If they are")
            print("  not the coin you expected, stop: the shares or the password belong to another one.")
            print("  The key is in WIF, the form wallets take; each descriptor carries it, and Bitcoin")
            print("  Core imports them as they are. The bc1q address is this same key in SegWit")
            print("  (P2WPKH): the one the XAKA app shows for a Sol without the BIP86 lock.")
            if len(sw) > 1:
                print("  This key has an odd Y, so it has two bc1q addresses. A XAKA keeps it as n - d,")
                print("  which has the same BIP86 address and the first bc1q. The second is the one the")
                print("  wallet this key came from showed; a XAKA does not see it.")
            if any(tail):
                print()
                print("  " + RESERVED_NOTICE)
        print()
        print("  " + "-" * 68)
        print("  XAKA Shamir Shares Recovery Tool  -  by XAKAMOTO(TM), 2026")
        print("  https://xakamoto.com   -   Apache-2.0, free to use, fork and mirror.")
        print("  " + "-" * 68)
        print()
        return 0
    except Problem as e:
        print()
        print("  [X] %s" % e)
        print()
        return 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
