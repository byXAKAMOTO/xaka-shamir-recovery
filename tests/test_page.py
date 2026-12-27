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
"""The tests of xaka-recovery.html, in the browsers it is tested on: Edge and Brave.

    python tests/test_page.py            every test, in both browsers
    python tests/test_page.py --quick    without the end-to-end screens and the timings

Needs Python 3.8+ with Playwright (pip install playwright; the browsers are the ones installed on the
machine, not Playwright's own). The paths of the two browsers are the usual ones on Windows; set
XAKA_EDGE and XAKA_BRAVE to point elsewhere.

WHAT IS COMPARED WITH WHAT. From the 110 bytes of each sheet onwards, the page must give exactly what
recover.py gives - it is imported from the root of this repository and is the reference. What recover.py
does not do is checked against something independent of the page:
  * the printed lines and the QR, against the text of FORMAT.md («The printed sheet»), implemented
    again here, and against its two examples;
  * the descriptor checksum, against the reference code of BIP380 itself, and against what the
    XAKA SDK writes for the account of the BIP86 test vectors;
  * the WIF, against the vector of the XAKA SDK and the usual testnet one;
  * Argon2id, against RFC 9106 and the two stretched passwords of FORMAT.md, made by argon2-cffi (the
    reference implementation in C).

THE OTHER WAY, the sheets the page makes from a seed phrase, an xprv or a WIF: against the reference
vectors (tests/vectors-ida.json), byte for byte with every value in between, and recover.py opens every group of
them. What it needs besides: RIPEMD-160 against the vectors of its authors and Python's hashlib; the bc1q
against the reference encoder of BIP173; BIP39 against a version written here from BIP39 itself, with the
seed from Python's PBKDF2; BIP32 against its test vector 1 and the account of BIP86. On the screens, each sheet goes
to a capture instead of the printer, is laid out as the printer gets it, a PDF of A4 pages, and is read back: its
QR by jsQR, its 22 lines, recover.py opening the sheets, and this same page, from photos of the QR codes it printed.

THE LOOK. The page has the look of xakamoto.com, and the tests measure, on each screen as the browser draws it,
that it reads well: the font is the Lexend inside the page, every text has the contrast WCAG 2 asks for, none is
under 16 px, no button is gold and nothing is wider than the window, also on a small laptop (1024 x 600). And
«Sol» and «Luna» are never drawn in capitals, where they would read SOL and LUNA, like Solana or Terra.

THE BROWSERS. Each one starts without a window, in a new empty profile, signed in to no account and syncing
nothing: a new Edge profile signs in by itself with the Microsoft account of Windows, also without a window, unless
its feature msImplicitSignin is off. The tests check it on each browser, and that none is left running at the end.
"""
import base64
import collections
import hashlib
import hmac
import importlib.util
import itertools
import json
import os
import pathlib
import random
import re
import struct
import subprocess
import sys
import tempfile
import time
import unicodedata
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import recover  # noqa: E402  - the reference

PAGE = (ROOT / "xaka-recovery.html").as_uri()
# The fixed texts of both ways: the first thing that is needed, and the note at the end.
COMPUTER = {"es": "Un ordenador de confianza, sin programas que no conozca. Abra esta página, desconecte internet y no lo vuelva a conectar hasta cerrar la pestaña.",
            "en": "A computer you trust, with no programs you do not know. Open this page, disconnect from the internet, and do not reconnect until you have closed the tab."}
APP_NOTE = {"es": "Con «Restaurar backup Shamir», en las versiones de la app XAKA Tap que lo incluyan, puede llevar a un XAKA la cuenta de sus hojas. Esta página reconstruye la cuenta desde ellas sin necesidad de la app.",
            "en": "With “Restore a Shamir backup”, in the versions of the XAKA Tap app that include it, you can take the account on your sheets to a XAKA. This page rebuilds the account from them without the app."}
MONTHS = "January|February|March|April|May|June|July|August|September|October|November|December"
BROWSERS = {
    "Edge": os.environ.get("XAKA_EDGE", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    "Brave": os.environ.get("XAKA_BRAVE", r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
}
QUICK = "--quick" in sys.argv

# The features Playwright turns off itself (playwright-core 1.64, chromiumSwitches.ts). A second --disable-features
# replaces its own instead of adding to it (the browser applies only the last one), so the one the tests pass carries
# them too, and msImplicitSignin; browser_settings() checks that none is left out, should Playwright add one.
PLAYWRIGHT_DISABLED = ("AvoidUnnecessaryBeforeUnloadCheckSync,DestroyProfileOnBrowserClose,DialMediaRouteProvider,"
                       "GlobalMediaControls,HttpsUpgrades,LensOverlay,MediaRouter,PaintHolding,ThirdPartyStoragePartitioning,"
                       "BlockOriginHeaderModificationOnRedirect,AvoidCorsURLLoaderRestartOnRedirect,Translate,AutoDeElevate,"
                       "OptimizationHints,NetworkTimeServiceQuerying,AimEnabled,msForceBrowserSignIn,"
                       "msEdgeUpdateLaunchServicesPreferredVersion")
NO_ACCOUNT = ["--no-first-run", "--disable-sync", "--disable-features=%s,msImplicitSignin" % PLAYWRIGHT_DISABLED]
PROFILE_MARK = "playwright_chromiumdev_profile-"   # the temporary profile Playwright makes for each browser


def launch(pw, exe, *args):
    """A browser of the tests: no window, a new empty profile, no account (see THE BROWSERS above)."""
    return pw.chromium.launch(executable_path=exe, headless=True, args=NO_ACCOUNT + list(args))

# ------------------------------------------------------------------------------------------- vectors
V1_ADDRESS = "bc1pt6y43qal0505j05zt4s5c77jstyxmx6sarnquhhg3d9gl559r6yszlvs34"
V1_STRETCHED = "D02F8E0E819B7E07B9E4BA4B4F1F6EEDE18AF8BB54EF14FD98825BB0DE580DE2"
V1_PASSWORD = "xakamoto demo coin do not fund"            # before the rule: the page must refuse it
V2_ADDRESS = "bc1p9c4ja6ty69z9caj5j9vy4gx7ery8r7m68l82j7ytd2kdvcz6fm3q0l45u6"
V2_STRETCHED = "BDC39B11EA0013447F075FA4E9712B44A62B07188E9583CE45CC51EFAF011185"
V2_PASSWORD = "XAKAMOTO DEMO HD ACCOUNT DO NOT FUND"
# The two examples of the proposal (FORMAT.md, «The printed sheet»): fragment 1 of the HD demo set.
EXAMPLE_LINE_1 = "AIBAGIUW M"
EXAMPLE_QR = ("XAKA-SHAMIR:2:BC1P9C4JA6TY69Z9CAJ5J9VY4GX7ERY8R7M68L82J7YTD2KDVCZ6FM3Q0L45U6:"
              "AIBAGIUWTK5QD6YCJZN6XWQZAH6BSN4HKZPR46ZAIWZP6ORWEL53VDGL2ZH2TKVCN4VVPNUTDSF5F2JJYEHD7PBJEZ"
              "P3DB3DT3XGCVCNSMZQI3KUO2KXGM3UTHU2P4SDZ6LLG7JNM7THM5Y6MMHDBTHHL2QKKGTROZDTOGKRCABQJYWV")
# The account m/86'/0'/0' of the BIP86 test vectors, and what the XAKA SDK writes for it with parent
# fingerprint 00000000.
BIP86_K = "9043214d33a3c162a9a825d26b2a1c381455a72306ed17857f55ea65b7dd20da"
BIP86_C = "c61a8f27e98182314d2444da3e600eb5836ec8ad183c86c311f95df8082b18aa"
SDK_XPRV = "xprv9xfR9CxUydbGocvkWwWAB5p1zMA2ko7WVxEdsTPCFDgMkdaVzQVbUufscqojrdxChREF7NYFnTLtwBkrCfBi7NA39ww5RdqPcGcXP6KSP8k"
SDK_RESTORE = "tr(%s/<0;1>/*)#yd3pjh4r" % SDK_XPRV
SDK_RESTORE_0 = "tr(%s/0/*)#g43flkqk" % SDK_XPRV
SDK_RESTORE_1 = "tr(%s/1/*)#ep5gzrsw" % SDK_XPRV
# WIF of the private key 1: mainnet and testnet.
WIF_ONE_MAINNET = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
WIF_ONE_TESTNET = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"


# --------------------------------------------------------------- independent re-implementations
def line_check(line_number, eight):
    """FORMAT.md: c = L xor a^8 v1 xor ... xor a v8 in GF(2^5) with x^5 + x^2 + 1, a = 2."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    def mul(a, b):
        r = 0
        for i in range(5):
            if (b >> i) & 1:
                r ^= a << i
        for i in range(9, 4, -1):
            if (r >> i) & 1:
                r ^= 0b100101 << (i - 5)
        return r

    def power(n):
        r = 1
        for _ in range(n):
            r = mul(r, 2)
        return r
    c = line_number
    for i, ch in enumerate(eight, 1):
        c ^= mul(power(9 - i), alphabet.index(ch))
    return alphabet[c]


def printed_lines(raw):
    b32 = base64.b32encode(raw).decode()
    return ["%s %s" % (b32[i:i + 8], line_check(i // 8 + 1, b32[i:i + 8])) for i in range(0, 176, 8)]


def qr_text(raw, address):
    return "XAKA-SHAMIR:%d:%s:%s" % (raw[0], address.upper(), base64.b32encode(raw).decode())


# BIP380, its reference code: the descriptor checksum.
INPUT_CHARSET = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATOR = [0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd]


def descsum_polymod(symbols):
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = (chk & 0x7ffffffff) << 5 ^ value
        for i in range(5):
            chk ^= GENERATOR[i] if ((top >> i) & 1) else 0
    return chk


def descsum_expand(s):
    groups, symbols = [], []
    for c in s:
        v = INPUT_CHARSET.find(c)
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    return symbols


def descsum_create(s):
    checksum = descsum_polymod(descsum_expand(s) + [0] * 8) ^ 1
    return s + "#" + "".join(CHECKSUM_CHARSET[(checksum >> (5 * (7 - i))) & 31] for i in range(8))


def wif(d, hrp="bc"):
    return recover._b58check(bytes([0x80 if hrp == "bc" else 0xEF]) + d + b"\x01")


# --------------------------------------------------------------------- shares made here, for errors
def with_crc(body108):
    return body108 + recover.crc16_ccitt(body108).to_bytes(2, "big")


def make_set(ver, d, flags, third, stretched, n, m, setid, argon=b"\x10\x03\x04", seed=1):
    """A set as a card would make it - only to make the page refuse things no real card prints."""
    rng = random.Random(seed)
    salt = bytes(rng.randrange(256) for _ in range(16))
    k_enc = hashlib.sha256(bytes([0x31]) + salt + stretched).digest()[:16]
    nonce = hashlib.sha256(bytes([0x33]) + salt + stretched).digest()[:16]
    k_mac = hashlib.sha256(bytes([0x32]) + salt + stretched).digest()
    ct = recover.aes_ctr(k_enc, nonce, d + bytes([flags]) + third)
    block = salt + ct + hmac.new(k_mac, salt + ct, hashlib.sha256).digest()[:16]
    coef = [[rng.randrange(256) for _ in range(n - 1)] for _ in range(97)]
    shares = []
    for x in range(1, m + 1):
        ev = []
        for k in range(97):
            y, xp = block[k], 1
            for a in coef[k]:
                xp = recover.gf_mul(xp, x)
                y ^= recover.gf_mul(a, xp)
            ev.append(y)
        shares.append(with_crc(bytes([ver, n, m]) + setid + bytes([x]) + bytes(ev) + argon))
    return shares


def shares_of(path):
    with open(path, encoding="utf-8") as f:
        lines = [l for l in f if l.strip() and not l.lstrip().startswith("#")]
    return [recover.parse_share(t)["raw"] for t in recover.join_wrapped(lines)]


V1 = shares_of(ROOT / "example" / "demo-shares.txt")
V2 = shares_of(ROOT / "example" / "demo-shares-hd.txt")


# ----------------------------------------------------------------------------------- the checks
class Report:
    def __init__(self):
        self.failed, self.count = [], 0

    def check(self, where, name, good, detail=""):
        self.count += 1
        if not good:
            self.failed.append("%s · %s %s" % (where, name, detail))
        print("  %-7s %-78s %s" % (where, name[:78], "ok" if good else "FAIL " + str(detail)[:300]))


R = Report()


def py_refuses(f, *args):
    try:
        f(*args)
        return False
    except recover.Problem:
        return True


def js(page, expression, arg=None):
    return page.evaluate(expression, arg)


JS_REFUSAL = """([fn, args]) => {
  try { const r = XakaCore[fn](...args); return { ok: true, value: r instanceof Uint8Array ? XakaCore.toHex(r) : r }; }
  catch (e) { return { ok: false, code: e.code || String(e) }; }
}"""


def js_call(page, fn, *args):
    return page.evaluate(JS_REFUSAL, [fn, list(args)])


def known_answers(page, where):
    """recover.py's own --selftest, run in the page, and the vectors of the standards and the SDK."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    r = js(page, """() => { const C = XakaCore;
      const out = {};
      out.aes = C.toHex(C.aes128EncryptBlock(C.fromHex('000102030405060708090a0b0c0d0e0f'), C.fromHex('00112233445566778899aabbccddeeff')));
      out.crc = C.crc16(new TextEncoder().encode('123456789'));
      out.gen = C.GF_EXP[1]; out.mul = C.gfMul(0x57, 0x83);
      out.roundtrip = [...Array(255).keys()].every((i) => C.GF_EXP[C.GF_LOG[i + 1]] === i + 1);
      out.bech = C.bech32m(C.fromHex('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'));
      const secret = Uint8Array.from([...Array(97).keys()]);
      const coef = Uint8Array.from([...Array(97).keys()].map((i) => (i * 7 + 11) & 0xFF));
      const ev = {}; for (const x of [1, 2, 3]) ev[x] = secret.map((s, k) => s ^ C.gfMul(coef[k], x));
      out.lagrange = [[1, 2], [1, 3], [2, 3]].map((p) => C.toHex(C.lagrangeAtZero(p.map((x) => ({ x, y: ev[x] })))) === C.toHex(secret));
      return out; }""")
    c("AES-128 (FIPS-197 vector)", r["aes"] == "69c4e0d86a7b0430d8cdb78070b4c55a", r["aes"])
    c("CRC-16/CCITT-FALSE(\"123456789\") = 29B1", r["crc"] == 0x29B1, r["crc"])
    c("GF(256): generator 3, 0x57*0x83 = 0xC1, log/exp", r["gen"] == 3 and r["mul"] == 0xC1 and r["roundtrip"])
    c("bech32m (BIP350 vector)", r["bech"] == "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", r["bech"])
    c("Lagrange from shares (1,2) (1,3) (2,3)", all(r["lagrange"]), r["lagrange"])
    k, cc, fp = bytes.fromhex(BIP86_K), bytes.fromhex(BIP86_C), bytes.fromhex("035270da")
    r = js(page, """([k, c]) => { const C = XakaCore, K = C.fromHex(k), CC = C.fromHex(c), fp = C.fromHex('035270da');
      return { xprv: C.extendedKey(K, CC, true, 'bc', fp), xpub: C.extendedKey(K, CC, false, 'bc', fp),
               first: C.firstReceiveAddress(K, CC), xprv0: C.extendedKey(K, CC, true),
               desc: C.withChecksum('tr(' + C.extendedKey(K, CC, true) + '/<0;1>/*)'),
               d0: C.withChecksum('tr(' + C.extendedKey(K, CC, true) + '/0/*)'),
               d1: C.withChecksum('tr(' + C.extendedKey(K, CC, true) + '/1/*)'),
               raw: C.withChecksum('raw(deadbeef)') }; }""", [BIP86_K, BIP86_C])
    c("BIP32 xprv of the BIP86 account (= recover.py)", r["xprv"] == recover.extended_key(k, cc, True, parent=fp))
    c("BIP32 xpub of the BIP86 account (= recover.py)", r["xpub"] == recover.extended_key(k, cc, False, parent=fp))
    c("BIP86 first receive address (= recover.py)", r["first"] == recover.first_receive_address(k, cc) == "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
    c("xprv with fingerprint 00000000 = the SDK's", r["xprv0"] == SDK_XPRV)
    c("restore descriptor <0;1> = the SDK's, char for char", r["desc"] == SDK_RESTORE, r["desc"])
    c("restore descriptors /0 and /1 = the SDK's", r["d0"] == SDK_RESTORE_0 and r["d1"] == SDK_RESTORE_1)
    c("descriptor checksum: BIP380 vector raw(deadbeef)#89f8spxm", r["raw"] == "raw(deadbeef)#89f8spxm")
    rng = random.Random(380)
    samples = ["".join(rng.choice(INPUT_CHARSET) for _ in range(rng.randrange(1, 140))) for _ in range(300)]
    got = js(page, "(xs) => xs.map((s) => XakaCore.withChecksum(s))", samples)
    c("descriptor checksum = BIP380 reference code, 300 random strings", got == [descsum_create(s) for s in samples])
    one = (1).to_bytes(32, "big")
    r = js(page, "() => [XakaCore.wif(XakaCore.fromHex('%s'), 'bc'), XakaCore.wif(XakaCore.fromHex('%s'), 'tb')]" % (one.hex(), one.hex()))
    c("WIF of the key 1, mainnet = the SDK's vector", r[0] == WIF_ONE_MAINNET, r[0])
    c("WIF of the key 1, testnet", r[1] == WIF_ONE_TESTNET, r[1])
    # Argon2id: RFC 9106, and the two passwords of FORMAT.md stretched by the page.
    r = js(page, """async () => { const C = XakaCore, n = noble;
      const rfc = C.toHex(n.argon2id(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2),
        { t: 3, m: 32, p: 4, dkLen: 32, key: new Uint8Array(8).fill(3), personalization: new Uint8Array(12).fill(4) }));
      const t0 = performance.now();
      const v2 = C.toHex(await C.stretch('%s', Uint8Array.of(16, 3, 4), '%s'));
      const ms = performance.now() - t0;
      const v1 = C.toHex(await n.argon2idAsync(new TextEncoder().encode('%s'), C.argonSalt('%s'), { t: 3, m: 65536, p: 4, dkLen: 32, maxmem: 65536 * 1024 }));
      let refused = null; try { await C.stretch('%s', Uint8Array.of(16, 3, 4), '%s'); } catch (e) { refused = e.code; }
      return { rfc, v2, v1, ms, refused }; }""" % (V2_PASSWORD, V2_ADDRESS, V1_PASSWORD, V1_ADDRESS, V1_PASSWORD, V1_ADDRESS))
    c("Argon2id: RFC 9106 section 5.3 vector", r["rfc"] == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    c("Argon2id: FORMAT.md v2 password stretched = argon2-cffi's", r["v2"].upper() == V2_STRETCHED, "%.0f ms" % r["ms"])
    c("Argon2id: FORMAT.md v1 password stretched = argon2-cffi's", r["v1"].upper() == V1_STRETCHED)
    c("the v1 demo password (before the rule) is refused, as recover.py does",
      r["refused"] == "pw_chars" and py_refuses(recover.check_password, V1_PASSWORD), r["refused"])
    return r["ms"]


def wordlists_in_page(page, where):
    """The six BIP39 word lists in the page are the official files of bitcoin/bips, byte for byte (their SHA-256, the
    ones tools/wordlists.py pins), whatever an editor may have done to the page."""
    spec = importlib.util.spec_from_file_location("wordlists", ROOT / "tools" / "wordlists.py")
    wordlists = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wordlists)
    got = js(page, """() => Object.fromEntries(Object.entries(BIP39_WORDLISTS).map(([name, text]) =>
        [name, Array.from(noble.sha256(noble.utf8ToBytes(text)), (b) => b.toString(16).padStart(2, '0')).join('')]))""")
    R.check(where, "the six BIP39 word lists in the page are the official files of bitcoin/bips (SHA-256)",
            got == wordlists.OFFICIAL_SHA256, {n: h[:12] for n, h in got.items()})


def parity_examples(page, where):
    """The two sets of example/: every ordered group of 2 and of 3, with the stretched password."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    for name, shares, stretched, address in (("v1 single", V1, V1_STRETCHED, V1_ADDRESS), ("v2 HD", V2, V2_STRETCHED, V2_ADDRESS)):
        groups = list(itertools.permutations(range(3), 2)) + list(itertools.permutations(range(3), 3))
        texts = [[shares[i].hex().upper() for i in g] for g in groups]
        got = js(page, """([texts, stretched, address]) => texts.map((ts) => { const C = XakaCore;
            const shares = ts.map((t) => C.parseShare(t));
            const o = C.recover(shares, C.fromHex(stretched));
            const all = C.recoverAll(shares, C.fromHex(stretched), C.canonicalAddress(address));
            return { d: C.toHex(o.d), flags: o.flags, tail: C.toHex(o.tail), all }; })""", [texts, stretched, address])
        same = True
        for g, ts, r in zip(groups, texts, got):
            ps = [recover.parse_share(t) for t in ts]
            d, flags, tail = recover.recover(ps, bytes.fromhex(stretched), verbose=False)
            a = r["all"]
            ok = (r["d"] == d.hex() and r["flags"] == flags and r["tail"] == tail.hex() and a["misfits"] == []
                  and a["used"] == [p["idx"] for p in ps[:ps[0]["n"]]])
            if ps[0]["ver"] == 2:
                xprv = recover.extended_key(d, tail, True)
                ok = ok and a["address"] == recover.first_receive_address(d, tail) == address
                ok = ok and a["xprv"] == xprv and a["xpub"] == recover.extended_key(d, tail, False)
                ok = ok and a["descriptor"] == descsum_create("tr(%s/<0;1>/*)" % xprv)
                ok = ok and a["receive"] == descsum_create("tr(%s/0/*)" % xprv) and a["change"] == descsum_create("tr(%s/1/*)" % xprv)
            else:
                addr, xp = recover.taproot_address(d)
                ok = ok and a["address"] == addr == address and a["publicKey"] == xp.hex().upper()
                ok = ok and a["wif"] == wif(d) and a["descriptor"] == descsum_create("tr(%s)" % wif(d))
            if not ok:
                same = False
                c("%s %s" % (name, [i + 1 for i in g]), False, r)
        c("%s: %d ordered groups give recover.py's key, flags, address and outputs" % (name, len(groups)), same)
    r = js(page, "([t]) => XakaCore.recoverAll([t[0], t[1]].map((x) => XakaCore.parseShare(x)), XakaCore.fromHex('%s'), '%s')" % (V2_STRETCHED, V2_ADDRESS),
           [[V2[0].hex(), V2[1].hex()]])
    c("v2 HD: the descriptors as the SDK writes them (tr(xprv/<0;1>/*)#…)", r["descriptor"].startswith("tr(xprv") and r["descriptor"][-9] == "#")


def parity_parsing(page, where):
    """parse_share, check_set, canonical_address and check_password refuse what recover.py refuses."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    s = V2[0]
    b32 = base64.b32encode(s).decode()
    texts = [s.hex(), s.hex().upper(), " ".join(s.hex()[i:i + 4] for i in range(0, 220, 4)), b32, b32.lower(),
             "-".join(b32[i:i + 8] for i in range(0, 176, 8)), s.hex()[:-2], s.hex() + "0", s.hex()[:-1] + "F",
             b32[:-1], b32 + "A", b32.replace("A", "0", 1), "", "ZZZZ", b32[:-8], s.hex().replace("0", "G", 1)]
    for ver, n, m, idx in ((3, 2, 3, 1), (2, 0, 3, 1), (2, 2, 8, 1), (2, 3, 2, 1), (2, 2, 3, 0), (2, 2, 3, 4)):
        texts.append(with_crc(bytes([ver, n, m]) + s[3:7] + bytes([idx]) + s[8:108]).hex())
    got = js(page, "(ts) => ts.map((t) => { try { return XakaCore.toHex(XakaCore.parseShare(t).raw); } catch (e) { return 'refused ' + e.code; } })", texts)
    agree = True
    for t, r in zip(texts, got):
        try:
            want = recover.parse_share(t)["raw"].hex()
        except recover.Problem:
            want = None
        if (want is None and not r.startswith("refused")) or (want is not None and r != want):
            agree = False
            c("parse_share %r" % t[:40], False, r)
    c("parse_share: %d forms and errors, the same as recover.py" % len(texts), agree)

    r = js(page, "(ts) => ts.map((t) => { try { return XakaCore.toHex(XakaCore.parseShare(t).raw); } catch (e) { return e.code; } })", [s.hex(), b32.lower()])
    c("parse_share: hex and lower-case Base32 give the same 110 bytes", r == [s.hex(), s.hex()], r)

    sets = {"v1 and v2 mixed": [V1[0], V2[1]], "a duplicate": [V2[0], V2[0]], "too few": [V2[0]],
            "two of v2": [V2[0], V2[2]],
            "different split": [V2[0], with_crc(bytes([2, 2, 4]) + V2[1][3:108])],
            "different Argon2": [V2[0], with_crc(V2[1][:105] + b"\x11\x03\x04")]}
    for name, ss in sets.items():
        r = js(page, "(ts) => { try { XakaCore.checkSet(ts.map((t) => XakaCore.parseShare(t))); return 'ok'; } catch (e) { return e.code; } }", [x.hex() for x in ss])
        p = py_refuses(recover.check_set, [recover.parse_share(x.hex()) for x in ss])
        c("check_set, %s: %s, as recover.py" % (name, r), (r != "ok") == p, r)

    addresses = ["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                 "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
                 "BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0",
                 "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                 "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
                 "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj2",
                 "Bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                 "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jjo",
                 "  " + V2_ADDRESS + "\t", V2_ADDRESS.upper(), "bc1p", "hello", "", "1qqqqqqqq", V1_ADDRESS]
    agree = True
    for a in addresses:
        r = js_call(page, "canonicalAddress", a)
        try:
            want = recover.canonical_address(a)
        except recover.Problem:
            want = None
        good = (not r["ok"]) if want is None else (r["ok"] and r["value"] == want)
        if not good:
            agree = False
            c("canonical_address %r" % a, False, r)
    c("canonical_address: %d addresses, the same as recover.py" % len(addresses), agree)

    good_pw = "XAKAMOTO DEMO COIN DO NOT FUND"
    passwords = [good_pw, good_pw.lower(), good_pw[:-1] + "1", good_pw[:-1] + "É", good_pw.replace(" ", "  ", 1),
                 " " + good_pw, good_pw + " ", "ABCD EFGH IJKL MNOP QRS", "ABCD " * 12 + "ABCDE",
                 "ABCD " * 12 + "ABCD", "", "     ", "ABCD\tEFGH IJKL MNOP QRSTU", V2_PASSWORD, "A" * 24, "A" * 64, "A" * 65]
    agree = True
    for pw in passwords:
        r = js_call(page, "checkPassword", pw)
        if r["ok"] == py_refuses(recover.check_password, pw):
            agree = False
            c("check_password %r" % pw, False, r)
    c("check_password: %d passwords, the same as recover.py" % len(passwords), agree)
    r = js(page, "() => [XakaCore.passwordCounts('%s'), XakaCore.passwordCounts('AB CD')]" % V2_PASSWORD)
    c("password counts (letters, groups) = recover.py's", r == [list(recover.password_counts(V2_PASSWORD)), list(recover.password_counts("AB CD"))], r)

    for argon, code in ((b"\x0f\x03\x04", "argon_below_floor"), (b"\x10\x02\x04", "argon_below_floor"),
                        (b"\x10\x03\x00", "argon_below_floor"), (b"\x1f\x03\x04", "argon_too_much")):
        r = js(page, "async ([a]) => { try { await XakaCore.stretch('%s', XakaCore.fromHex(a), '%s'); return 'ok'; } catch (e) { return e.code; } }" % (V2_PASSWORD, V2_ADDRESS), [argon.hex()])
        p = py_refuses(recover.stretch, V2_PASSWORD, argon, V2_ADDRESS)
        c("Argon2id [%d][%d][%d] refused (%s), as recover.py" % (argon[0], argon[1], argon[2], r), r == code and p, r)


def flags_and_groups(page, where):
    """The flags against the version, and the sheets that do not fit."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    stretched = bytes(range(32))
    d = (12345).to_bytes(32, "big")
    for ver, flags, code in ((1, 0x0A, "flags_hd_in_v1"), (2, 0x02, "flags_not_hd"), (1, 0x02, None), (2, 0x0A, None)):
        third = bytes(range(32, 64))
        ss = make_set(ver, d, flags, third, stretched, 2, 3, b"\x01\x02\x03\x04")
        address = recover.first_receive_address(d, third) if ver == 2 else recover.taproot_address(d)[0]
        r = js(page, "([ts, st, a]) => { try { return XakaCore.recoverAll(ts.map((t) => XakaCore.parseShare(t)), XakaCore.fromHex(st), a).kind; } catch (e) { return e.code; } }",
               [[x.hex() for x in ss[:2]], stretched.hex(), address])
        dd, ff, tt = recover.recover([recover.parse_share(x.hex()) for x in ss[:2]], stretched, verbose=False)
        py_refused = (ver == 2 and ff != 0x0A) or (ver == 1 and bool(ff & 0x08))
        c("version %d with flags 0x%02X: %s (recover.py %s)" % (ver, flags, r, "refuses" if py_refused else "opens"),
          (r == code) if code else (r in ("hd", "single") and not py_refused))
    st = bytes.fromhex(V2_STRETCHED)

    def damaged(raw, at, mask):
        """A sheet with one byte of its fragment changed and its CRC made good again: it reads, and it lies."""
        b = bytearray(raw)
        b[at] ^= mask
        return with_crc(bytes(b[:108]))
    for name, order, misfit in (("a bad sheet first", [damaged(V2[0], 50, 0x5A), V2[1], V2[2]], [1]),
                                ("a bad sheet last", [V2[0], V2[1], damaged(V2[2], 60, 0x01)], [3])):
        r = js(page, "([ts, st, a]) => { try { const o = XakaCore.recoverAll(ts.map((t) => XakaCore.parseShare(t)), XakaCore.fromHex(st), a); return { used: o.used, misfits: o.misfits, address: o.address }; } catch (e) { return e.code; } }",
               [[x.hex() for x in order], st.hex(), V2_ADDRESS])
        c("three sheets, %s: opens with a good group and names fragment %s" % (name, misfit),
          isinstance(r, dict) and r["misfits"] == misfit and r["address"] == V2_ADDRESS, r)
    r = js(page, "([ts]) => { try { XakaCore.recoverAll(ts.map((t) => XakaCore.parseShare(t)), new Uint8Array(32), '%s'); return 'opened'; } catch (e) { return e.code; } }" % V2_ADDRESS,
           [[x.hex() for x in V2]])
    c("three good sheets, a wrong password: mac_mismatch, nothing shown", r == "mac_mismatch", r)


def lines_and_qr(page, where):
    """The printed sheet: FORMAT.md («The printed sheet») implemented again here, and its examples."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    got = js(page, "(ts) => ts.map((t) => XakaCore.printedLines(XakaCore.parseShare(t).raw))", [x.hex() for x in V1 + V2])
    c("the 22 lines of the six example sheets = FORMAT.md, implemented again", got == [printed_lines(x) for x in V1 + V2])
    c("line 1 of fragment 1 of the HD demo = the example of FORMAT.md, %s" % EXAMPLE_LINE_1, got[3][0] == EXAMPLE_LINE_1 == printed_lines(V2[0])[0])
    back = js(page, "(ls) => ls.map((l) => XakaCore.toHex(XakaCore.parsePrintedLines(l).raw))", [printed_lines(x) for x in V1 + V2])
    c("typed lines give back the 110 bytes of each example sheet", back == [x.hex() for x in V1 + V2])
    r = js(page, """(lines) => { const C = XakaCore, A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        let changes = 0, missed = 0, swaps = 0, swapMissed = 0, moved = 0, movedMissed = 0;
        lines.forEach((line, i) => { const s = line.replace(' ', '');
          for (let p = 0; p < 9; p++) for (const ch of A) { if (ch === s[p]) continue; changes++;
            if (!C.checkLine(i + 1, s.slice(0, p) + ch + s.slice(p + 1))) missed++; }
          for (let p = 0; p < 8; p++) { if (s[p] === s[p + 1]) continue; swaps++;
            if (!C.checkLine(i + 1, s.slice(0, p) + s[p + 1] + s[p] + s.slice(p + 2))) swapMissed++; }
          lines.forEach((other, j) => { if (j === i || other === line) return; moved++; if (!C.checkLine(i + 1, other)) movedMissed++; });
        });
        return { changes, missed, swaps, swapMissed, moved, movedMissed }; }""", printed_lines(V2[0]))
    c("every one-character change of a line is caught (%d of %d)" % (r["changes"] - r["missed"], r["changes"]), r["missed"] == 0)
    c("every swap of two neighbours is caught, the check character too (%d)" % r["swaps"], r["swapMissed"] == 0)
    c("every line put in the place of another is caught (%d)" % r["moved"], r["movedMissed"] == 0)
    lines = printed_lines(V2[0])
    two = None
    for p, q in itertools.combinations(range(8), 2):
        for a in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567":
            for b in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567":
                s = list(lines[4].replace(" ", ""))
                if a == s[p] or b == s[q]:
                    continue
                s[p], s[q] = a, b
                if line_check(5, "".join(s[:8])) == s[8]:
                    two = "".join(s[:8]) + " " + s[8]
                    break
            if two:
                break
        if two:
            break
    mutated = lines[:4] + [two] + lines[5:]
    r = js(page, "(ls) => { try { XakaCore.parsePrintedLines(ls); return 'opened'; } catch (e) { return e.code + ' ' + (e.params.line || ''); } }", mutated)
    c("two errors in one line that its check misses: the CRC stops them (%s)" % r, r.strip() == "share_crc")
    for i, bad_line, code in ((3, lines[2][:3] + "0" + lines[2][4:], "line_chars"), (7, lines[6][:-1], "line_length"),
                              (9, "", "line_missing"), (12, lines[11][:2] + lines[11][3] + lines[11][2] + lines[11][4:], "line_check")):
        mutated = lines[:i - 1] + [bad_line] + lines[i:]
        r = js(page, "(ls) => { try { XakaCore.parsePrintedLines(ls); return 'opened'; } catch (e) { return e.code + ' ' + e.params.line; } }", mutated)
        c("line %d (%s) named: %s" % (i, code, r), r == "%s %d" % (code, i), r)
    r = js(page, "([q]) => { const o = XakaCore.parseQr(q); return [XakaCore.toHex(o.share.raw), o.address, XakaCore.qrText(o.share.raw, o.address)]; }", [EXAMPLE_QR])
    c("the QR example of FORMAT.md: fragment 1 of the HD demo and its address", r[0] == V2[0].hex() and r[1] == V2_ADDRESS)
    c("the page writes that QR text again, char for char", r[2] == EXAMPLE_QR == qr_text(V2[0], V2_ADDRESS))
    for name, text, code in (("version 1 on a version-2 fragment", EXAMPLE_QR.replace(":2:", ":1:", 1), "qr_version_mismatch"),
                             ("not a sheet", "bitcoin:" + V2_ADDRESS, "qr_not_sheet"),
                             ("an address in lower case", EXAMPLE_QR.replace(V2_ADDRESS.upper(), V2_ADDRESS), "qr_malformed"),
                             ("one fragment character less", EXAMPLE_QR[:-1], "qr_malformed"),
                             ("a mistyped address", EXAMPLE_QR.replace("0L45U6:", "0L45U7:"), "addr_checksum"),
                             ("a damaged fragment", EXAMPLE_QR[:-2] + ("A" if EXAMPLE_QR[-2] != "A" else "B") + EXAMPLE_QR[-1], "share_crc")):
        r = js(page, "([q]) => { try { XakaCore.parseQr(q); return 'read'; } catch (e) { return e.code; } }", [text])
        c("QR refused, %s: %s" % (name, r), r == code, r)
    qrs = [qr_text(x, V1_ADDRESS) for x in V1] + [qr_text(x, V2_ADDRESS) for x in V2]
    r = js(page, "(qs) => qs.map((q) => XakaCore.toHex(XakaCore.parseQr(q).share.raw))", qrs)
    c("the QR of each of the six example sheets reads back to its 110 bytes", r == [x.hex() for x in V1 + V2])


# ---------------------------------------------------------------------------------- the other way
# The vectors of the other way (tests/vectors-ida.json, from a separate generator, which follows the card's
# construction and remakes the shares of a card byte for byte): a Sol from a WIF whose Y is odd, 2 of 3, and a
# Luna from the phrase of the BIP86 vectors, 3 of 5, with every value in between.
IDA = json.load(open(ROOT / "tests" / "vectors-ida.json", encoding="utf-8"))["vectors"]
# The vector of the reserved field of version 1: a Sol whose 32 reserved bytes are not zero, and the notice it gets.
RESERVED = json.load(open(ROOT / "tests" / "vectors-reserved.json", encoding="utf-8"))["vectors"][0]
RESERVED_NOTICE = {
    "es": "Estas hojas llevan un dato que esta versión no usa. Si falta dinero, escriba a XAKAMOTO.",
    "en": "These sheets carry data this version does not use. If any money is missing, write to XAKAMOTO."}
# FORMAT.md, «Version 1: the bc1q addresses of a Sol»: the key of sol-wif-2of3, whose Y is odd,
# and the demo set of example/, from a card, whose Y is even.
FORMAT_SOL = {
    "d": "FB1A24E977C82202FCCBACE48AF083910FE3082066493F3208F2AFA925C9EE33",
    "wif": "L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6q",
    "bc1q_xaka": "bc1q82f2snvkty9rr30xsezzy2vr4av4cy3gpvxwnm",
    "wpkh_xaka": "wpkh(KwPEPiq33wb37sWfhh5b1Kfp1H9afuj6XNLddEexFxsPPSnPsvmF)#w9lx5jhw",
    "bc1q_own": "bc1q7cjcjvcnrp046ndckkfc76ge2yh9u32mp4hg4u",
    "wpkh_own": "wpkh(L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6q)#9ld2x8p7",
}
FORMAT_DEMO_BC1Q = ("bc1qntuguttnduvs7jdqwhzkz7n865rcau27jgkx2m", "wpkh(L2uSCtcZHyFhT36sgXnHLDy9oayy8FwehUfpvUFoydYXyh5ic2ib)#9mkd35cz")
LANGS = ["english", "spanish", "french", "italian", "portuguese", "czech"]
WORDS = {n: (ROOT / "vendor" / "bip39-wordlists" / (n + ".txt")).read_bytes().decode("utf-8").split("\n")[:-1] for n in LANGS}
LIST_KEYS = {n: {"".join(ch for ch in w if not 0x300 <= ord(ch) <= 0x36F): i for i, w in enumerate(ws)} for n, ws in WORDS.items()}


def py_key(word):
    """A typed word as the XAKA SDK looks it up: NFKD, no blanks at its sides, lower case, without the accents."""
    d = unicodedata.normalize("NFKD", word).strip()
    if not d or any(ch.isspace() for ch in d):
        return None
    return "".join(ch.lower() for ch in d if not 0x300 <= ord(ch) <= 0x36F)


def py_checksum_ok(positions):
    bits = "".join(format(p, "011b") for p in positions)
    cs = len(bits) // 33
    entropy = int(bits[:-cs], 2).to_bytes((len(bits) - cs) // 8, "big")
    return format(hashlib.sha256(entropy).digest()[0], "08b")[:cs] == bits[-cs:]


def py_recognize(words):
    """What some words are, as the XAKA app says it, written again here from BIP39."""
    if len(words) not in (12, 15, 18, 21, 24):
        return {"kind": "count", "count": len(words)}
    keys = [py_key(w) for w in words]
    unknown = [i for i, k in enumerate(keys) if k is None or not any(k in LIST_KEYS[n] for n in LANGS)]
    if unknown:
        return {"kind": "unknown", "positions": unknown}
    found = []
    for n in LANGS:
        if all(k in LIST_KEYS[n] for k in keys) and py_checksum_ok([LIST_KEYS[n][k] for k in keys]):
            found.append({"language": n, "sentence": " ".join(WORDS[n][LIST_KEYS[n][k]] for k in keys)})
    if not found:
        return {"kind": "not_a_phrase"}
    return {"kind": "phrase", "found": found, "sameAccount": all(f["sentence"] == found[0]["sentence"] for f in found)}


def py_phrase(language, entropy):
    """The words BIP39 makes of some entropy, in one list."""
    bits = "".join(format(b, "08b") for b in entropy)
    bits += format(hashlib.sha256(entropy).digest()[0], "08b")[:len(entropy) * 8 // 32]
    return [WORDS[language][int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11)]


def py_seed(sentence, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", sentence).encode("utf-8"),
                               ("mnemonic" + unicodedata.normalize("NFKD", passphrase)).encode("utf-8"), 2048)


def py_hash160(b):
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def py_account(seed):
    """From a seed to m/86'/0'/0' by BIP32, the fingerprint of the master key and the first receive address."""
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    fingerprint = py_hash160(recover._ser_p(recover._pmul(recover._G, int.from_bytes(k, "big"))))[:4].hex()
    for i in (86, 0, 0):
        I = hmac.new(c, b"\x00" + k + (recover.HARDENED + i).to_bytes(4, "big"), hashlib.sha512).digest()
        k, c = ((int.from_bytes(I[:32], "big") + int.from_bytes(k, "big")) % recover.N_CURVE).to_bytes(32, "big"), I[32:]
    return {"k": k.hex(), "c": c.hex(), "fp": fingerprint, "address": recover.first_receive_address(k, c)}


def py_segwit(witver, prog, hrp="bc"):
    """A segwit address by the reference encoder of BIP173 and BIP350 (segwit_addr.py)."""
    charset, gen = "qpzry9x8gf2tvdw0s3jn54khce6mua7l", [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]

    def polymod(values):
        chk = 1
        for v in values:
            top = chk >> 25
            chk = (chk & 0x1FFFFFF) << 5 ^ v
            for i in range(5):
                chk ^= gen[i] if ((top >> i) & 1) else 0
        return chk
    data, acc, bits = [witver], 0, 0
    for b in prog:
        acc, bits = (acc << 8) | b, bits + 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    pm = polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + data + [0] * 6) ^ (1 if witver == 0 else 0x2BC830A3)
    return hrp + "1" + "".join(charset[d] for d in data) + "".join(charset[(pm >> 5 * (5 - i)) & 31] for i in range(6))


def py_sol(d):
    """A Sol as FORMAT.md describes it: its bc1p, the bc1q of 02 ‖ x that the piece shows, and that of the WIF itself."""
    pt = recover._pmul(recover._G, int.from_bytes(d, "big"))
    x = pt[0].to_bytes(32, "big")
    return {"address": recover.taproot_address(d)[0], "bc1q": py_segwit(0, py_hash160(b"\x02" + x)),
            "ownBc1q": py_segwit(0, py_hash160(bytes([2 + (pt[1] & 1)]) + x)), "oddY": bool(pt[1] & 1)}


def xkey(version, depth, child, chain, key, parent=b"\x00" * 4):
    return recover._b58check(version.to_bytes(4, "big") + bytes([depth]) + parent + child.to_bytes(4, "big") + chain + key)


def swapped(s, i):
    while s[i] == s[i + 1]:
        i += 1
    return s[:i] + s[i + 1] + s[i] + s[i + 2:]


JS_WIF = """(t) => { try { const w = XakaCore.parseWif(t); return { d: XakaCore.toHex(w.d), hrp: w.hrp, compressed: w.compressed }; }
  catch (e) { return { refused: e.code || String(e) }; } }"""
JS_XPRV = """(t) => { try { const x = XakaCore.parseXprv(t); return { k: XakaCore.toHex(x.k), c: XakaCore.toHex(x.c), hrp: x.hrp }; }
  catch (e) { const o = { refused: e.code || String(e) }; if (e.params && e.params.prefix) o.prefix = e.params.prefix; return o; } }"""


def py_sol_more(d, tail):
    """What else recover.py gives for a Sol: each bc1q with the WIF that spends it and wpkh(); and if its reserved field is not zero."""
    even = recover.even_key(d)
    segwit = [{"address": a, "wif": wif(k), "descriptor": desc}
              for (a, desc), k in zip(recover.sol_segwit(d), [even] + ([d] if even != d else []))]
    return {"segwit": segwit, "reserved": any(tail)}


def sol_bc1q_and_reserved(page, where):
    """What else a Sol gives: its bc1q addresses, each with the WIF that spends it and wpkh(), as FORMAT.md, the reference
    vectors and recover.py; and the reserved field of version 1, which never stops the recovery."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    fmt = (ROOT / "FORMAT.md").read_text(encoding="utf-8")
    c("the values of FORMAT.md's table «Version 1: the bc1q addresses of a Sol» are the ones tested here",
      all(x in fmt for x in list(FORMAT_SOL.values()) + list(FORMAT_DEMO_BC1Q)))
    account = """([d, tail]) => { const C = XakaCore, a = C.account(1, C.fromHex(d), 0, C.fromHex(tail), 'bc');
        return { segwit: a.segwit, reserved: a.reserved, even: C.toHex(C.evenKey(C.fromHex(d))) }; }"""
    d = bytes.fromhex(FORMAT_SOL["d"])
    n_minus_d = (recover.N_CURVE - int.from_bytes(d, "big")).to_bytes(32, "big")
    got = js(page, account, [d.hex(), "00" * 32])
    c("FORMAT.md's key, whose Y is odd: first the bc1q a XAKA shows, with the WIF of n − d; then that of the WIF as it is",
      got["segwit"] == [{"address": FORMAT_SOL["bc1q_xaka"], "wif": wif(n_minus_d), "descriptor": FORMAT_SOL["wpkh_xaka"]},
                        {"address": FORMAT_SOL["bc1q_own"], "wif": FORMAT_SOL["wif"], "descriptor": FORMAT_SOL["wpkh_own"]}]
      and got == dict(py_sol_more(d, bytes(32)), even=n_minus_d.hex()), got)
    r = js(page, """([t]) => { const C = XakaCore, a = C.recoverAll(t.map((x) => C.parseShare(x)), C.fromHex('%s'), '%s');
        return { segwit: a.segwit, reserved: a.reserved }; }""" % (V1_STRETCHED, V1_ADDRESS), [[V1[0].hex(), V1[1].hex()]])
    c("the demo set of example/, from a card, opened: its Y is even, one bc1q, FORMAT.md's; and its reserved field is zero",
      [(s["address"], s["descriptor"]) for s in r["segwit"]] == [FORMAT_DEMO_BC1Q] and r["reserved"] is False, r)
    e, want = RESERVED["inputs"], RESERVED["result"]
    d, tail = bytes.fromhex(e["d"]), bytes.fromhex(e["tail_32"])
    texts = [f["hex_110"].upper() for f in RESERVED["shares"]]
    groups = [[texts[i], texts[j]] for i, j in itertools.permutations(range(3), 2)]
    got = js(page, """([groups, stretched, address]) => groups.map((ts) => { const C = XakaCore;
        const a = C.recoverAll(ts.map((t) => C.parseShare(t)), C.fromHex(stretched), C.canonicalAddress(address));
        return { address: a.address, descriptor: a.descriptor, segwit: a.segwit, reserved: a.reserved }; })""",
             [groups, RESERVED["intermediates"]["stretched_password_32"], e["address"]])
    full = {"address": want["address"], "descriptor": want["descriptor"],
            "segwit": [{"address": want["bc1q"], "wif": wif(d), "descriptor": want["bc1q_descriptor"]}], "reserved": True}
    c("the reserved field not zero (sol-reserved-2of3), every ordered group of 2: the account opens all the same, with its two addresses, and the page knows (%d groups)" % len(got),
      len(got) == 6 and all(g == full for g in got) and py_sol_more(d, tail) == {k: full[k] for k in ("segwit", "reserved")}, got[0])
    rng = random.Random(2412)
    keys = [rng.randrange(1, recover.N_CURVE).to_bytes(32, "big") for _ in range(12)]
    tails = [bytes(32) if i % 3 == 0 else (bytes(31) + b"\x01" if i % 3 == 1 else bytes(rng.randrange(256) for _ in range(32))) for i in range(12)]
    got = js(page, """(xs) => xs.map(([d, t]) => { const C = XakaCore, a = C.account(1, C.fromHex(d), 0, C.fromHex(t), 'bc');
        return { segwit: a.segwit, reserved: a.reserved }; })""", [[k.hex(), t.hex()] for k, t in zip(keys, tails)])
    odd = sum(len(g["segwit"]) == 2 for g in got)
    c("12 random Sol keys (%d with an odd Y), 8 with a reserved field not zero: their bc1q, WIF and wpkh() = recover.py's, and only those 8 are marked" % odd,
      got == [py_sol_more(k, t) for k, t in zip(keys, tails)] and 0 < odd < 12 and sum(g["reserved"] for g in got) == 8)


def recover_py_reserved():
    """recover.py, run as a person runs it, on the three sets of version 1 and 2: it never stops because of the reserved field."""
    def run(shares, stretched):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "shares.txt"
            path.write_text("\n\n".join(shares), encoding="utf-8")
            r = subprocess.run([sys.executable, str(ROOT / "recover.py"), "--shares-file", str(path), "--password-hex", stretched],
                               capture_output=True, text=True, encoding="utf-8", env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        return r.returncode, r.stdout
    want = RESERVED["result"]
    code, out = run([f["hex_110"] for f in RESERVED["shares"][1:]], RESERVED["intermediates"]["stretched_password_32"])
    R.check("recover", "recover.py, the reserved field not zero: the account, its two addresses, its two descriptors, and the notice, word for word",
            code == 0 and all(want[k] in out for k in ("address", "bc1q", "descriptor", "bc1q_descriptor"))
            and want["notice"] == RESERVED_NOTICE["en"] == recover.RESERVED_NOTICE and out.count(want["notice"]) == 1, (code, out[-600:]))
    for name, shares, stretched in (("a Sol", V1, V1_STRETCHED), ("a Luna", V2, V2_STRETCHED)):
        code, out = run([s.hex() for s in shares], stretched)
        R.check("recover", "recover.py, the demo set of %s: no notice" % name, code == 0 and "does not use" not in out, (code, out[-300:]))


def ida_keys(page, where):
    """What the other way needs and the recovery did not: RIPEMD-160, the bc1q, and reading a WIF and an xprv."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    texts = ["", "a", "abc", "message digest", "abcdefghijklmnopqrstuvwxyz",
             "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
             "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "1234567890" * 8]
    want = ["9c1185a5c5e9fc54612808977ee8f548b2258d31", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe",
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "5d0689ef49d2fae572b881b123a85ffa21595f36",
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc", "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
            "b0e20b6e3116640286ed3a87a5713079b21f5189", "9b752e45573d4b39f4dbd3323cab82bf63326bfb"]
    got = js(page, "(xs) => xs.map((s) => XakaCore.toHex(XakaCore.ripemd160(new TextEncoder().encode(s))))", texts)
    c("RIPEMD-160: the eight vectors of its authors", got == want, [g for g, w in zip(got, want) if g != w])
    million = js(page, "() => XakaCore.toHex(XakaCore.ripemd160(new Uint8Array(1000000).fill(97)))")
    c("RIPEMD-160 of a million «a», the ninth", million == "52783243c1697bdbe16d37f97f68f08325dc1528", million)
    rng = random.Random(160)
    samples = [bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300))).hex() for _ in range(200)]
    got = js(page, "(xs) => xs.map((h) => XakaCore.toHex(XakaCore.hash160(XakaCore.fromHex(h))))", samples)
    c("HASH160 = Python's RIPEMD160(SHA256(x)), 200 random messages of 0 to 299 bytes",
      got == [py_hash160(bytes.fromhex(s)).hex() for s in samples])
    one = "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"
    got = js(page, "(k) => ['bc', 'tb'].map((n) => XakaCore.segwitAddress(0, XakaCore.hash160(XakaCore.fromHex(k)), n))", one)
    c("the bc1q of the key 1, mainnet and testnet (BIP173)",
      got == ["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"], got)
    progs = [bytes(rng.randrange(256) for _ in range(n)).hex() for n in [20, 32] * 50]
    got = js(page, "(xs) => xs.map((h) => [0, 1].map((v) => XakaCore.segwitAddress(v, XakaCore.fromHex(h))))", progs)
    c("segwit addresses of version 0 and 1 = the reference encoder of BIP173 and BIP350, 100 programs",
      got == [[py_segwit(0, bytes.fromhex(h)), py_segwit(1, bytes.fromhex(h))] for h in progs])

    sol = IDA[0]["inputs"]
    one32, top = (1).to_bytes(32, "big"), (recover.N_CURVE - 1).to_bytes(32, "big")
    for name, text, want in [
            ("the key 1, mainnet (the SDK's vector)", WIF_ONE_MAINNET, {"d": one32.hex(), "hrp": "bc", "compressed": True}),
            ("the key 1, testnet", WIF_ONE_TESTNET, {"d": one32.hex(), "hrp": "tb", "compressed": True}),
            ("the key 1, uncompressed", recover._b58check(b"\x80" + one32), {"d": one32.hex(), "hrp": "bc", "compressed": False}),
            ("the reference vectors', with blanks and a line break around and inside", " %s\n%s " % (sol["wif"][:20], sol["wif"][20:]),
             {"d": sol["d"], "hrp": "bc", "compressed": True}),
            ("n − 1, the largest key", wif(top), {"d": top.hex(), "hrp": "bc", "compressed": True}),
            ("refused: nothing", "  \n ", {"refused": "key_empty"}),
            ("refused: 0, O, I and l, which Base58 does not write", "0OIl" + WIF_ONE_MAINNET[4:], {"refused": "key_chars"}),
            ("refused: one character changed", WIF_ONE_MAINNET[:30] + ("x" if WIF_ONE_MAINNET[30] != "x" else "y") + WIF_ONE_MAINNET[31:],
             {"refused": "key_checksum"}),
            ("refused: two neighbours swapped", swapped(WIF_ONE_MAINNET, 20), {"refused": "key_checksum"}),
            ("refused: an xprv", SDK_XPRV, {"refused": "wif_not_wif"}),
            ("refused: the key 0", wif(bytes(32)), {"refused": "key_out_of_range"}),
            ("refused: the key n", wif(recover.N_CURVE.to_bytes(32, "big")), {"refused": "key_out_of_range"}),
            ("refused: 33 bytes and a last one that is not 01", recover._b58check(b"\x80" + one32 + b"\x02"), {"refused": "wif_not_wif"}),
            ("refused: a version that is neither 80 nor EF", recover._b58check(b"\x81" + one32 + b"\x01"), {"refused": "wif_not_wif"})]:
        got = js(page, JS_WIF, text)
        c("WIF, " + name, got == want, got)
    got = js(page, """(t) => { const w = XakaCore.parseWif(t), s = XakaCore.solAccount(w.d, w.hrp);
        return { address: s.address, bc1q: s.bc1q, ownBc1q: s.ownBc1q, oddY: s.oddY, ver: s.ver, flags: s.flags,
                 tail: XakaCore.toHex(s.tail) }; }""", sol["wif"])
    c("the reference vectors' WIF: a Sol, flags 00 and the tail at zero, its bc1p, and the bc1q of the piece and of the WIF",
      got == {"address": sol["address"], "bc1q": sol["bc1q_on_the_card (02 || x, it keeps n - d)"],
              "ownBc1q": sol["bc1q_of_the_wif (03 || x)"], "oddY": True, "ver": 1, "flags": 0, "tail": "00" * 32}, got)
    keys = [bytes(rng.randrange(256) for _ in range(32)) for _ in range(12)]
    got = js(page, """(xs) => xs.map((h) => { const s = XakaCore.solAccount(XakaCore.fromHex(h));
        return { address: s.address, bc1q: s.bc1q, ownBc1q: s.ownBc1q, oddY: s.oddY }; })""", [k.hex() for k in keys])
    c("a Sol's bc1p and two bc1q = Python's, 12 random keys", got == [py_sol(k) for k in keys])

    k, cc = bytes.fromhex(BIP86_K), bytes.fromhex(BIP86_C)
    seed = bytes(range(16))                                         # the seed of BIP32's first test vector
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    master = xkey(recover.XPRV, 0, 0, I[32:], b"\x00" + I[:32])
    c("BIP32 test vector 1, its master xprv, made here", master == "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", master)
    I0 = hmac.new(I[32:], b"\x00" + I[:32] + recover.HARDENED.to_bytes(4, "big"), hashlib.sha512).digest()
    k0 = ((int.from_bytes(I0[:32], "big") + int.from_bytes(I[:32], "big")) % recover.N_CURVE).to_bytes(32, "big")
    child = xkey(recover.XPRV, 1, recover.HARDENED, I0[32:], b"\x00" + k0, parent=bytes.fromhex("3442193e"))
    c("BIP32 test vector 1, m/0H, made here", child == "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7", child)
    good = {"k": BIP86_K, "c": BIP86_C, "hrp": "bc"}
    for name, text, want in [
            ("the account of the BIP86 vectors (the SDK's xprv)", SDK_XPRV, good),
            ("the same, with blanks and a line break", "  %s\n%s  " % (SDK_XPRV[:50], SDK_XPRV[50:]), good),
            ("the same as a tprv", xkey(recover.TPRV, 3, recover.HARDENED, cc, b"\x00" + k), dict(good, hrp="tb")),
            ("refused: its xpub", IDA[1]["inputs"]["xpub (parent fingerprint zero)"], {"refused": "xkey_public"}),
            ("refused: a master key (BIP32 vector 1)", master, {"refused": "xkey_master"}),
            ("refused: m/0H, depth 1", child, {"refused": "xkey_not_account"}),
            ("refused: the account 1'", xkey(recover.XPRV, 3, recover.HARDENED + 1, cc, b"\x00" + k), {"refused": "xkey_not_account"}),
            ("refused: depth 4", xkey(recover.XPRV, 4, recover.HARDENED, cc, b"\x00" + k), {"refused": "xkey_not_account"}),
            ("refused: a zprv (BIP84), naming it", xkey(0x04B2430C, 3, recover.HARDENED, cc, b"\x00" + k), {"refused": "xkey_other", "prefix": "zprv"}),
            ("refused: a yprv (BIP49), naming it", xkey(0x049D7878, 3, recover.HARDENED, cc, b"\x00" + k), {"refused": "xkey_other", "prefix": "yprv"}),
            ("refused: a WIF", WIF_ONE_MAINNET, {"refused": "xkey_not_xkey"}),
            ("refused: a private key that does not start with 00", xkey(recover.XPRV, 3, recover.HARDENED, cc, b"\x01" + k), {"refused": "xkey_not_xkey"}),
            ("refused: the key 0", xkey(recover.XPRV, 3, recover.HARDENED, cc, bytes(33)), {"refused": "key_out_of_range"}),
            ("refused: one character changed", SDK_XPRV[:60] + ("x" if SDK_XPRV[60] != "x" else "y") + SDK_XPRV[61:], {"refused": "key_checksum"})]:
        got = js(page, JS_XPRV, text)
        c("xprv, " + name, got == want, got)


def ida_phrases(page, where):
    """A seed phrase as the XAKA app imports it: recognised as the SDK does, and its seed, account and fingerprint."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    rec = lambda words: js(page, "(ws) => XakaCore.bip39Recognize(ws)", words)  # noqa: E731
    rng = random.Random(39)
    bip86 = IDA[1]["inputs"]["phrase"].split()
    cases = [("the phrase of the BIP86 vectors", bip86),
             ("the same, in capitals", [w.upper() for w in bip86]),
             ("11 words", bip86[:11]), ("13 words", bip86 + ["abandon"]), ("25 words", bip86 * 2 + ["about"]),
             ("two words in no list, the 4th and the 8th", bip86[:3] + ["abandonn"] + bip86[4:7] + ["xyz"] + bip86[8:]),
             ("a word with a blank inside", ["aban don"] + bip86[1:]),
             ("«abandon» twelve times", ["abandon"] * 12)]
    for language in LANGS:
        for size in (16, 20, 24, 28, 32):
            words = py_phrase(language, bytes(rng.randrange(256) for _ in range(size)))
            plain = ["".join(ch for ch in unicodedata.normalize("NFKD", w) if not 0x300 <= ord(ch) <= 0x36F) for w in words]
            cases.append(("%s, %d words, as its list writes them" % (language, len(words)), words))
            cases.append(("%s, %d words, without accents and in capitals" % (language, len(words)), [w.upper() for w in plain]))
            cases.append(("%s, %d words, accents composed (NFC)" % (language, len(words)), [unicodedata.normalize("NFC", w) for w in words]))
    english_french = sorted(set(WORDS["english"]) & set(WORDS["french"]))
    while True:
        words = [rng.choice(english_french) for _ in range(12)]
        r = py_recognize(words)
        if r["kind"] == "phrase" and len(r["found"]) == 2:
            cases.append(("a phrase in English and in French: the same sentence, the same account", words))
            break
    spanish_italian = sorted(set(LIST_KEYS["spanish"]) & set(LIST_KEYS["italian"]))
    while True:
        words = [rng.choice(spanish_italian) for _ in range(12)]
        r = py_recognize(words)
        if r["kind"] == "phrase" and len(r["found"]) == 2 and not r["sameAccount"]:
            cases.append(("a phrase in Spanish and in Italian, with two sentences: two accounts", words))
            break
    for name, words in cases:
        got, want = rec(words), py_recognize(words)
        c("BIP39, " + name + ": " + want["kind"], got == want, got)
    seeds = js(page, "(cs) => cs.map(([s, p]) => XakaCore.toHex(XakaCore.bip39Seed(s, p)))",
               [[" ".join(bip86), ""], [" ".join(bip86), "TREZOR"]])
    c("the seed of the BIP86 phrase, and with the passphrase TREZOR (BIP39's vector)",
      seeds == [py_seed(" ".join(bip86)).hex(), py_seed(" ".join(bip86), "TREZOR").hex()]
      and seeds[1] == "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04", seeds)
    JS_ACCOUNT = """([s, p]) => { const a = XakaCore.phraseAccount(s, p);
        return { k: XakaCore.toHex(a.d), c: XakaCore.toHex(a.tail), fp: a.fingerprint, address: a.address, ver: a.ver, flags: a.flags }; }"""
    got = js(page, JS_ACCOUNT, [" ".join(bip86), ""])
    c("its account m/86'/0'/0', fingerprint 73c5da0a and first address, as BIP86 gives them: a Luna",
      got == {"k": BIP86_K, "c": BIP86_C, "fp": "73c5da0a", "address": IDA[1]["inputs"]["address"], "ver": 2, "flags": 0x0A}, got)
    for language, passphrase in [("spanish", "Contraseña de prueba"), ("french", "  à côté  "), ("czech", "žluťoučký kůň"),
                                 ("italian", ""), ("portuguese", "ação"), ("english", "Å")]:
        sentence = " ".join(py_phrase(language, bytes(rng.randrange(256) for _ in range(rng.choice((16, 32))))))
        got, want = js(page, JS_ACCOUNT, [sentence, passphrase]), py_account(py_seed(sentence, passphrase))
        c("a phrase in %s with the passphrase %r: its account, fingerprint and first address" % (language, passphrase),
          {k: got[k] for k in want} == want, got)


def ida_split(page, where):
    """The sheets: the reference vectors byte for byte, every shape from 2 of 2 to 7 of 7, and recover.py reading them."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    for v in IDA:
        e, i = v["inputs"], v["intermediates"]
        got = js(page, """async (e) => { const C = XakaCore, fx = C.fromHex;
            const stretched = await C.stretch(e.password, C.ARGON_XAKA, e.address);
            const coefficients = Object.keys(e.coefficients_97).sort().map((k) => fx(e.coefficients_97[k]));
            const r = C.splitAccount({ ver: e.version, d: fx(e.d), flags: parseInt(e.flags, 16), tail: fx(e.tail_32), stretched,
                                      n: e.n, m: e.m, setid: fx(e.set_id_4), salt: fx(e.salt_16), coefficients });
            const back = C.recoverAll(r.shares.map((s) => C.parseShare(C.toHex(s))), stretched, e.address);
            return { stretched: C.toHex(stretched), block: C.toHex(r.block), shares: r.shares.map(C.toHex), address: back.address }; }""", e)
        name = v["name"]
        c(name + ": the stretched password = the reference vectors'", got["stretched"] == i["stretched_password_32"], got["stretched"])
        c(name + ": the block, salt ‖ ciphertext ‖ MAC = the reference vectors'", got["block"] == i["block_97 = salt || ciphertext || mac"])
        c(name + ": every fragment = the reference vectors', byte for byte, and in Base32",
          got["shares"] == [f["hex_110"] for f in v["shares"]]
          and [base64.b32encode(bytes.fromhex(s)).decode() for s in got["shares"]] == [f["base32_176"] for f in v["shares"]])
        parsed = [recover.parse_share(s) for s in got["shares"]]
        opened = [recover.recover([parsed[j] for j in g], bytes.fromhex(got["stretched"]), verbose=False)
                  for g in itertools.combinations(range(len(parsed)), e["n"])]
        c(name + ": recover.py opens every group of %d to the key, flags and tail; and the page, to the address" % e["n"],
          all((o[0].hex(), o[1], o[2].hex()) == (e["d"], int(e["flags"], 16), e["tail_32"]) for o in opened)
          and got["address"] == e["address"])
    rng = random.Random(97)
    d, k, cc = bytes(rng.randrange(256) for _ in range(32)), bytes.fromhex(BIP86_K), bytes.fromhex(BIP86_C)
    got = js(page, """([d, k, c]) => { const C = XakaCore, fx = C.fromHex, out = [];
        const accounts = [C.solAccount(fx(d)), C.lunaAccount(fx(k), fx(c))];
        const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
        for (const a of accounts) for (let m = 2; m <= 7; m++) for (let n = 2; n <= m; n++) {
          const stretched = rand(32);
          const r = C.splitAccount({ ver: a.ver, d: a.d, flags: a.flags, tail: a.tail, stretched, n, m, setid: rand(4),
                                    salt: rand(16), coefficients: Array.from({ length: n - 1 }, () => rand(97)) });
          C.checkSheets(r.shares, stretched, a.address, a);
          out.push({ kind: a.kind, n, m, stretched: C.toHex(stretched), shares: r.shares.map(C.toHex) });
        }
        return out; }""", [d.hex(), k.hex(), cc.hex()])
    good = []
    for s in got:
        parsed = [recover.parse_share(x) for x in s["shares"]]
        want = (d.hex(), 0, "00" * 32) if s["kind"] == "sol" else (k.hex(), 0x0A, cc.hex())
        good.append(len(parsed) == s["m"] and all(
            (lambda o: (o[0].hex(), o[1], o[2].hex()))(recover.recover([parsed[j] for j in g], bytes.fromhex(s["stretched"]), verbose=False)) == want
            for g in itertools.combinations(range(s["m"]), s["n"])))
    c("every shape, 2 of 2 to 7 of 7, a Sol and a Luna, random: the page's own check passes, and recover.py opens every group",
      len(got) == 42 and all(good), [(s["kind"], s["n"], s["m"]) for s, g in zip(got, good) if not g])
    refusals = js(page, """([d, k, c]) => { const C = XakaCore, fx = C.fromHex, z = (n) => new Uint8Array(n);
        const base = { ver: 1, d: fx(d), flags: 0, tail: z(32), stretched: z(32), n: 2, m: 3, setid: z(4), salt: z(16), coefficients: [z(97)] };
        const tries = { "1 of 3": { n: 1, coefficients: [] }, "2 of 8": { m: 8 }, "3 of 2": { n: 3, m: 2, coefficients: [z(97), z(97)] },
          "a Sol with the flags of a Luna": { flags: 0x0A }, "a Luna with the flags of a Sol": { ver: 2 },
          "a coefficient missing": { coefficients: [] }, "the key 0": { d: z(32) }, "a short tail": { tail: z(31) } };
        const out = {};
        for (const [name, change] of Object.entries(tries)) {
          try { C.splitAccount(Object.assign({}, base, change)); out[name] = "made"; } catch (e) { out[name] = e.code || String(e); }
        }
        return out; }""", [d.hex(), k.hex(), cc.hex()])
    c("the split refuses what no card makes: " + ", ".join(refusals), set(refusals.values()) == {"ida_split"}, refusals)
    got = js(page, """([d]) => { const C = XakaCore, a = C.solAccount(C.fromHex(d)), z = (n) => new Uint8Array(n);
        const r = C.splitAccount({ ver: 1, d: a.d, flags: 0, tail: a.tail, stretched: z(32), n: 2, m: 3, setid: z(4), salt: z(16), coefficients: [z(97)] });
        const tries = [[r.shares, z(32), a], [r.shares, Uint8Array.of(1, ...z(31)), a],
                       [r.shares, z(32), Object.assign({}, a, { d: Uint8Array.of(...z(31), 1) })],
                       [r.shares.slice(0, 1), z(32), a]];
        return tries.map(([s, st, w]) => { try { C.checkSheets(s, st, a.address, w); return "passed"; }
                                           catch (e) { return e.code + "/" + e.params.step; } }); }""", [d.hex()])
    c("the page's own check: right sheets pass; a wrong password, another key or too few sheets are a fault",
      got == ["passed", "ida_self_check/mac_mismatch", "ida_self_check/opened", "ida_self_check/set_too_few"], got)

    words = js(page, """() => { const C = XakaCore, out = [];
        for (const pw of ["ABCD EFGH IJKL MNOP QRST", "ABCD EFGH IJKLMNOPQRSTUVWX", "ABCDEFGHIJKL MNOPQRSTUVWX",
                          "abcd efgh ijkl mnop qrst", "ABCD EFGH IJKL MNOP QRS", "ABCD EFGH  IJKL MNOP QRST", " ABCD EFGH IJKL MNOP QRST",
                          "ABCD ".repeat(13).trim()]) {
          try { C.checkNewPassword(pw); out.push("ok"); } catch (e) { out.push(e.code); } }
        return out; }""")
    c("a new password: 24 to 64 letters A to Z and single spaces, and three words at least, as the app",
      words == ["ok", "ok", "pw_few_words", "pw_chars", "pw_short", "pw_double_space", "pw_edge_space", "ok"], words)
    proposed = js(page, "() => Array.from({ length: 1000 }, () => XakaCore.proposePassword())")
    letters = collections.Counter("".join(proposed).replace(" ", ""))
    c("1000 proposed passwords: five groups of four letters, all different, all valid",
      all(re.fullmatch(r"[A-Z]{4}( [A-Z]{4}){4}", p) for p in proposed) and len(set(proposed)) == 1000)
    c("their 20,000 letters: the 26, each between 650 and 890 times (769 expected)",
      len(letters) == 26 and all(650 <= n <= 890 for n in letters.values()), sorted(letters.items(), key=lambda x: x[1])[:2])

    full = js(page, """async ([d, k, c]) => { const C = XakaCore, fx = C.fromHex, out = [];
        for (const [a, n, m] of [[C.solAccount(fx(d)), 2, 3], [C.lunaAccount(fx(k), fx(c)), 3, 5]]) {
          const pw = C.proposePassword();
          const shares = await C.makeSheets(a, pw, n, m);
          const stretched = await C.stretch(pw, C.ARGON_XAKA, a.address);
          out.push({ n, m, stretched: C.toHex(stretched), shares: shares.map(C.toHex),
                     argon: shares.map((s) => C.toHex(s.slice(105, 108))), setids: shares.map((s) => C.toHex(s.slice(3, 7))) });
        }
        return out; }""", [d.hex(), k.hex(), cc.hex()])
    ok = []
    for s, want in zip(full, [(d.hex(), 0, "00" * 32), (k.hex(), 0x0A, cc.hex())]):
        parsed = [recover.parse_share(x) for x in s["shares"]]
        o = recover.recover(parsed[-s["n"]:], bytes.fromhex(s["stretched"]), verbose=False)
        ok.append((o[0].hex(), o[1], o[2].hex()) == want and set(s["argon"]) == {"100304"} and len(set(s["setids"])) == 1)
    c("makeSheets, a Sol 2 of 3 and a Luna 3 of 5 with a proposed password: Argon2id 16/3/4, and recover.py opens them", all(ok), ok)

# ------------------------------------------------------------------------- the screens, end to end
def png(matrix, scale=8, border=4):
    """A black-and-white PNG of a QR matrix, written here so no page draws its own test images."""
    n = len(matrix)
    size = (n + 2 * border) * scale
    rows = []
    for y in range(size):
        r = (y // scale) - border
        row = bytearray([0])
        for x in range(size):
            col = (x // scale) - border
            dark = 0 <= r < n and 0 <= col < n and matrix[r][col]
            row.append(0 if dark else 255)
        rows.append(bytes(row))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


def qr_matrix(page, text):
    """The modules of a QR in alphanumeric mode, from qrcode-generator - the sheets print it so."""
    return js(page, """([t]) => { const q = qrcode(0, 'M'); q.addData(t, 'Alphanumeric'); q.make();
        const n = q.getModuleCount(); return [...Array(n).keys()].map((r) => [...Array(n).keys()].map((c) => q.isDark(r, c))); }""", [text])


def y4m(matrix, path, width=640, height=480):
    """A video file for Chromium's fake camera, showing a QR: what a sheet held to the camera looks like."""
    n = len(matrix)
    scale = min(width, height) * 8 // 10 // (n + 8)
    x0, y0 = (width - n * scale) // 2, (height - n * scale) // 2
    y_plane = bytearray([235]) * (width * height)
    for r in range(n):
        for col in range(n):
            if matrix[r][col]:
                for dy in range(scale):
                    start = (y0 + r * scale + dy) * width + x0 + col * scale
                    y_plane[start:start + scale] = bytes([16]) * scale
    with open(path, "wb") as f:
        f.write(b"YUV4MPEG2 W%d H%d F15:1 Ip A1:1 C420jpeg\n" % (width, height))
        for _ in range(3):
            f.write(b"FRAME\n" + bytes(y_plane) + bytes([128]) * (width * height // 2))


def visible_text(page, selector):
    return page.locator(selector).inner_text()


def written_text(page, selector):
    """The text as the page writes it: the titles are drawn in capitals, but their text is not."""
    return page.locator(selector).text_content().strip()


# The look of xakamoto.com, measured on the screen as it is: the font is Lexend, every text
# has at least the contrast WCAG 2 asks for (4.5:1, or 3:1 from 24 px or 18.66 px bold) over what is behind it,
# no text is under 16 px, no button is gold, and nothing is wider than the window.
LOOK_JS = r"""async () => {
  await document.fonts.ready;
  const parse = (c) => { const m = /rgba?\(([^)]+)\)/.exec(c); if (!m) return null;
    const p = m[1].split(/[\s,\/]+/).filter(Boolean).map(Number); return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }; };
  const over = (t, u) => ({ r: t.r * t.a + u.r * (1 - t.a), g: t.g * t.a + u.g * (1 - t.a), b: t.b * t.a + u.b * (1 - t.a), a: 1 });
  const lum = (c) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b); };
  const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const behind = (el) => { const layers = [];
    for (let e = el; e; e = e.parentElement) { const c = parse(getComputedStyle(e).backgroundColor); if (c && c.a > 0) { layers.push(c); if (c.a >= 1) break; } }
    let bg = { r: 0, g: 0, b: 0, a: 1 }; for (let i = layers.length - 1; i >= 0; i--) bg = over(layers[i], bg); return bg; };
  const shown = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden' && !el.closest('[hidden]'); };
  const out = [];
  const look = (el, what) => {
    const cs = getComputedStyle(el), size = parseFloat(cs.fontSize), bold = parseInt(cs.fontWeight, 10) >= 700;
    const bg = behind(el); let fg = parse(cs.color); if (fg.a < 1) fg = over(fg, bg);
    const need = size >= 24 || (size >= 18.66 && bold) ? 3 : 4.5, r = ratio(fg, bg);
    if (size < 16) out.push(`${what}: ${size} px`);
    if (r < need) out.push(`${what}: contrast ${r.toFixed(2)}, needs ${need}`);
  };
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode, el = node.parentElement;
    if (!node.textContent.trim() || !el || el.closest('script, style, svg') || !shown(el)) continue;
    // Never «Sol» or «Luna» drawn in capitals: it would read SOL and LUNA, like Solana or Terra.
    const text = node.textContent;
    if (/\b(sol|luna)\b/i.test(text) && (getComputedStyle(el).textTransform === 'uppercase' || /\b(SOL|LUNA)\b/.test(text)))
      out.push(`«Sol» or «Luna» in capitals: ${JSON.stringify(text.trim().slice(0, 40))}`);
    if (!el.closest('button:disabled')) look(el, JSON.stringify(text.trim().slice(0, 40)));
  }
  for (const input of document.querySelectorAll('input[type=text], input[type=password]')) if (shown(input)) look(input, '#' + input.id);
  for (const b of document.querySelectorAll('button')) {
    const cs = getComputedStyle(b);
    if (shown(b) && [cs.color, cs.backgroundColor, cs.borderTopColor].includes('rgb(197, 160, 89)')) out.push(`button ${JSON.stringify(b.textContent)} is gold`);
  }
  const doc = document.documentElement;
  if (doc.scrollWidth > doc.clientWidth + 1) out.push(`wider than the window: ${doc.scrollWidth} > ${doc.clientWidth}`);
  const font = getComputedStyle(document.body).fontFamily;
  if (!/^"?Lexend"?,/.test(font) || !document.fonts.check('300 18px "Lexend"')) out.push(`the font is not Lexend: ${font}`);
  return out;
}"""


def look(page, where, screen):
    """The look of one screen, with the mouse away from every button (it changes their colours)."""
    page.mouse.move(1, 1)
    page.wait_for_timeout(350)
    problems = js(page, LOOK_JS)
    R.check(where, "the %s: Lexend, contrast, 16 px or more, no gold button, no Sol or Luna in capitals" % screen, problems == [], problems[:4])


# Every character the page writes is in its font: drawn in Lexend, it measures the same whatever font goes behind.
COVER_JS = r"""async (chars) => {
  await document.fonts.load('300 40px "Lexend"', chars.join(''));
  const c = document.createElement('canvas').getContext('2d');
  const width = (ch, behind) => { c.font = `300 40px "Lexend", ${behind}`; return c.measureText(ch).width; };
  return chars.filter((ch) => ch.trim() && Math.abs(width(ch, 'monospace') - width(ch, 'serif')) > 0.01);
}"""


def page_characters():
    spec = importlib.util.spec_from_file_location("xaka_fonts", ROOT / "tools" / "fonts.py")
    fonts = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fonts)
    return sorted(fonts.page_characters((ROOT / "xaka-recovery.html").read_text(encoding="utf-8")))


def font_and_logo(page, where):
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    page.goto(PAGE)
    chars = page_characters()
    missing = js(page, COVER_JS, chars)
    c("the font of the page has every character its texts write (%d)" % len(chars), missing == [], missing)
    box = js(page, "() => { const r = document.querySelector('header svg').getBoundingClientRect(); return [r.width, r.height]; }")
    c("the logo is drawn, at its own proportions (1786.6 × 142.9)", box[0] > 150 and abs(box[0] / box[1] - 1786.6 / 142.9) < 0.05, box)


def look_rules():
    """What the look of xakamoto.com asks of the file: its font inside the page and no
    other, its logo in SVG, no gold in any button, and in NOTICE the font's licence and the trademarks."""
    c = lambda n, g, w="": R.check("look", n, g, w)  # noqa: E731
    page = (ROOT / "xaka-recovery.html").read_text(encoding="utf-8")
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]*)"', page).group(1)
    c("the CSP opens fonts only to the one inside the page: font-src data:", "font-src data:;" in csp and csp.count("font-src") == 1, csp[-260:])
    c("and the page still loads nothing: default-, connect-, img- and media-src 'none'",
      all("%s 'none'" % d in csp for d in ("default-src", "connect-src", "img-src", "media-src")))
    c("the font, inside: Lexend from 100 to 700, as data, with its licence",
      re.search(r'SIL OPEN FONT LICENSE Version 1\.1.*?@font-face \{ font-family: "Lexend"; font-style: normal; font-weight: 100 700;'
                r'[^}]*url\(data:font/woff;base64,', page, re.S) is not None)
    header = page[page.index("<header>"):page.index("</header>")]
    c("the logo of XAKAMOTO, in SVG, inside the page", '<svg xmlns="http://www.w3.org/2000/svg"' in header and 'aria-label="XAKAMOTO"' in header)
    style = re.sub(r"/\*.*?\*/", "", re.findall(r"<style>(.*?)</style>", page, re.S)[0], flags=re.S)
    gold = [s.strip() for s, body in re.findall(r"([^{}]+)\{([^}]*)\}", re.sub(r"@media[^{]+\{", "", style))
            if "button" in s and re.search(r"dorado|c5a059|197,\s*160,\s*89", body, re.I)]
    c("no rule of the stylesheet makes a button gold", gold == [], gold)
    notice = " ".join((ROOT / "NOTICE").read_text(encoding="utf-8").split())
    c("NOTICE: the font and its licence, the SIL Open Font License 1.1", "Lexend 1.007" in notice and "SIL Open Font License" in notice)
    c("NOTICE: the Apache License 2.0 gives no right to use the XAKA and XAKAMOTO trademarks", "XAKA and XAKAMOTO trademarks" in notice)


def words_rules():
    """The words: Sol and Luna, never «HD»; in English, “…” and never
    «…», and the labels of the sheet as printed, in Spanish, with the translation after them."""
    c = lambda n, g, w="": R.check("words", n, g, w)  # noqa: E731
    page = (ROOT / "xaka-recovery.html").read_text(encoding="utf-8")
    start = page.index("  const T = {")
    words = page[start:page.index("\n  };\n", start)]
    es, en = words[:words.index("\n    en: {")], words[words.index("\n    en: {"):]
    c("no text of the page says «HD»: the two kinds are Sol and Luna", not re.search(r"\bHD\b", words))
    c("Sol and Luna are named, in Spanish and in English",
      all(k in es for k in ("cuenta Sol", "cuenta Luna")) and all(k in en for k in ("Sol account", "Luna account")))
    c("the notice of the reserved field, word for word, in each language", 'result_reserved: "%s"' % RESERVED_NOTICE["es"] in es and 'result_reserved: "%s"' % RESERVED_NOTICE["en"] in en)
    c("the English texts use “…”, never «…»", "«" not in en and "»" not in en)
    # Never «Sol» or «Luna» in a title, a button or a label, which the page draws in capitals or may: it would read
    # SOL and LUNA, like Solana or Terra. The texts each one takes, in both languages, and the
    # ones written in the HTML. The tests of the screens check the same on what the browser draws.
    keys = set(re.findall(r'<(?:h1|h2|button|label)\b[^>]*\bdata-t="([a-z_]+)"', page)) | {
        "problem_back_sheets", "problem_back_password", "problem_start_over", "copy", "address_label_single", "address_label_hd"}
    capitals = []
    for part in (es, en):
        for k in sorted(keys):
            m = re.search(r'\n      %s: "([^"]*)",' % k, part)
            if m is None or re.search(r"\b(sol|luna)\b", m.group(1), re.I):
                capitals.append(m.group(1) if m else k + " is not a plain text")
    body = page[page.index("<body>"):page.index("<script")]
    capitals += [x for _, x in re.findall(r"<(h1|h2|button|label)\b[^>]*>(.*?)</\1>", body, re.S) if re.search(r"\b(sol|luna)\b", x, re.I)]
    c("«Sol» and «Luna» are in no title, button or label, which are drawn in capitals (%d texts)" % (2 * len(keys)), capitals == [], capitals)
    labels = ("“Dirección” (Address)", "“Primera dirección para recibir” (First receive address)",
              "“Contraseña de los fragmentos Shamir” (Shamir fragments password)", "“Fragmento Shamir ${idx} de ${total}” (Shamir fragment ${idx} of ${total})")
    c("in English, the sheet's labels as printed, with the translation", all(k in en for k in labels), [k for k in labels if k not in en])
    readme, leeme = (ROOT / "README.md").read_text(encoding="utf-8"), (ROOT / "LEEME.md").read_text(encoding="utf-8")
    c("README.md: “…”, never «…», and never «HD»", "«" not in readme and "»" not in readme and not re.search(r"\bHD\b", readme))
    c("LEEME.md: never «HD»", not re.search(r"\bHD\b", leeme))
    start = page.index("  const T = {")
    words = page[start:page.index("\n  };\n", start)]
    old = [(name, x) for name, s in (("page", words), ("README.md", readme), ("LEEME.md", leeme)) for x in ("la app de XAKA", "the XAKA app") if x in s]
    c("the XAKA Tap app by its name: never «la app de XAKA» nor “the XAKA app”, in the page or in the guides", old == [], old)
    start = page.index("  const PAPER_ES = {")
    es_paper = page[start:page.index("\n  };\n", start)]
    start = page.index("  const PAPER_EN = {")
    en_paper = page[start:page.index("\n  };\n", start)]
    keys = [re.findall(r"^    ([a-z_]+):", x, re.M) for x in (es_paper, en_paper)]
    c("the sheets in the language of the page: the same %d texts in Spanish and in English" % len(keys[0]),
      keys[0] == keys[1] and len(keys[0]) > 20, keys)
    c("no text of the page, of its sheets or of its guides names the firmware",
      not re.search(r"firmware", words + es_paper + en_paper + readme + leeme, re.I))
    c("the foot of the sheets: only this tool is public, github.com/byXAKAMOTO/xaka-shamir-recovery",
      "orgs/byXAKAMOTO" not in page and all(x.count('"https://github.com/byXAKAMOTO/xaka-shamir-recovery"]') == 1 for x in (es_paper, en_paper)))
    c("the guides end their part on making sheets with the note on the versions of the app that restore a Shamir backup",
      "> " + APP_NOTE["en"] in readme and "> " + APP_NOTE["es"] in leeme and "not tested yet" not in readme and "no probado todavía" not in leeme)
    c("the guides give the fingerprint page: xakamoto.com/recuperar/ and /en_us/recover/",
      "https://xakamoto.com/recuperar/" in leeme and "https://xakamoto.com/en_us/recover/" in readme)


def ui_typed_es(page, where):
    """In Spanish: two sheets of the HD demo typed line by line, the address, the password."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    page.goto(PAGE)
    page.click("#b-es")
    look(page, where, "screen of what is needed")
    page.hover("#b-start")
    page.wait_for_timeout(350)
    under = js(page, "() => { const cs = getComputedStyle(document.getElementById('b-start')); return [cs.backgroundColor, cs.color]; }")
    c("a button under the mouse: white with black letters, never gold", under == ["rgb(234, 234, 234)", "rgb(0, 0, 0)"], under)
    page.click("#b-start")
    page.click("#b-type")
    lines = printed_lines(V2[0])
    wrong = lines[5][:1] + ("B" if lines[5][1] != "B" else "C") + lines[5][2:]
    for i, line in enumerate(lines, 1):
        page.fill("#line-%d" % i, wrong if i == 6 else line)
    page.click("#b-type-check")
    c("a mistyped line is named: «La línea 6 está mal copiada»", "La línea 6 está mal copiada" in visible_text(page, "#type-message"))
    look(page, where, "sheet being typed, with a line mistyped")
    page.fill("#line-6", lines[5])
    page.click("#b-type-check")
    c("the first sheet goes in: «Lleva 1 de las 2 hojas»", "Lleva 1 de las 2 hojas" in visible_text(page, "#sheets-count"))
    page.click("#b-sheets-continue")
    c("one sheet of two: «Falta una hoja»", "Falta una hoja" in visible_text(page, "#sheets-message"))
    page.click("#b-type")
    for i, line in enumerate(printed_lines(V2[0]), 1):
        page.fill("#line-%d" % i, line)
    page.click("#b-type-check")
    c("the same sheet again: «ya la ha enseñado»", "ya la ha enseñado" in visible_text(page, "#type-message"))
    page.click("#b-type-cancel")
    page.click("#b-type")
    for i, line in enumerate(printed_lines(V2[2]), 1):
        page.fill("#line-%d" % i, line)
    page.click("#b-type-check")
    c("the second sheet: «Ya tiene las 2 hojas»", "Ya tiene las 2 hojas" in visible_text(page, "#sheets-count"))
    page.click("#b-sheets-continue")
    c("typed sheets ask for the address, as «Primera dirección para recibir»", "Primera dirección para recibir" in visible_text(page, "#address-label"))
    c("and say the account is a Luna: «Sus hojas son de una cuenta Luna»", "Sus hojas son de una cuenta Luna" in visible_text(page, "#address-lead"))
    page.fill("#address-input", V2_ADDRESS[:-1] + "7")
    page.click("#b-address")
    c("a mistyped address is refused before the password", "mal copiada" in visible_text(page, "#address-message"))
    look(page, where, "address, mistyped")
    page.fill("#address-input", V2_ADDRESS)
    page.click("#b-address")
    page.fill("#password-input", "XAKAMOTO DEMO HD ACCOUNT DO NOT FUNDS")
    c("the password counts letters and groups", "31 letras en 7 grupos" in visible_text(page, "#password-count"), visible_text(page, "#password-count"))
    look(page, where, "password")
    page.click("#b-open")
    page.wait_for_selector("#s-problem:not([hidden])", timeout=120000)
    c("a wrong password: «No se ha abierto la cuenta»", "No se ha abierto la cuenta" in visible_text(page, "#problem-body"))
    look(page, where, "screen of a problem")
    page.click("text=Volver a la contraseña")
    page.fill("#password-input", "xakamoto demo hd account do not fund")
    page.click("#b-open")
    c("a password in lower case is refused, not corrected", "minúsculas" in visible_text(page, "#password-message"))
    page.fill("#password-input", V2_PASSWORD)
    page.click("#b-open")
    page.wait_for_selector("#s-result:not([hidden])", timeout=120000)
    secrets = page.locator(".secret").all_inner_texts()
    d, _, tail = recover.recover([recover.parse_share(V2[0].hex()), recover.parse_share(V2[2].hex())], bytes.fromhex(V2_STRETCHED), verbose=False)
    xprv = recover.extended_key(d, tail, True)
    c("the result: «La cuenta está abierta», and below it «Es una cuenta Luna.»",
      [written_text(page, "#result-title"), written_text(page, "#result-kind")] == ["La cuenta está abierta", "Es una cuenta Luna."],
      [written_text(page, "#result-title"), written_text(page, "#result-kind")])
    c("the result: the first address, and that it matches", V2_ADDRESS in visible_text(page, "#result-body") and "Coincide con la de las hojas" in visible_text(page, "#result-body"))
    c("the result: the three descriptors of the SDK, char for char",
      secrets == [descsum_create("tr(%s/<0;1>/*)" % xprv), descsum_create("tr(%s/0/*)" % xprv), descsum_create("tr(%s/1/*)" % xprv)], secrets)
    c("the result: a QR of the descriptor", page.locator("#result-body canvas.qr").count() == 1)
    c("the result: what to do with Sparrow, what was tested and what was not",
      "Edit…" in visible_text(page, "#result-next") and "Sparrow 2.5.6" in visible_text(page, "#result-next") and "El envío no se ha probado" in visible_text(page, "#result-next")
      and "Cuando lo haya enviado todo, no use nunca más esta clave." not in visible_text(page, "#result-next"))
    c("the page never says «moneda», «cobro» or «cobrar»", not any(w in page.locator("body").inner_text().lower() for w in ("moneda", "cobro", "cobrar")))
    look(page, where, "result of a Luna account")
    code = js(page, "() => [...document.querySelectorAll('#result-body p > .mono, #result-next li > .mono')].map((e) => getComputedStyle(e).fontFamily.split(',')[0])")
    c("«<0;1>» in the texts, in the letters of the keys", len(code) == 2 and all("Lexend" not in f for f in code), code)


def ui_photos_en(page, where):
    """In English: sheets read from photos of their QR, a sheet of another account, one that does not fit."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    page.goto(PAGE)
    page.click("#b-en")
    page.click("#b-start")

    def photo(raw, address):
        image = png(qr_matrix(page, qr_text(raw, address)))
        page.set_input_files("#photo-input", files=[{"name": "sheet.png", "mimeType": "image/png", "buffer": image}])
        page.wait_for_timeout(400)
    photo(V2[1], V2_ADDRESS)
    c("a photo of a QR: «You have 1 of the 2 sheets»", "You have 1 of the 2 sheets" in visible_text(page, "#sheets-count"))
    c("the sheet, by its printed title: “Fragmento Shamir 2 de 3” (Shamir fragment 2 of 3)",
      "“Fragmento Shamir 2 de 3” (Shamir fragment 2 of 3)" in visible_text(page, "#sheets-list"), visible_text(page, "#sheets-list"))
    photo(V1[0], V1_ADDRESS)
    c("a sheet of another account is refused", "another account" in visible_text(page, "#sheets-message"))
    other = make_set(2, (777).to_bytes(32, "big"), 0x0A, bytes(32), bytes(32), 2, 3, b"\x09\x09\x09\x09")
    photo(other[0], V2_ADDRESS)
    c("a sheet of another split of the same account is refused", "another split" in visible_text(page, "#sheets-message"))
    photo(V2[1], V2_ADDRESS)
    c("the same sheet twice: «already shown»", "already shown" in visible_text(page, "#sheets-message"))
    bad = bytearray(V2[0])
    bad[40] ^= 0x21
    photo(with_crc(bytes(bad[:108])), V2_ADDRESS)
    photo(V2[2], V2_ADDRESS)
    c("three sheets in: «You have the 2 sheets needed»", "You have the 2 sheets needed" in visible_text(page, "#sheets-count"))
    page.click("#b-sheets-continue")
    page.wait_for_selector("#s-password:not([hidden])")
    c("with a QR, the address is not asked: straight to the password", True)
    page.fill("#password-input", V2_PASSWORD)
    page.click("#b-open")
    page.wait_for_selector("#s-result:not([hidden])", timeout=120000)
    c("the bad sheet is named, and the account opened with the others",
      "The sheet of fragment 1 does not fit" in visible_text(page, "#result-misfits") and V2_ADDRESS in visible_text(page, "#result-body"))
    c("the result: “The account is open”, “It is a Luna account.”, and no «…» on the English screen",
      [written_text(page, "#result-title"), written_text(page, "#result-kind")] == ["The account is open", "It is a Luna account."]
      and not any(q in page.locator("body").inner_text() for q in "«»"), [written_text(page, "#result-title"), written_text(page, "#result-kind")])
    look(page, where, "result in English, with a sheet that does not fit")


def ui_single_typed(page, where):
    """A single-address set, typed, to the WIF: with sheets made here and a password that follows the rule."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    password = "XAKAMOTO TEST SINGLE ADDRESS SET"
    d = bytes.fromhex("A99F6E042A20E16A0F9478158F497B1258D09E741D1CA899A4C2A148716AF3D4")
    address = recover.taproot_address(d)[0]
    try:
        from argon2.low_level import hash_secret_raw  # noqa: F401
        stretched = recover.stretch(password, b"\x10\x03\x04", address)
    except Exception:
        page.goto(PAGE)
        stretched = bytes.fromhex(js(page, "async () => XakaCore.toHex(await XakaCore.stretch('%s', Uint8Array.of(16, 3, 4), '%s'))" % (password, address)))
    ss = make_set(1, d, 0x02, bytes(32), stretched, 2, 3, b"\x5e\x5e\x5e\x5e")
    # On a small laptop: 1024 × 600 is what is left of a 1280 × 800 screen at 125 %, minus the browser.
    page.set_viewport_size({"width": 1024, "height": 600})
    page.goto(PAGE)
    page.click("#b-en")
    look(page, where, "screen of what is needed, on a small laptop (1024 × 600)")
    page.click("#b-start")
    for raw in (ss[2], ss[0]):
        page.click("#b-type")
        for i, line in enumerate(printed_lines(raw), 1):
            page.fill("#line-%d" % i, line.lower())
        page.click("#b-type-check")
    look(page, where, "sheets, on a small laptop")
    page.click("#b-sheets-continue")
    c("a Sol set asks for “Dirección” (Address)", visible_text(page, "#address-label").strip() == "“Dirección” (Address)", visible_text(page, "#address-label"))
    c("and says the account is a Sol: “Your sheets are from a Sol account”", "Your sheets are from a Sol account" in visible_text(page, "#address-lead"))
    look(page, where, "address, on a small laptop")
    page.fill("#address-input", address.upper())
    page.click("#b-address")
    page.fill("#password-input", password)
    look(page, where, "password, on a small laptop")
    page.click("#b-open")
    page.wait_for_selector("#s-result:not([hidden])", timeout=120000)
    secrets = page.locator(".secret").all_inner_texts()
    c("a Sol set: the WIF, tr(WIF)#checksum and wpkh(WIF)#checksum, from lines typed in lower case",
      secrets == [wif(d), descsum_create("tr(%s)" % wif(d)), descsum_create("wpkh(%s)" % wif(d))], secrets)
    body, steps = visible_text(page, "#result-body"), visible_text(page, "#result-next")
    c("its Y is even: one bc1q, recover.py's, whose key is the one above; and no notice, its reserved field is zero",
      recover.sol_segwit(d)[0][0] in body and len(recover.sol_segwit(d)) == 1 and "Its private key is the one above, the one from your sheets." in body
      and "two addresses that start with bc1q" not in body and RESERVED_NOTICE["en"] not in visible_text(page, "#s-result"), body[-300:])
    c("the steps: also for the bc1q, with Native Segwit (P2WPKH); and no note that they were not tried in Sparrow, only that sending was not",
      all(x in steps for x in ("For a bc1q address:", "Native Segwit (P2WPKH)", "Sending was not tested."))
      and "have not been tested in Sparrow" not in steps, steps[-300:])
    c("the XAKA Tap app by its name; and the end of step 7, never use this key again, after the steps of the bc1q",
      "the XAKA Tap app" in body and "the XAKA app" not in body and "Press Create Transaction and send it." in steps and "From then on, never use this key" not in steps
      and 0 <= steps.find("For a bc1q address:") < steps.find("Once you have sent everything, never use this key again.") < steps.find("These steps were tested"), steps[-400:])
    c("the result: “The account is open”, and below it “It is a Sol account.”",
      [written_text(page, "#result-title"), written_text(page, "#result-kind")] == ["The account is open", "It is a Sol account."],
      [written_text(page, "#result-title"), written_text(page, "#result-kind")])
    look(page, where, "result of a Sol account, on a small laptop")
    page.set_viewport_size({"width": 1280, "height": 720})


def ui_open_typed(page, where, lang, raws, address, password, screen):
    """The other way, typed as printed: the sheets given, their address and the password, to the result."""
    page.goto(PAGE)
    page.click("#b-" + lang)
    page.click("#b-start")
    for raw in raws:
        page.click("#b-type")
        for i, line in enumerate(printed_lines(raw), 1):
            page.fill("#line-%d" % i, line)
        page.click("#b-type-check")
    page.click("#b-sheets-continue")
    page.fill("#address-input", address)
    page.click("#b-address")
    page.fill("#password-input", password)
    page.click("#b-open")
    page.wait_for_selector("#s-result:not([hidden])", timeout=120000)
    look(page, where, screen)


def ui_sol_reserved(page, where):
    """The sheets of a Sol whose reserved field is not zero, typed, in both languages: the account opens, and one notice."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    e, want = RESERVED["inputs"], RESERVED["result"]
    d = bytes.fromhex(e["d"])
    raws = [bytes.fromhex(f["hex_110"]) for f in RESERVED["shares"]]
    for lang, two, title, bc1q_title, own_key, last in (
            ("es", [raws[2], raws[0]], "La cuenta está abierta", "La dirección bc1q", "Su clave privada es la de arriba, la de sus hojas.",
             "Cuando lo haya enviado todo, no use nunca más esta clave."),
            ("en", [raws[0], raws[1]], "The account is open", "The bc1q address", "Its private key is the one above, the one from your sheets.",
             "Once you have sent everything, never use this key again.")):
        ui_open_typed(page, where, lang, two, e["address"], e["password"], "result of a Sol with the reserved field not zero, " + lang)
        c("%s, the reserved field not zero: the account opens, and the notice, word for word, is the only one" % lang,
          written_text(page, "#result-title") == title and page.locator("#result-misfits .warn").all_inner_texts() == [RESERVED_NOTICE[lang]],
          page.locator("#result-misfits").inner_text())
        secrets = page.locator(".secret").all_inner_texts()
        c("%s: its WIF, tr(WIF) and wpkh(WIF), and nothing else" % lang, secrets == [wif(d), want["descriptor"], want["bc1q_descriptor"]], secrets)
        body, steps = visible_text(page, "#result-body"), visible_text(page, "#result-next")
        c("%s: its two addresses, the one of its sheets and its bc1q, whose key is the one above; one title and one QR" % lang,
          want["address"] in body and want["bc1q"] in body and own_key in body and page.locator("#result-body h2").all_inner_texts() == [bc1q_title]
          and page.locator("#result-body canvas.qr").count() == 1, body[-400:])
        c("%s: the steps of its two addresses, and then, never use this key again" % lang,
          0 <= steps.find("Taproot (P2TR)") < steps.find("Native Segwit (P2WPKH)") < steps.find(last), steps[-400:])


def ui_sol_odd_en(page, where):
    """The reference vectors' sheets of a Sol from a WIF whose Y is odd, typed, in English: its two bc1q, FORMAT.md's."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    v = [x for x in IDA if x["name"] == "sol-wif-2of3"][0]
    e = v["inputs"]
    d = bytes.fromhex(e["d"])
    raws = [bytes.fromhex(f["hex_110"]) for f in v["shares"]]
    ui_open_typed(page, where, "en", raws[:2], e["address"], e["password"], "result of a Sol whose Y is odd, in English")
    secrets = page.locator(".secret").all_inner_texts()
    c("a Sol whose Y is odd, FORMAT.md's: its WIF and tr(WIF); the WIF of n − d and its wpkh(); and wpkh() of the WIF as it is",
      e["d"].upper() == FORMAT_SOL["d"] and secrets == [FORMAT_SOL["wif"], descsum_create("tr(%s)" % FORMAT_SOL["wif"]),
                                                         wif(recover.even_key(d)), FORMAT_SOL["wpkh_xaka"], FORMAT_SOL["wpkh_own"]], secrets)
    body = visible_text(page, "#result-body")
    first, second = body.find(FORMAT_SOL["bc1q_xaka"]), body.find(FORMAT_SOL["bc1q_own"])
    c("its two bc1q, first the one a XAKA shows, and what each one is; and no notice",
      0 <= first < second and "This key has two addresses that start with bc1q" in body and "the one of the wallet the key came from" in body
      and RESERVED_NOTICE["en"] not in visible_text(page, "#s-result") and not any(q in page.locator("body").inner_text() for q in "«»"), body[-400:])
    c("one QR: the WIF", page.locator("#result-body canvas.qr").count() == 1)
    steps = visible_text(page, "#result-next")
    c("the XAKA Tap app by its name; and never use this key again, after the steps of the bc1q",
      "the XAKA Tap app" in body and "the XAKA app" not in body
      and 0 <= steps.find("For a bc1q address:") < steps.find("Once you have sent everything, never use this key again.") < steps.find("These steps were tested"), steps[-400:])


def ui_camera(exe, where, pw):
    """The camera: Chromium's fake camera shows a sheet's QR, and the page reads it."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    with tempfile.TemporaryDirectory() as tmp:
        browser = launch(pw, exe)
        page = browser.new_page()
        page.goto(PAGE)
        matrix = qr_matrix(page, qr_text(V2[1], V2_ADDRESS))
        browser.close()
        video = os.path.join(tmp, "sheet.y4m")
        y4m(matrix, video)
        browser = launch(pw, exe, "--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream",
                         "--use-file-for-fake-video-capture=" + video)
        page = browser.new_page()
        page.goto(PAGE)
        page.click("#b-es")
        page.click("#b-start")
        page.click("#b-camera")
        try:
            # A selector, not wait_for_function: that one evaluates a string, and the page's CSP forbids eval.
            page.wait_for_selector("#sheets-list li", timeout=20000)
            got = visible_text(page, "#sheets-list")
        except Exception as e:
            got = "nothing: %s" % (visible_text(page, "#sheets-message") or e)
        c("the camera reads a sheet's QR: «Fragmento Shamir 2 de 3 · leído del QR»", "Fragmento Shamir 2 de 3" in got, got)
        c("and the camera is stopped after it", page.locator("#camera-panel").is_hidden())
        browser.close()


# ------------------------------------------------------------------------ the other way, on the screen
# The sheets go to a capture instead of the printer: window.print() keeps what #print-area holds while it is
# called. Then each job is laid out as the printer gets it (print media, page.pdf) and read back: its QR by jsQR,
# its 22 lines, recover.py opening the sheets, and the page itself, by photos of the QR it printed.
CAPTURE_PRINT = """() => { window.__printed = []; window.print = () => {
  const area = document.getElementById('print-area');
  window.__printed.push({ title: document.title, printing: document.body.classList.contains('printing'),
                          pages: [...area.children].map((p) => p.outerHTML) });
}; }"""
PAPER_JS = r"""(pages) => {
  const area = document.getElementById('print-area');
  area.innerHTML = pages.join('');
  document.body.classList.add('printing');
  const mm = (px) => Math.round(px * 25.4 / 96 * 100) / 100;
  const read = (svg) => {
    if (!svg) return null;
    const n = Number(svg.getAttribute('viewBox').split(' ')[2]), d = svg.querySelector('path').getAttribute('d');
    const s = 6, b = 4, size = (n + 2 * b) * s, c = document.createElement('canvas');
    c.width = c.height = size;
    const x = c.getContext('2d');
    x.fillStyle = '#fff'; x.fillRect(0, 0, size, size);
    x.setTransform(s, 0, 0, s, b * s, b * s); x.fillStyle = '#000'; x.fill(new Path2D(d));
    const found = jsQR(x.getImageData(0, 0, size, size).data, size, size);
    return { n, d, text: found ? found.data : null, mm: mm(svg.getBoundingClientRect().width) };
  };
  return [...area.querySelectorAll('.paper')].map((p) => {
    const body = p.querySelector('.paper-body'), last = body.lastElementChild, r = p.getBoundingClientRect();
    const logo = p.querySelector('.paper-logo svg'), l = logo && logo.getBoundingClientRect();
    return {
      text: p.innerText, mm: [mm(r.width), mm(r.height)],
      overflow: p.scrollHeight > p.clientHeight + 1 || last.getBoundingClientRect().bottom > body.getBoundingClientRect().bottom + 0.5,
      logo: logo ? { width: mm(l.width), letters: mm(l.height), above: mm(l.top - r.top) - 20, below: mm(body.getBoundingClientRect().top - l.bottom),
                     ink: logo.querySelector('path').getAttribute('fill') } : null,
      number: p.querySelector('.paper-page').textContent,
      lines: [...p.querySelectorAll('.paper-v')].map((s) => s.textContent),
      qr: read(p.querySelector('svg.paper-qr')), program: read(p.querySelector('svg.paper-qr-small')),
      weights: [...new Set([...p.querySelectorAll('*')].map((e) => getComputedStyle(e).fontWeight))].sort(),
      fonts: [...new Set([...p.querySelectorAll('p, span')].map((e) => getComputedStyle(e).fontFamily.split(',')[0].replace(/"/g, '')))].sort(),
    };
  });
}"""


def qr_from_path(n, d):
    """The modules of a QR the page drew as a path, one rectangle per run of dark modules."""
    m = [[False] * n for _ in range(n)]
    for c0, r, run in re.findall(r"M(\d+) (\d+)h(\d+)v1h-\d+z", d):
        for col in range(int(c0), int(c0) + int(run)):
            m[int(r)][col] = True
    return m


def ida_jobs(page):
    return js(page, "() => window.__printed")


def ida_paper(page, where, job, name, lang="es"):
    """One job as the printer gets it: pages of A4 that hold what they carry, and a PDF of as many pages."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    page.emulate_media(media="print")
    pages = js(page, PAPER_JS, job["pages"])
    pdf = page.pdf(prefer_css_page_size=True)
    page.emulate_media(media="screen")
    js(page, "() => { document.getElementById('print-area').replaceChildren(); document.body.classList.remove('printing'); }")
    count = pdf.count(b"/Type /Page") - pdf.count(b"/Type /Pages")
    sizes = re.findall(rb"/MediaBox \[0 0 ([\d.]+) ([\d.]+)\]", pdf)
    c("%s: %d page(s) of A4, 210 x 297 mm, each holding what it carries, and a PDF of as many A4 pages" % (name, len(pages)),
      all(p["mm"] == [210, 297] and not p["overflow"] for p in pages) and count == len(pages) and len(sizes) == count
      and all(abs(float(w) - 595.28) < 1.5 and abs(float(h) - 841.89) < 1.5 for w, h in sizes),
      (count, [(p["mm"], p["overflow"]) for p in pages], sizes[:2]))
    first = pages[0]["logo"] or {}
    c("%s: the logo on its first page only, 105 mm wide, two heights of its letters of air above and below, in the ink of the app's sheets" % name,
      abs(first.get("width", 0) - 105) < 0.1 and abs(first["above"] - 2 * first["letters"]) < 0.1 and abs(first["below"] - 2 * first["letters"]) < 0.1
      and first["ink"] == "#120F08" and all(p["logo"] is None for p in pages[1:]), [p["logo"] for p in pages])
    numbers = [p["number"] for p in pages]
    label, of = ("Código abierto", "%d de %d") if lang == "es" else ("Open source", "%d of %d")
    c("%s: the foot on every page, its «%s» only of this tool, and «%s» under it when there is more than one"
      % (name, label, of % (1, 2)),
      all(p["text"].count(label) == 1 and "https://github.com/byXAKAMOTO/xaka-shamir-recovery" in p["text"] and "orgs/byXAKAMOTO" not in p["text"]
          for p in pages)
      and numbers == ([of % (i + 1, len(pages)) for i in range(len(pages))] if len(pages) > 1 else [""]), numbers)
    c("%s: Lexend at 300, 400, 500 and 700, and a monospaced font only for the values" % name,
      all(set(p["weights"]) <= {"300", "400", "500", "700"} and "Lexend" in p["fonts"] for p in pages), [(p["weights"], p["fonts"]) for p in pages])
    return pages


def ida_fragment(page, where, pages, i, m, n, address, kind, printed, lang="es"):
    """A fragment sheet, read back as a XAKA reads it: the same share in its QR and in its 22 lines. In the language
    of the page, with the addresses it prints, as (label, address), in their order."""
    c = lambda nm, g, w="": R.check(where, nm, g, w)  # noqa: E731
    text = re.sub(r"\s+", " ", " ".join(p["text"] for p in pages))
    program = next((p["program"] for p in pages if p["program"]), None) or {}
    lines = pages[0]["lines"]
    raw = base64.b32decode("".join(line[:8] for line in lines)) if len(lines) == 22 else b""
    c("sheet %d of %d: its 22 lines, each with its check character, and its QR, jsQR-read: the same share" % (i, m),
      len(raw) == 110 and printed_lines(raw) == lines and pages[0]["qr"]["text"] == qr_text(raw, address)
      and raw[1:3] == bytes([n, m]) and raw[7] == i and raw[105:108] == b"\x10\x03\x04", (pages[0]["qr"]["text"] or "")[:60])
    if lang == "es":
        name, date, other = "in Spanish, as the app prints it", r"Impresa el \d{4}/\d{2}/\d{2} con XAKA Shamir recovery", r"Shamir fragment|Open source|Printed on|Bearer"
        want = ("Fragmento Shamir %d de %d" % (i, m), "Con %d de ellas, cualesquiera" % n, "hacen falta %d hojas" % n, "«Restaurar backup Shamir»")
    else:
        name, date = "in English, the language of the page", r"Printed on \d{1,2} (%s) \d{4} with XAKA Shamir recovery" % MONTHS
        other = r"Fragmento|Dirección|Impresa|Código abierto|Contraseña|Portador"
        want = ("Shamir fragment %d of %d" % (i, m), "With any %d of them" % n, "takes %d sheets" % n, "“Restore a Shamir backup”")
    shown = [label + " " + value for label, value in printed]
    c("sheet %d of %d: %s: «%s», «%s», %s, the date, and no word of the other language"
      % (i, m, name, want[0], kind, " and ".join("«%s»" % s for s in shown)),
      all(k in text for k in want + (kind,) + tuple(shown)) and [text.index(s) for s in shown] == sorted(text.index(s) for s in shown)
      and re.search(date, text) is not None and re.search(other, text) is None, text[:300])
    c("sheet %d of %d: the QR of the program opens github.com/byXAKAMOTO/xaka-shamir-recovery, and the QR of the share is 187 pt wide" % (i, m),
      program.get("text") == "https://github.com/byXAKAMOTO/xaka-shamir-recovery" and abs(pages[0]["qr"]["mm"] - 65.97) < 0.1,
      (program.get("text"), pages[0]["qr"]["mm"]))
    return raw


def ida_stretch(page, password, address):
    try:
        from argon2.low_level import hash_secret_raw  # noqa: F401
        return recover.stretch(password, b"\x10\x03\x04", address)
    except Exception:
        return bytes.fromhex(js(page, "async ([p, a]) => XakaCore.toHex(await XakaCore.stretch(p, Uint8Array.of(16, 3, 4), a))", [password, address]))


def ida_key_refusals(page, where, box, cases):
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    for name, typed, want in cases:
        page.fill(box, typed)
        page.click("#b-ida-key")
        got = visible_text(page, "#ida-key-message")
        c("refused, %s: «%s»" % (name, want[:60]), want in got and page.is_visible("#s-ida-key"), got)


def ui_ida_phrase_es(page, where):
    """The other way, in Spanish: a seed phrase with its passphrase to the sheets of a Luna, 3 of 4, printed one by
    one, and read back: by recover.py, and by this same page from photos of the QR codes it printed."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    rng = random.Random(1210)
    bip86 = ["abandon"] * 11 + ["about"]
    page.goto(PAGE)
    page.click("#b-es")
    c("the screen of what is needed offers the sheets for a XAKA", "Hacer hojas para un XAKA" in written_text(page, "#b-ida"))
    page.click("#b-ida")
    c("the warning, word for word: «Esta clave ya ha estado fuera de un XAKA. Un XAKA la guardará, pero no podrá decir que nació en su chip.»",
      "Esta clave ya ha estado fuera de un XAKA. Un XAKA la guardará, pero no podrá decir que nació en su chip." in visible_text(page, "#s-ida-intro .warn"))
    first = visible_text(page, "#s-ida-intro ol li:first-child")
    c("what is needed, first: «Un ordenador de confianza, sin programas que no conozca…»", first == COMPUTER["es"], first)
    look(page, where, "screen of the sheets for a XAKA")
    page.click("#b-ida-phrase")
    page.fill("#ida-words", " ".join(bip86[:5]))
    c("the words are counted as they are typed: «Lleva 5 palabras.»", visible_text(page, "#ida-words-count") == "Lleva 5 palabras.", visible_text(page, "#ida-words-count"))
    bad = next(w for w in ([bip86[(k + j) % 12] for j in range(12)] for k in range(1, 12)) if py_recognize(w)["kind"] == "not_a_phrase")
    ida_key_refusals(page, where, "#ida-words", [
        ("eleven words", " ".join(bip86[:11]), "Ha escrito 11 palabras, y una frase semilla tiene 12, 15, 18, 21 o 24."),
        ("a word in no list", " ".join(bip86[:10] + ["abandonn", "about"]), "«abandonn» no está en ninguna lista de palabras."),
        ("words that make no phrase", " ".join(bad), "Estas palabras no forman una frase semilla válida"),
    ])
    look(page, where, "seed phrase, refused")
    spanish_italian = sorted(set(LIST_KEYS["spanish"]) & set(LIST_KEYS["italian"]))
    while True:
        words = [rng.choice(spanish_italian) for _ in range(12)]
        r = py_recognize(words)
        if r["kind"] == "phrase" and len(r["found"]) == 2 and not r["sameAccount"]:
            break
    page.fill("#ida-words", " ".join(w.upper() for w in words))
    page.click("#b-ida-key")
    c("a phrase in Spanish and in Italian, two accounts: the person chooses the language",
      "Estas palabras valen en dos idiomas" in visible_text(page, "#ida-choices") and page.locator("#ida-choices input[type=radio]").count() == 2
      and page.is_visible("#s-ida-key"))
    look(page, where, "seed phrase in two languages")
    page.check("#ida-choices input[value=italian]")
    page.click("#b-ida-key")
    italian = next(f["sentence"] for f in r["found"] if f["language"] == "italian")
    want = py_account(py_seed(italian))
    c("in Italian: «Frase semilla en italiano.», its fingerprint and its first address",
      all(k in visible_text(page, "#ida-check-body") for k in ("Frase semilla en italiano.", want["fp"], want["address"])), visible_text(page, "#ida-check-body")[:200])
    page.click("#b-ida-check-no")
    c("«No coincide: volver» goes back to the words, still there", page.is_visible("#s-ida-key") and page.input_value("#ida-words") == " ".join(w.upper() for w in words))
    page.fill("#ida-words", " ".join(bip86))
    page.check("#ida-has-passphrase")
    page.fill("#ida-passphrase", "TREZOR")
    page.fill("#ida-passphrase-again", "TREZOX")
    page.click("#b-ida-key")
    c("two passphrases that differ are refused", "Las dos passphrases no son iguales" in visible_text(page, "#ida-key-message"), visible_text(page, "#ida-key-message"))
    page.fill("#ida-passphrase-again", "TREZOR")
    page.click("#b-ida-key")
    want = py_account(py_seed(" ".join(bip86), "TREZOR"))
    body = visible_text(page, "#ida-check-body")
    c("the BIP86 phrase with the passphrase TREZOR: a Luna, in English, its fingerprint and first address, what the sheets keep, and no firmware",
      all(k in body for k in ("Es una cuenta Luna.", "Frase semilla en inglés.", want["fp"], want["address"], "m/86'/0'/0'",
                              "Las hojas no guardan su frase semilla: guardan sólo la clave de esta cuenta"))
      and "firmware" not in body.lower(), body[:300])
    look(page, where, "check of a Luna")
    page.click("#b-ida-check-yes")
    page.select_option("#ida-m", "4")
    page.select_option("#ida-n", "3")
    c("how many sheets: «Se imprimirán 4 hojas. Con 3 cualesquiera se reconstruye la cuenta; con menos, nada.»",
      visible_text(page, "#ida-split-summary") == "Se imprimirán 4 hojas. Con 3 cualesquiera se reconstruye la cuenta; con menos, nada."
      and page.locator("#ida-n option").count() == 3, visible_text(page, "#ida-split-summary"))
    look(page, where, "how many sheets")
    page.click("#b-ida-split")
    js(page, CAPTURE_PRINT)
    for typed, again, said in [("ABC DEF", "ABC DEF", "al menos 24 caracteres, y la suya tiene 7"),
                               ("XAKA PRUEBA DE LA IDA CON HOJAS", "XAKA PRUEBA DE LA IDA CON HOJA", "Las dos no son iguales"),
                               ("xaka prueba de la ida con hojas", "xaka prueba de la ida con hojas", "minúscula"),
                               ("XAKAPRUEBADELAIDACONHOJAS", "XAKAPRUEBADELAIDACONHOJAS", "al menos tres palabras")]:
        page.fill("#ida-pw", typed)
        page.fill("#ida-pw-again", again)
        page.click("#b-ida-make")
        got = visible_text(page, "#ida-pw-message")
        c("a password refused before anything is made: «%s»" % said, said in got and page.is_visible("#s-ida-password"), got)
    page.click("#b-ida-pw-sheet")
    c("its sheet is not printed for a password that is refused: the refusal is said again",
      ida_jobs(page) == [] and "al menos tres palabras" in visible_text(page, "#ida-pw-message"), visible_text(page, "#ida-pw-message"))
    page.click("#b-ida-propose")
    password = page.input_value("#ida-pw")
    c("«Proponerme una»: five groups of four capitals, in both boxes, shown, and the rules met",
      re.fullmatch(r"[A-Z]{4}( [A-Z]{4}){4}", password) is not None and page.input_value("#ida-pw-again") == password
      and page.get_attribute("#ida-pw", "type") == "text" and page.locator(".rules li.met").count() == 3
      and visible_text(page, "#ida-pw-count") == "Lleva 5 palabras y 20 letras.", password)
    look(page, where, "password of the sheets")
    page.click("#b-ida-pw-sheet")
    jobs = ida_jobs(page)
    pw_pages = ida_paper(page, where, jobs[0], "the password sheet") if jobs else []
    pw_text = "\n".join(p["text"] for p in pw_pages)
    c("the password sheet: its job named as the app names it, one page, blank, only the count: «Esta contraseña tiene 5 palabras y 20 letras.»",
      len(jobs) == 1 and jobs[0]["title"] == "Hoja de la contraseña de los fragmentos Shamir" and jobs[0]["printing"]
      and len(pw_pages) == 1 and "Esta contraseña tiene 5 palabras y 20 letras." in pw_text and "Contraseña de los fragmentos Shamir" in pw_text
      and password not in pw_text and re.search(r"[A-Z]{4}( [A-Z]{4}){4}", pw_text) is None, [j["title"] for j in jobs])
    page.click("#b-ida-make")
    page.wait_for_selector("#s-ida-sheets:not([hidden])", timeout=240000)
    c("made: the words, the passphrase and the password are out of their boxes",
      [page.input_value(s) for s in ("#ida-words", "#ida-passphrase", "#ida-passphrase-again", "#ida-pw", "#ida-pw-again")] == [""] * 5)
    c("«Son 4 hojas, y con 3 cualesquiera se reconstruye la cuenta.», each with its own button",
      "Son 4 hojas, y con 3 cualesquiera se reconstruye la cuenta." in visible_text(page, "#ida-sheets-lead")
      and page.locator("#ida-sheets-list button").count() == 4)
    note = js(page, "() => { const a = document.getElementById('ida-after'), s = document.querySelector('#s-ida-sheets [data-t=ida_app_note]');"
                    " return s && (a.compareDocumentPosition(s) & Node.DOCUMENT_POSITION_FOLLOWING) ? s.textContent : null; }")
    c("the sheets checked: «Antes de enseñarle nada, esta página ha releído lo que va a imprimir de cada hoja, el texto de su QR y sus 22 líneas…»; and under «Lo siguiente», the note",
      "Antes de enseñarle nada, esta página ha releído lo que va a imprimir de cada hoja, el texto de su QR y sus 22 líneas" in visible_text(page, "#s-ida-sheets")
      and note == APP_NOTE["es"], note)
    look(page, where, "sheets to print")
    for i in (1, 2, 3, 4, 2):
        page.click("#b-ida-print-%d" % i)
    c("a sheet asked for twice: «Ya pidió esta hoja antes…», and every row says it was sent",
      "Ya pidió esta hoja antes" in visible_text(page, "#ida-sheets-message")
      and all("Enviada a imprimir" in visible_text(page, "#ida-printed-%d" % i) for i in range(1, 5)))
    state = js(page, "() => [document.title, document.body.classList.contains('printing'), document.getElementById('print-area').childElementCount]")
    c("after printing, the sheet leaves the page: the title back, no sheet in it", state == ["XAKA · Recuperar una cuenta", False, 0], state)
    jobs = ida_jobs(page)[1:]
    c("one job per sheet, named as the app names it: «Fragmento Shamir 1 de 4»…",
      [j["title"] for j in jobs] == ["Fragmento Shamir %d de 4" % i for i in (1, 2, 3, 4, 2)] and all(j["printing"] for j in jobs), [j["title"] for j in jobs])
    raws, photos = [], []
    for i, job in enumerate(jobs[:4], 1):
        pages = ida_paper(page, where, job, "sheet %d of 4" % i)
        raws.append(ida_fragment(page, where, pages, i, 4, 3, want["address"], "XAKA Portador Luna", [("Primera dirección para recibir", want["address"])]))
        photos.append(png(qr_from_path(pages[0]["qr"]["n"], pages[0]["qr"]["d"])))
    c("the four sheets: one split, its four shares", len({r[3:7] for r in raws}) == 1 and sorted(r[7] for r in raws) == [1, 2, 3, 4] and len(set(raws)) == 4)
    stretched = ida_stretch(page, password, want["address"])
    opened = []
    for group in ((0, 1, 2), (1, 2, 3), (3, 0, 2)):
        o = recover.recover([recover.parse_share(base64.b32encode(raws[k]).decode()) for k in group], stretched, verbose=False)
        opened.append((o[0].hex(), o[1], o[2].hex()))
    c("recover.py opens the printed sheets, any 3 of the 4: the key and chain code of m/86'/0'/0' of that phrase and passphrase",
      opened == [(want["k"], 0x0A, want["c"])] * 3, opened[:1])
    page.goto(PAGE)
    page.click("#b-es")
    first = visible_text(page, "#s-intro ol li:first-child")
    c("the recovery's list of what is needed starts with the same computer", first == COMPUTER["es"], first)
    page.click("#b-start")
    for image in photos[1:]:
        page.set_input_files("#photo-input", files=[{"name": "hoja.png", "mimeType": "image/png", "buffer": image}])
        page.wait_for_timeout(400)
    page.click("#b-sheets-continue")
    page.wait_for_selector("#s-password:not([hidden])")
    page.fill("#password-input", password)
    page.click("#b-open")
    page.wait_for_selector("#s-result:not([hidden])", timeout=240000)
    c("and this same page reads them back: photos of the QR codes it printed, the password, and the account opens with its address",
      want["address"] in visible_text(page, "#result-body") and written_text(page, "#result-kind") == "Es una cuenta Luna.", written_text(page, "#result-kind"))
    c("at the end of the recovery too, the note: «Con Restaurar backup Shamir, en las versiones de la app XAKA Tap que lo incluyan…»",
      APP_NOTE["es"] in visible_text(page, "#s-result"), visible_text(page, "#s-result")[-300:])


def ui_ida_wif_en(page, where):
    """The other way, in English: the reference vectors' WIF, whose Y is odd, to the sheets of a Sol, 2 of 2, printed in English, the
    language of the page, each with its two addresses."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    sol = IDA[0]["inputs"]
    page.goto(PAGE)
    page.click("#b-en")
    page.click("#b-ida")
    c("the warning, in English: “This key has already been outside a XAKA…”",
      "This key has already been outside a XAKA. A XAKA will keep it, but it will not be able to say that it was born in its chip." in visible_text(page, "#s-ida-intro .warn"))
    first = visible_text(page, "#s-ida-intro ol li:first-child")
    c("what is needed, first: “A computer you trust, with no programs you do not know…”", first == COMPUTER["en"], first)
    page.click("#b-ida-wif")
    ida_key_refusals(page, where, "#ida-xkey", [
        ("nothing typed", " ", "Type the WIF."),
        ("a mistyped WIF", swapped(sol["wif"], 20), "The WIF is mistyped: at least one character is not its own."),
        ("a WIF of the test network", WIF_ONE_TESTNET, "That key is of the Bitcoin test network."),
        ("an xprv in the box of the WIF", SDK_XPRV, "That is not a WIF. A WIF starts with K, L or 5."),
        ("characters no WIF has", "L5dpYkn9wZsJK7tkRnMvbQe1x9CnziRUfGeiTvxzRAgTumNGoX6O", "which cannot be in a WIF"),
    ])
    look(page, where, "WIF, refused")
    page.fill("#ida-xkey", "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ")
    page.click("#b-ida-key")
    c("an uncompressed WIF: “This WIF is of an uncompressed key…”", "This WIF is of an uncompressed key" in visible_text(page, "#ida-check-body"))
    page.click("#b-ida-check-no")
    page.fill("#ida-xkey", "  " + sol["wif"] + "\n")
    page.click("#b-ida-key")
    body = visible_text(page, "#ida-check-body")
    piece, own, only = sol["bc1q_on_the_card (02 || x, it keeps n - d)"], sol["bc1q_of_the_wif (03 || x)"], "Your XAKA will only see the money at these two addresses."
    c("the reference vectors' WIF, Y odd: the bc1q the XAKA will show and the bc1p of the sheets, “Your XAKA will only see the money at these two addresses…”"
      ", and the WIF's own bc1q with its warning",
      all(k in body for k in ("It is a Sol account, without the lock.", piece, own, "The XAKA will not see that address", sol["address"], only))
      and body.index(piece) < body.index(sol["address"]) < body.index(only) < body.index(own), body[:300])
    look(page, where, "check of a Sol whose Y is odd")
    page.click("#b-ida-check-yes")
    page.select_option("#ida-m", "2")
    c("2 of 2: “2 sheets will be printed. Any 2 of them rebuild the account; with fewer, nothing.”",
      visible_text(page, "#ida-split-summary") == "2 sheets will be printed. Any 2 of them rebuild the account; with fewer, nothing.", visible_text(page, "#ida-split-summary"))
    page.click("#b-ida-split")
    js(page, CAPTURE_PRINT)
    password = "XAKA TEST SOL FROM A WIF"
    page.fill("#ida-pw", password)
    page.fill("#ida-pw-again", password)
    c("the rules met and the count: “You have typed 6 words and 19 letters.”",
      page.locator(".rules li.met").count() == 3 and visible_text(page, "#ida-pw-count") == "You have typed 6 words and 19 letters.", visible_text(page, "#ida-pw-count"))
    look(page, where, "password of the sheets, in English")
    page.click("#b-ida-make")
    page.wait_for_selector("#s-ida-sheets:not([hidden])", timeout=240000)
    c("the sheets by their names, in English: “Shamir fragment 1 of 2”; and under “Next”, the note on the versions of the app that restore them",
      "Shamir fragment 1 of 2" in visible_text(page, "#ida-sheets-list") and "Fragmento" not in visible_text(page, "#ida-sheets-list")
      and page.locator("#ida-sheets-language").count() == 0 and APP_NOTE["en"] in visible_text(page, "#s-ida-sheets"), visible_text(page, "#ida-sheets-list"))
    look(page, where, "sheets to print, in English")
    page.click("#b-ida-print-1")
    page.click("#b-ida-print-2")
    page.click("#b-ida-pw-sheet-2")
    jobs = ida_jobs(page)
    c("three jobs, in English: “Shamir fragment 1 of 2”, “Shamir fragment 2 of 2” and “Shamir fragments password sheet”",
      [j["title"] for j in jobs] == ["Shamir fragment 1 of 2", "Shamir fragment 2 of 2", "Shamir fragments password sheet"], [j["title"] for j in jobs])
    raws = []
    for i, job in enumerate(jobs[:2], 1):
        pages = ida_paper(page, where, job, "sheet %d of 2 of a Sol" % i, "en")
        raws.append(ida_fragment(page, where, pages, i, 2, 2, sol["address"], "Sol Bearer XAKA",
                                 [("Receive address", piece), ("Address to check the sheets", sol["address"])], "en"))
    pw_text = "\n".join(p["text"] for p in ida_paper(page, where, jobs[2], "the password sheet of a Sol", "en"))
    c("its password sheet, in English: “This password has 6 words and 19 letters.”, and not the password",
      "This password has 6 words and 19 letters." in pw_text and "Shamir fragments password" in pw_text
      and "Contraseña" not in pw_text and password not in pw_text)
    o = recover.recover([recover.parse_share(base64.b32encode(r).decode()) for r in raws], ida_stretch(page, password, sol["address"]), verbose=False)
    c("recover.py opens them: the key of the WIF, flags 0x00, the reserved bytes at zero",
      (o[0].hex(), o[1], o[2].hex()) == (sol["d"], 0, "00" * 32) and raws[0][0] == 1, (o[0].hex(), o[1]))


def ui_ida_xprv(page, where):
    """The other way from an xprv: the account m/86'/0'/0' and only it, each other key refused with its reason."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    k, cc = bytes.fromhex(BIP86_K), bytes.fromhex(BIP86_C)
    public = recover._ser_p(recover._pmul(recover._G, int.from_bytes(k, "big")))
    page.goto(PAGE)
    page.click("#b-es")
    page.click("#b-ida")
    page.click("#b-ida-xprv")
    ida_key_refusals(page, where, "#ida-xkey", [
        ("nothing typed", "", "Escriba la xprv de la cuenta."),
        ("the xpub of the account", xkey(recover.XPUB, 3, recover.HARDENED, cc, public), "Eso es una xpub"),
        ("a master xprv", xkey(recover.XPRV, 0, 0, cc, b"\x00" + k), "Esa xprv es la maestra"),
        ("the xprv of the account 1'", xkey(recover.XPRV, 3, recover.HARDENED + 1, cc, b"\x00" + k), "no es la de una cuenta m/86'/0'/0'"),
        ("a zprv", xkey(0x04B2430C, 3, recover.HARDENED, cc, b"\x00" + k), "Esa clave empieza por zprv"),
        ("a tprv", xkey(recover.TPRV, 3, recover.HARDENED, cc, b"\x00" + k), "red de pruebas"),
        ("a mistyped xprv", swapped(SDK_XPRV, 30), "La xprv está mal copiada"),
    ])
    look(page, where, "xprv, refused")
    page.fill("#ida-xkey", SDK_XPRV)
    page.click("#b-ida-key")
    body = visible_text(page, "#ida-check-body")
    c("the xprv of m/86'/0'/0' of the BIP86 vectors: a Luna and its first address, and no fingerprint, which an xprv does not carry",
      "Es una cuenta Luna." in body and IDA[1]["inputs"]["address"] in body and "Huella" not in body, body[:200])


def no_network_and_nothing_kept(page, where, requests):
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    page.goto(PAGE)
    r = js(page, """async () => { let fetched = 'no';
        try { await fetch('https://xakamoto.com/'); fetched = 'yes'; } catch (e) { fetched = 'blocked'; }
        const img = new Image(); img.src = 'https://xakamoto.com/favicon.ico';
        await new Promise((ok) => setTimeout(ok, 300));
        return { fetched, cookie: document.cookie, local: (() => { try { return localStorage.length; } catch (e) { return 'none'; } })(),
                 session: (() => { try { return sessionStorage.length; } catch (e) { return 'none'; } })(),
                 csp: document.querySelector('meta[http-equiv="Content-Security-Policy"]').content }; }""")
    c("the page cannot connect: fetch() is blocked by its own CSP", r["fetched"] == "blocked", r["fetched"])
    c("the CSP says connect-src 'none' and default-src 'none'", "connect-src 'none'" in r["csp"] and r["csp"].startswith("default-src 'none'"))
    outside = [u for u in requests if not u.startswith("file:")]
    c("in all the tests, no request left this computer", outside == [], outside[:3])
    c("nothing kept: no cookie, no localStorage, no sessionStorage", r["cookie"] == "" and r["local"] in (0, "none") and r["session"] in (0, "none"), r)


def browser_settings(browser, where):
    """How the browser really started: msImplicitSignin off and every feature Playwright turns off, still off. In a page of
    its own, so that the page of the tests asks for nothing but its file. Returns the folder of its profile."""
    c = lambda n, g, w="": R.check(where, n, g, w)  # noqa: E731
    page = browser.new_page()
    page.goto("chrome://version")
    text = page.inner_text("body")
    page.close()
    lists = [set(v.split(",")) for v in re.findall(r"--disable-features=([A-Za-z0-9_,]+)", text)]
    c("the browser starts with msImplicitSignin off, and every feature Playwright turns off is still off",
      bool(lists) and "msImplicitSignin" in lists[-1] and all(one <= lists[-1] for one in lists),
      [sorted(one - lists[-1]) for one in lists] if lists else text[:300])
    m = re.search(r'--user-data-dir="?([^"\n]*?%s[A-Za-z0-9]+)' % PROFILE_MARK, text)
    c("in a new empty profile of its own, made for the tests", m is not None, text[:300])
    return m.group(1) if m else None


def profile_without_account(where, profile):
    """At the end of the tests of a browser, its profile has no account (Edge keeps them in account_info)."""
    try:
        with open(os.path.join(profile, "Default", "Preferences"), encoding="utf-8") as f:
            accounts = json.load(f).get("account_info", [])
        R.check(where, "after the tests, the profile of the browser is signed in to no account", accounts == [],
                "%d account(s)" % len(accounts))          # never the accounts themselves: they carry an email
    except (OSError, ValueError, TypeError) as e:
        R.check(where, "after the tests, the profile of the browser is signed in to no account", False, str(e))


def browsers_left():
    """The browsers of the tests still running (by their temporary profile); they are closed, and counted."""
    names = ", ".join("'%s'" % os.path.basename(exe) for exe in BROWSERS.values())
    script = ("$p = @(Get-CimInstance Win32_Process | Where-Object { @(%s) -contains $_.Name -and $_.CommandLine -like '*%s*' }); "
              "$p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; $p.Count" % (names, PROFILE_MARK))
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True)
    return int(out.stdout.strip() or 0) if out.stdout.strip().isdigit() else out.stdout.strip() or out.stderr.strip()


def timing(page, where):
    """How long Argon2id takes: here, and with the CPU slowed down 4 and 6 times, as a modest laptop."""
    out = {}
    cdp = page.context.new_cdp_session(page)
    for rate in (1, 4, 6):
        cdp.send("Emulation.setCPUThrottlingRate", {"rate": rate})
        page.goto(PAGE)
        ms = js(page, "async () => { const t0 = performance.now(); await XakaCore.stretch('%s', Uint8Array.of(16, 3, 4), '%s'); return performance.now() - t0; }" % (V2_PASSWORD, V2_ADDRESS))
        out[rate] = ms
    cdp.send("Emulation.setCPUThrottlingRate", {"rate": 1})
    R.check(where, "Argon2id [16][3][4]: %.1f s here, %.1f s at 1/4 speed, %.1f s at 1/6" % (out[1] / 1000, out[4] / 1000, out[6] / 1000), True)
    return out


def main():
    from playwright.sync_api import sync_playwright
    embed = subprocess.run([sys.executable, str(ROOT / "tools" / "embed.py"), "--check"], capture_output=True, text=True)
    R.check("page", "tools/embed.py --check: vendor files and CSP up to date", embed.returncode == 0, embed.stdout.strip())
    words_rules()
    look_rules()
    recover_py_reserved()
    timings = {}
    with sync_playwright() as pw:
        for where, exe in BROWSERS.items():
            print("\n== %s (%s)" % (where, exe))
            browser = launch(pw, exe)
            profile = browser_settings(browser, where)
            page = browser.new_page()
            errors, requests = [], []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.on("request", lambda r: requests.append(r.url))
            page.goto(PAGE)
            R.check(where, "the page loads with no error: " + js(page, "() => navigator.userAgent")[-40:], errors == [], errors)
            look(page, where, "screen of the language")
            font_and_logo(page, where)
            known_answers(page, where)
            wordlists_in_page(page, where)
            parity_examples(page, where)
            parity_parsing(page, where)
            flags_and_groups(page, where)
            lines_and_qr(page, where)
            ida_keys(page, where)
            ida_phrases(page, where)
            ida_split(page, where)
            sol_bc1q_and_reserved(page, where)
            if not QUICK:
                ui_typed_es(page, where)
                ui_photos_en(page, where)
                ui_single_typed(page, where)
                ui_sol_reserved(page, where)
                ui_sol_odd_en(page, where)
                ui_ida_xprv(page, where)
                ui_ida_wif_en(page, where)
                ui_ida_phrase_es(page, where)
            no_network_and_nothing_kept(page, where, requests)
            R.check(where, "no error in the page during the tests", [e for e in errors if "Failed to fetch" not in e and "favicon" not in e and "Content Security Policy" not in e] == [], errors[:3])
            if not QUICK:
                timings[where] = timing(page, where)
            if profile:
                profile_without_account(where, profile)
            browser.close()
            if not QUICK:
                ui_camera(exe, where, pw)
    time.sleep(2)
    left = browsers_left()
    R.check("page", "no browser of the tests is left running (any found is closed)", left == 0, left)
    print()
    if R.failed:
        print("  %d of %d checks FAILED:" % (len(R.failed), R.count))
        for f in R.failed:
            print("   - " + f)
        return 1
    print("  All %d checks passed, in %s." % (R.count, " and ".join(BROWSERS)))
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
