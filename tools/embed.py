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
"""Keep xaka-recovery.html honest: its third-party code and font, and the hashes its Content-Security-Policy allows.

    python tools/embed.py              rewrite the page: vendor code, font and CSP hashes
    python tools/embed.py --check      change nothing; fail if the page is not what this would write
    python tools/embed.py --show-noble print @noble/hashes as it goes into the page

The page IS its own source code: people read it, and its SHA-256 is what they check. This tool only does
the two mechanical things nobody should do by hand:

  1. It copies the third-party files of vendor/ into the page, after checking every file of vendor/ against
     the SHA-256 recorded below (and in vendor/SOURCES.md). jsQR and qrcode-generator go in unchanged. The
     @noble/hashes modules are ES modules, which inline scripts cannot import from one another, so each
     goes into its own function scope and ONLY its import and export lines change - see vendor/SOURCES.md.
     The font, Lexend cut down by tools/fonts.py, goes in as data, in an @font-face, with its licence.
  2. It writes the Content-Security-Policy with the SHA-256 of every inline <script> and <style> of the
     page. The browser then runs exactly those blocks and nothing else, uses no font but the one inside the
     page (font-src data:), and connects to nothing.

Standard library only.
"""
import base64
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "xaka-recovery.html")
VENDOR = os.path.join(ROOT, "vendor")

# The files of vendor/, exactly as their npm tarballs ship them (vendor/SOURCES.md says where from).
VENDOR_SHA256 = {
    "noble-hashes-2.4.0/utils.js": "037ad49adb78168b6b699598fd33f85f7877456b1d28b4d032e2a1a16807947c",
    "noble-hashes-2.4.0/_u64.js": "b09da8c07fe8187c07649494cdb7cd0bcf13df90b506a9473d19e4d5f8c2e102",
    "noble-hashes-2.4.0/_md.js": "60cf3010fda89e3e4d3f0e7ff1ce249e9c467f34b4fd41b6fd6101d9f69be763",
    "noble-hashes-2.4.0/sha2.js": "471746bba6ec4c6238ca41358d1d3b40b6ff31cf3363f0b4d550c649c1a8e83b",
    "noble-hashes-2.4.0/hmac.js": "fec9f8f3aeda785ea2de91cc4c059d54ef98196261c026c43f48341007ae52c9",
    "noble-hashes-2.4.0/_blake.js": "cabbff61d1f373bac45594ad758df7c42e176464ddbb94b44f5533fa977a4f56",
    "noble-hashes-2.4.0/blake2.js": "03f00237bcc0b4d822a80f7c0ac22e42632c48e246c3b6da584e6452186e32f0",
    "noble-hashes-2.4.0/argon2.js": "f39753324bdf2f484150731d24b1d71236f26bf10bedd594f7d190fcdfdefdc9",
    "noble-hashes-2.4.0/LICENSE": "4f221aee6e072336700c408c68ab3b96a3fc09f6aebe6f48f1bd99e5ef13faec",
    "jsqr-1.4.0/jsQR.js": "bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859",
    "jsqr-1.4.0/LICENSE": "c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08",
    "qrcode-generator-2.0.4/qrcode.js": "79ec86f82856005b1c887905cfccfcfbec3821ca61c7fd5a952faa5f778f791c",
    # Lexend: the file and the licence of Google Fonts, and what tools/fonts.py cuts from that file.
    "lexend-1.007/Lexend[wght].ttf": "3add53e641fbc81da64da4bb254285e2831b52b029527bc0714e2b9610832ee6",
    "lexend-1.007/OFL.txt": "5da8505887d0fa7fe963445fd58852707fda34adfeb65af25c99d152bab285bd",
    "lexend-1.007/lexend-xaka-recovery.woff": "5976e94b249a36c886442f1f382a645c36f5911e5f3d953aedb3995a3fde562f",
    # The six BIP39 word lists the XAKA app imports a seed phrase in: the official files of bitcoin/bips
    # (bip-0039/<language>.txt), which tools/wordlists.py checks.
    "bip39-wordlists/english.txt": "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
    "bip39-wordlists/spanish.txt": "46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b",
    "bip39-wordlists/french.txt": "ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59",
    "bip39-wordlists/italian.txt": "d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2",
    "bip39-wordlists/portuguese.txt": "2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f",
    "bip39-wordlists/czech.txt": "7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc",
}

# The word lists, in the order the XAKA app tries them: when a phrase is valid in two, the first.
WORDLISTS = ["english", "spanish", "french", "italian", "portuguese", "czech"]

# The noble modules the page needs, in dependency order, and what it takes from them.
NOBLE = ["utils", "_u64", "_md", "sha2", "hmac", "_blake", "blake2", "argon2"]
NOBLE_USED = {"sha2": ["sha256", "sha512"], "hmac": ["hmac"], "argon2": ["argon2id", "argon2idAsync"],
              "utils": ["utf8ToBytes"]}

# Everything the page may do, and nothing else. The hashes are filled in from the page itself.
CSP = ("default-src 'none'; script-src {scripts}; style-src {styles}; connect-src 'none'; "
       "img-src 'none'; media-src 'none'; font-src data:; object-src 'none'; frame-src 'none'; "
       "worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'")


class Fail(Exception):
    pass


def read_vendor_bytes(name):
    path = os.path.join(VENDOR, name)
    with open(path, "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != VENDOR_SHA256[name]:
        raise Fail("vendor/%s is not the file it should be: SHA-256 %s, expected %s"
                   % (name, got, VENDOR_SHA256[name]))
    return data


def read_vendor(name):
    return read_vendor_bytes(name).decode("utf-8")


IMPORT_NAMED = re.compile(r'^import \{([^}]*)\} from "\./([A-Za-z0-9_]+)\.js";$')
IMPORT_STAR = re.compile(r'^import \* as ([A-Za-z_$][A-Za-z0-9_$]*) from "\./([A-Za-z0-9_]+)\.js";$')
EXPORT_DECL = re.compile(r'^export ((?:async )?function\*? |const |let |class )([A-Za-z_$][A-Za-z0-9_$]*)')
EXPORT_LIST = re.compile(r'^export \{([^}]*)\};$')


def names(text):
    out = [n.strip() for n in text.split(",") if n.strip()]
    for n in out:
        if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", n):
            raise Fail("unexpected name in an import or export list: %r" % n)
    return out


def noble_module(mod):
    """One noble module in its own scope: only its import and export lines change."""
    src = read_vendor("noble-hashes-2.4.0/%s.js" % mod)
    out, exported = [], []
    for line in src.split("\n"):
        m = IMPORT_NAMED.match(line)
        if m:
            if m.group(2) not in NOBLE[:NOBLE.index(mod)]:
                raise Fail("%s.js imports %s.js, which is not before it" % (mod, m.group(2)))
            out.append('const { %s } = __noble["%s"];' % (", ".join(names(m.group(1))), m.group(2)))
            continue
        m = IMPORT_STAR.match(line)
        if m:
            if m.group(2) not in NOBLE[:NOBLE.index(mod)]:
                raise Fail("%s.js imports %s.js, which is not before it" % (mod, m.group(2)))
            out.append('const %s = __noble["%s"];' % (m.group(1), m.group(2)))
            continue
        m = EXPORT_DECL.match(line)
        if m:
            exported.append(m.group(2))
            out.append(line[len("export "):])
            continue
        m = EXPORT_LIST.match(line)
        if m:
            exported.extend(names(m.group(1)))
            continue
        if re.match(r"^\s*(import|export)\b", line):
            raise Fail("%s.js has an import or export this tool does not know: %r" % (mod, line))
        out.append(line)
    if len(set(exported)) != len(exported):
        raise Fail("%s.js exports a name twice" % mod)
    body = "\n".join(out).rstrip("\n")
    return ('__noble["%s"] = (() => {\n"use strict";\n%s\nreturn { %s };\n})();'
            % (mod, body, ", ".join(exported)))


def noble_script():
    parts = ["// @noble/hashes 2.4.0 - MIT licence, Copyright (c) 2022 Paul Miller (https://paulmillr.com).",
             "// The modules below are the files of the npm package, each in its own scope; only their import",
             "// and export lines are changed (vendor/SOURCES.md). Argon2 has not been independently audited.",
             "/*",
             read_vendor("noble-hashes-2.4.0/LICENSE").rstrip("\n").replace("*/", "* /"),
             "*/",
             "const noble = (() => {",
             "const __noble = {};"]
    for mod in NOBLE:
        parts.append("// ---- @noble/hashes/%s.js" % mod)
        parts.append(noble_module(mod))
    used = []
    for mod, ns in NOBLE_USED.items():
        used += ['%s: __noble["%s"].%s' % (n, mod, n) for n in ns]
    parts.append("return Object.freeze({ %s });" % ", ".join(used))
    parts.append("})();")
    return "\n".join(parts) + "\n"


def jsqr_script():
    return ("// jsQR 1.4.0 - Apache License 2.0, by Cosmo Wolfe and the jsQR contributors (https://github.com/cozmo/jsQR).\n"
            "// dist/jsQR.js of the npm package, unchanged (vendor/SOURCES.md). Its licence:\n/*\n"
            + read_vendor("jsqr-1.4.0/LICENSE").rstrip("\n").replace("*/", "* /") + "\n*/\n"
            + read_vendor("jsqr-1.4.0/jsQR.js").rstrip("\n") + "\n")


def qrcode_script():
    return ("// qrcode-generator 2.0.4 - MIT licence, Copyright (c) 2009 Kazuhiko Arase. dist/qrcode.js of the\n"
            "// npm package, unchanged (vendor/SOURCES.md); its licence is in its own header, just below.\n"
            + read_vendor("qrcode-generator-2.0.4/qrcode.js").rstrip("\n") + "\n")


def lexend_style():
    woff = read_vendor_bytes("lexend-1.007/lexend-xaka-recovery.woff")
    licence = read_vendor("lexend-1.007/OFL.txt").replace("\r\n", "\n").rstrip("\n").replace("*/", "* /")
    return ("/* Lexend 1.007, the font of xakamoto.com - SIL Open Font License 1.1. Only the weights from 100 to 700\n"
            "   and the characters of this page, cut by tools/fonts.py from Lexend[wght].ttf of Google Fonts, the\n"
            "   file in vendor/lexend-1.007 (vendor/SOURCES.md). Its licence:\n\n"
            + licence + "\n*/\n"
            '@font-face { font-family: "Lexend"; font-style: normal; font-weight: 100 700; font-display: block;\n'
            '  src: url(data:font/woff;base64,' + base64.b64encode(woff).decode("ascii") + ') format("woff"); }\n')


def js_string(text):
    """A JavaScript string literal with every character that is not printable ASCII escaped: no editor can
    recompose an accent written as \\u0301, and the file stays ASCII where the lists are."""
    out = []
    for ch in text:
        if ch == "\n":
            out.append("\\n")
        elif ch in "\\\"":
            out.append("\\" + ch)
        elif 0x20 <= ord(ch) < 0x7F:
            out.append(ch)
        elif ord(ch) <= 0xFFFF:
            out.append("\\u%04x" % ord(ch))
        else:
            raise Fail("a character outside the BMP in a word list: %r" % ch)
    return '"' + "".join(out) + '"'


# The MIT License, the one BIP39 falls under ("This BIP falls under the MIT License."): word for word the text
# of the MIT licence of @noble/hashes after its copyright line, with straight quotes, as opensource.org gives it.
MIT_LICENCE = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""


def wordlists_script():
    parts = ["// The six word lists of BIP39 in the Latin alphabet, the ones the XAKA app imports a seed phrase",
             "// from: the files bip-0039/<language>.txt of bitcoin/bips, byte for byte - 2048 words in",
             "// their order, each ended by a line break, in the Unicode form of the file (NFKD in Spanish and French).",
             "// They are vendor/bip39-wordlists (vendor/SOURCES.md); what is not ASCII is escaped, so no editor can",
             "// recompose it. tests/test_page.py checks the SHA-256 of each one, in the page, against the official file.",
             "// BIP39 (https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki), by Marek Palatinus, Pavol Rusnak,",
             "// Aaron Voisine and Sean Bowe, says: \"This BIP falls under the MIT License.\" The lists are published with",
             "// it, in its folder bip-0039. The MIT License:",
             "/*",
             MIT_LICENCE,
             "*/",
             "const BIP39_WORDLISTS = Object.freeze({"]
    for name in WORDLISTS:
        text = read_vendor("bip39-wordlists/%s.txt" % name)
        words = text.split("\n")
        if words[-1] != "" or len(words) != 2049:
            raise Fail("bip39-wordlists/%s.txt is not 2048 lines" % name)
        rows = ["".join(w + "\n" for w in words[i:min(i + 12, 2048)]) for i in range(0, 2048, 12)]
        if "".join(rows) != text:
            raise Fail("bip39-wordlists/%s.txt: its rows in the page would not be the file" % name)
        parts.append("  %s:\n    %s," % (name, " +\n    ".join(js_string(r) for r in rows)))
    parts.append("});")
    return "\n".join(parts) + "\n"


VENDOR_BLOCKS = {"noble": noble_script, "jsqr": jsqr_script, "qrcode": qrcode_script, "wordlists": wordlists_script}
VENDOR_STYLES = {"lexend": lexend_style}

SCRIPT_RE = re.compile(r"(<script(?: [^>]*)?>)(.*?)(</script>)", re.S)
STYLE_RE = re.compile(r"(<style(?: [^>]*)?>)(.*?)(</style>)", re.S)
CSP_RE = re.compile(r'(<meta http-equiv="Content-Security-Policy" content=")([^"]*)(">)')


def sha256_b64(text):
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def build(page):
    if "\r" in page:
        raise Fail("the page has CR characters: it must be LF only (see .gitattributes)")

    def vendor(m):
        tag = m.group(1)
        v = re.search(r'data-vendor="([a-z]+)"', tag)
        if not v:
            return m.group(0)
        body = VENDOR_BLOCKS[v.group(1)]()
        for bad in ("</script", "<!--", "<script"):
            if bad in body.lower():
                raise Fail("vendor block %s contains %r, which would break the page" % (v.group(1), bad))
        return tag + "\n" + body + m.group(3)

    def vendor_style(m):
        tag = m.group(1)
        v = re.search(r'data-vendor="([a-z]+)"', tag)
        if not v:
            return m.group(0)
        body = VENDOR_STYLES[v.group(1)]()
        for bad in ("</style", "<!--", "<style"):
            if bad in body.lower():
                raise Fail("vendor style %s contains %r, which would break the page" % (v.group(1), bad))
        return tag + "\n" + body + m.group(3)

    for name in VENDOR_SHA256:
        read_vendor_bytes(name)
    page = SCRIPT_RE.sub(vendor, page)
    page = STYLE_RE.sub(vendor_style, page)
    for v in VENDOR_BLOCKS:
        if page.count('<script data-vendor="%s">' % v) != 1:
            raise Fail('the page must have exactly one <script data-vendor="%s">' % v)
    for v in VENDOR_STYLES:
        if page.count('<style data-vendor="%s">' % v) != 1:
            raise Fail('the page must have exactly one <style data-vendor="%s">' % v)
    scripts = [m.group(2) for m in SCRIPT_RE.finditer(page)]
    styles = [m.group(2) for m in STYLE_RE.finditer(page)]
    for tag in re.findall(r"<script[^>]*>", page):
        if "src=" in tag:
            raise Fail("the page must not load any script from a file or a URL: %s" % tag)
    if re.search(r"\son[a-z]+\s*=", re.sub(SCRIPT_RE, "", re.sub(STYLE_RE, "", page)), re.I):
        raise Fail("the page has an inline event handler (on...=); the CSP would block it - use addEventListener")
    if re.search(r'\sstyle\s*=\s*"', re.sub(SCRIPT_RE, "", page)):
        raise Fail("the page has a style attribute; the CSP would block it - use the stylesheet")
    csp = CSP.format(scripts=" ".join(sha256_b64(s) for s in scripts),
                     styles=" ".join(sha256_b64(s) for s in styles))
    if not CSP_RE.search(page):
        raise Fail("the page has no Content-Security-Policy meta to fill in")
    return CSP_RE.sub(lambda m: m.group(1) + csp + m.group(3), page, count=1)


def main(argv):
    if argv == ["--show-noble"]:
        sys.stdout.write(noble_script())
        return 0
    if argv not in ([], ["--check"]):
        print(__doc__)
        return 2
    with open(PAGE, "rb") as f:
        current = f.read().decode("utf-8")
    try:
        wanted = build(current)
    except Fail as e:
        print("embed: %s" % e)
        return 1
    if argv == ["--check"]:
        if wanted != current:
            print("embed: xaka-recovery.html is NOT what tools/embed.py writes. Run: python tools/embed.py")
            return 1
        print("embed: vendor files match their packages, and the page and its CSP are up to date.")
        return 0
    if wanted != current:
        with open(PAGE, "wb") as f:
            f.write(wanted.encode("utf-8"))
        print("embed: xaka-recovery.html rewritten.")
    else:
        print("embed: xaka-recovery.html was already up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
