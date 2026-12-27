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
"""The letters of the page: Lexend, the font of xakamoto.com, cut down to what the page uses.

    python tools/fonts.py           write vendor/lexend-1.007/lexend-xaka-recovery.woff
    python tools/fonts.py --check   change nothing; fail if that file is not what this would write

Needs fontTools 4.68.0 (pip install fonttools==4.68.0). The page loads nothing, so its font goes inside it,
and as small as it can be: from vendor/lexend-1.007/Lexend[wght].ttf, the variable Lexend of Google Fonts
(vendor/SOURCES.md), only

  * the weights from 100 to 700, in one variable font: up to 600 on the screens, and 700 for the titles
    of the sheets it prints, as the XAKA app prints them; and
  * the characters of the page: the printable ASCII ones, and every other one its texts use, those of
    its sheets among them, with its capital and small forms (the titles are in capitals).

Everything else of the font stays as it is, its names, copyright and licence among them (SIL Open Font
License 1.1, vendor/lexend-1.007/OFL.txt). The result is a WOFF file, which tools/embed.py puts inside the
page. The test checks that the font has every character the page writes (tests/test_page.py).

The WOFF is compressed with zlib, and two zlib builds may compress the same data to different bytes. So
--check compares the font tables themselves, once decompressed, not the bytes of the file.
"""
import hashlib
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "xaka-recovery.html")
SOURCE = os.path.join(ROOT, "vendor", "lexend-1.007", "Lexend[wght].ttf")
SOURCE_SHA256 = "3add53e641fbc81da64da4bb254285e2831b52b029527bc0714e2b9610832ee6"
OUT = os.path.join(ROOT, "vendor", "lexend-1.007", "lexend-xaka-recovery.woff")
WEIGHTS = (100, 700)
FONTTOOLS = "4.68.0"


def page_characters(page):
    """Every character the page writes: its texts in both languages (the object T), those of the sheets it
    prints, in both languages too (the objects PAPER_ES and PAPER_EN), and the words of its HTML, with the capital and small forms of each letter.
    The ones the font has go into it."""
    words = ""
    for name in ("T", "PAPER_ES", "PAPER_EN"):
        start = page.index("  const %s = {" % name)
        words += page[start:page.index("\n  };\n", start)]
    body = page[page.index("<body>"):page.index("<script")]
    used = set(words) | set(re.sub(r"<[^>]+>", " ", body))
    used |= {c.upper() for c in used if len(c.upper()) == 1} | {c.lower() for c in used if len(c.lower()) == 1}
    return {c for c in used if c.isprintable() and c != "\t"} | {chr(u) for u in range(0x20, 0x7F)}


def build():
    import fontTools
    from fontTools import subset
    from fontTools.ttLib import TTFont
    from fontTools.varLib import instancer
    if fontTools.version != FONTTOOLS:
        raise SystemExit("fonts: this needs fontTools %s (it has %s)" % (FONTTOOLS, fontTools.version))
    with open(SOURCE, "rb") as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != SOURCE_SHA256:
        raise SystemExit("fonts: %s is not the file of Google Fonts (vendor/SOURCES.md)" % SOURCE)
    with open(PAGE, encoding="utf-8") as f:
        chars = page_characters(f.read())
    # recalcTimestamp=False everywhere: otherwise fontTools writes the time of the build into the font.
    font = instancer.instantiateVariableFont(TTFont(io.BytesIO(data), recalcTimestamp=False), {"wght": WEIGHTS})
    limited = io.BytesIO()
    font.save(limited)
    # Read again before cutting: the variations of an instanced font are not all loaded yet.
    font = TTFont(io.BytesIO(limited.getvalue()), recalcTimestamp=False)
    cmap = font.getBestCmap()
    options = subset.Options()
    options.flavor = "woff"
    options.name_IDs = ["*"]
    options.name_languages = ["*"]
    options.name_legacy = True
    options.notdef_outline = True
    cutter = subset.Subsetter(options)
    cutter.populate(unicodes=sorted(ord(c) for c in chars if ord(c) in cmap))
    cutter.subset(font)
    font.flavor = "woff"
    out = io.BytesIO()
    font.save(out)
    missing = "".join(sorted(c for c in chars if ord(c) not in cmap))
    return out.getvalue(), missing


def tables(woff):
    from fontTools.ttLib import TTFont
    font = TTFont(io.BytesIO(woff))
    return {tag: font.reader[tag] for tag in font.reader.keys()}


def main(argv):
    if argv not in ([], ["--check"]):
        print(__doc__)
        return 2
    woff, missing = build()
    if argv == ["--check"]:
        with open(OUT, "rb") as f:
            have = f.read()
        if tables(have) != tables(woff):
            print("fonts: %s is NOT what tools/fonts.py writes. Run: python tools/fonts.py" % os.path.relpath(OUT, ROOT))
            return 1
        print("fonts: %s has the tables tools/fonts.py writes." % os.path.relpath(OUT, ROOT))
        return 0
    with open(OUT, "wb") as f:
        f.write(woff)
    print("fonts: %s, %d bytes, SHA-256 %s" % (os.path.relpath(OUT, ROOT), len(woff), hashlib.sha256(woff).hexdigest()))
    if missing:
        print("fonts: not in Lexend, so the browser draws them with another font: %s" % missing)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
