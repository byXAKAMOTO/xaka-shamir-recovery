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
"""The six BIP39 word lists of the page, byte for byte as bitcoin/bips publishes them.

    python tools/wordlists.py      check vendor/bip39-wordlists/<language>.txt; fail if one is not the official file

It changes nothing. --check does the same.

The page makes sheets from a seed phrase as the XAKA app imports one: in the six word
lists of BIP39 in the Latin alphabet, the ones the app accepts. They are the official files of bitcoin/bips,
bip-0039/<language>.txt: 2048 words in their order, one per line, the last line ended too, in the Unicode form
of the file (NFKD in Spanish and French). Nothing is downloaded: this reads the files of this repository and
compares their SHA-256 with the official files'. Anyone can check them against bitcoin/bips with any SHA-256
tool.

Standard library only.
"""
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "vendor", "bip39-wordlists")

# The SHA-256 of each official file of bitcoin/bips (bip-0039/<language>.txt).
OFFICIAL_SHA256 = {
    "english": "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
    "spanish": "46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b",
    "french": "ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59",
    "italian": "d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2",
    "portuguese": "2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f",
    "czech": "7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc",
}


def check_list(name, data):
    """The official file, or why not."""
    digest = hashlib.sha256(data).hexdigest()
    if digest != OFFICIAL_SHA256[name]:
        return "%s: SHA-256 %s, and the official file's is %s" % (name, digest, OFFICIAL_SHA256[name])
    words = data.decode("utf-8").split("\n")
    if words[-1] != "" or len(words) != 2049 or len(set(words[:-1])) != 2048:
        return "%s: not 2048 different words, one per line" % name
    return None


def main(argv):
    if argv not in ([], ["--check"]):
        print(__doc__)
        return 2
    bad = []
    for name in OFFICIAL_SHA256:
        path = os.path.join(OUT, name + ".txt")
        if not os.path.exists(path):
            bad.append("%s: missing" % path)
            continue
        with open(path, "rb") as f:
            problem = check_list(name, f.read())
        if problem:
            bad.append(problem)
    print("\n".join(bad) if bad else "the six BIP39 word lists are the official files")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
