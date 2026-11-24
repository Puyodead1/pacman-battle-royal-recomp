#!/usr/bin/env python3
"""Decrypt a Pac-Man Battle Royale Chompionship data tree (names + contents).

Scheme (from pmbrd/chomp FILE_Init/eopen/eread/ScrambleName):
  cryptStr = "Pac-Man Battle Royale Chompionship" (release chomp, hub present)
  names:   the relative path is run through a 65-char substitution whose table is
           re-shuffled (ChurnKey, glibc-style LCG seeded from SHA1(cryptStr)[0:4])
           after every charset character; other chars ('/', '.') pass through.
  content: XOR with SHA1("a*@?J2~+m-" cryptStr "-WQ!&`l-" basename(plain path) "-p5Bs#"),
           repeating every 20 bytes.

usage: decrypt.py SRC DST
Top-level entries whose names decrypt to something listed in PLAIN_TOP are copied as-is.
"""
import hashlib, os, shutil, struct, sys

CRYPT = "Pac-Man Battle Royale Chompionship"
CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-#_"


def keystream_tables():
    h = hashlib.sha1(CRYPT.encode()).digest()
    state = [struct.unpack("<I", h[:4])[0]]

    def rnd():
        state[0] = (1103515245 * state[0] + 12345) & 0xFFFFFFFF
        return state[0]

    key = list(CHARS)

    def churn():
        for i in range(65):
            r = rnd() & 0x3F
            key[i], key[r] = key[r], key[i]

    churn()
    while True:
        yield list(key)
        churn()


def scramble(path):
    out, tabs = [], keystream_tables()
    for c in path:
        n = CHARS.find(c)
        out.append(next(tabs)[n] if n >= 0 else c)
    return "".join(out)


def unscramble(path):
    out, tabs = [], keystream_tables()
    for c in path:
        if c in CHARS:
            out.append(CHARS[next(tabs).index(c)])
        else:
            out.append(c)
    return "".join(out)


def file_key(plain_path):
    base = os.path.basename(plain_path)
    return hashlib.sha1(("a*@?J2~+m-%s-WQ!&`l-%s-p5Bs#" % (CRYPT, base)).encode()).digest()


def xor(data, key):
    k = (key * (len(data) // 20 + 1))[: len(data)]
    return bytes(a ^ b for a, b in zip(data, k))


def main(src, dst):
    # The plain html/ is an older web-app build than the encrypted one; keep it aside.
    plain_top = {"chomp": "chomp", "pmbrd": "pmbrd", "splash": "splash",
                 "bandai-namco.raw": "bandai-namco.raw", "html": "html-plain", "Server": "Server"}
    os.makedirs(dst, exist_ok=True)
    count = 0
    for top in sorted(os.listdir(src)):
        if top in plain_top:
            s, d = os.path.join(src, top), os.path.join(dst, plain_top[top])
            if os.path.isdir(s):
                shutil.copytree(s, d, dirs_exist_ok=True, symlinks=True)
            else:
                shutil.copy2(s, d)
            print("plain  ", top)
            continue
        for root, _dirs, files in os.walk(os.path.join(src, top)):
            for f in files:
                rel = os.path.relpath(os.path.join(root, f), src).replace(os.sep, "/")
                plain = unscramble(rel)
                assert scramble(plain) == rel, rel
                with open(os.path.join(root, f), "rb") as fh:
                    data = fh.read()
                out = os.path.join(dst, plain)
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with open(out, "wb") as fh:
                    fh.write(xor(data, file_key(plain)))
                count += 1
        print("decrypt", top, "->", unscramble(top))
    print(count, "files decrypted")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
