"""Seeded, bounded random-input helpers for the fuzz tests (no dependencies).

FUZZ_ITERATIONS (default 200) bounds every fuzz loop; FUZZ_SEED (default
20261230) seeds it. Every failure message carries the seed and the iteration so
a failing case reproduces with ``FUZZ_SEED=<seed> pytest -k <test>``.

``nasty()`` mixes deliberately out-of-range values into every target: negative
numbers, zero, max+1, 2**63 / 2**64, NaN / Infinity, empty and 100k-character
strings, NUL bytes, lone surrogates, invalid UTF-8 bytes, path traversal
(``../``, absolute, ``%2e%2e``), wrong types (list/dict/None/bool where a string
is expected), deeply nested containers and unicode homoglyphs."""
from __future__ import annotations

import os
import random

ITERATIONS = max(1, int(os.environ.get("FUZZ_ITERATIONS", "200")))
SEED = int(os.environ.get("FUZZ_SEED", "20261230"))


def rng(salt: str) -> random.Random:
    """A PRNG per test (salted by name), so adding one test never reshuffles another."""
    return random.Random(f"{SEED}:{salt}")


def where(i: int, case) -> str:
    text = repr(case)
    if len(text) > 300:
        text = text[:300] + "...(truncated)"
    return f"FUZZ_SEED={SEED} iteration={i}: {text}"


HUGE_INTS = [2**63, 2**63 - 1, -(2**63), 2**64, 2**64 + 1, 10**30, -1, 0, 1]
FLOATS = [float("nan"), float("inf"), float("-inf"), -0.0, 1e308, -1e-308]
TRAVERSAL = ["../", "../../etc/passwd", "/etc/passwd", "%2e%2e/", "..%2f..%2f", "..\\..\\",
             "....//", "/", ".", "..", "C:\\Windows", "\\\\host\\share"]
HOMOGLYPHS = ["аdmin", "ﬁle.created", "file\u2024created", "ＦＩＬＥ", "file.created\u200b",
              "fіle.created", "tenant\u0430", "Ⅰ"]
STRINGS = ["", " ", "\x00", "a\x00b", "\ud800", "x\udfffy", "\r\n", "\t", "\u202e",
           "x" * 100_000, "é" * 5000, "{", "}", "{{x}}", "%s%n", "' OR 1=1 --", "*", "(", ")"]
BYTES = [b"\xff\xfe", b"\xc3\x28", b"\x80", b"\xed\xa0\x80", b"", b"\x00" * 64]


def deep(depth: int = 2000, leaf=1):
    """A container nested ``depth`` levels (alternating list/dict)."""
    out = leaf
    for i in range(depth):
        out = [out] if i % 2 else {"k": out}
    return out


def nasty(r: random.Random, depth: int = 0):
    """One value drawn from the out-of-range pool, or a plain random one."""
    pick = r.randrange(12)
    if pick == 0:
        return r.choice(HUGE_INTS)
    if pick == 1:
        return r.choice(FLOATS)
    if pick == 2:
        return r.choice(TRAVERSAL)
    if pick == 3:
        return r.choice(HOMOGLYPHS)
    if pick == 4:
        return r.choice(STRINGS)
    if pick == 5:
        return r.choice([None, True, False, [], {}, [""], {"": None}])
    if pick == 6:
        return r.choice(BYTES).decode("latin-1")      # invalid-UTF-8 bytes as text
    if pick == 7 and depth < 3:
        return [nasty(r, depth + 1) for _ in range(r.randrange(4))]
    if pick == 8 and depth < 3:
        return {str(nasty(r, depth + 1))[:20]: nasty(r, depth + 1) for _ in range(r.randrange(4))}
    if pick == 9:
        return deep(r.choice([50, 500]))
    if pick == 10:
        return r.randint(-10**6, 10**6)
    return "".join(r.choice("abcXYZ09 _-./:") for _ in range(r.randrange(1, 16)))


def maybe(r: random.Random, good, p: float = 0.5):
    """``good`` with probability p, otherwise an out-of-range value."""
    return good if r.random() < p else nasty(r)
