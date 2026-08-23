#!/usr/bin/env python3
"""Check the output of test_fp against Python's own modular arithmetic."""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
from mcsi_ref import csidh512  # noqa: E402

p = csidh512().p
lines = open(sys.argv[1]).read().split("\n")

ok = bad = 0
cur = {}
for line in lines:
    if not line.strip():
        continue
    parts = line.split()
    tag = parts[0]
    if tag in ("one_is_fp_one", "zero_is_zero", "inv_roundtrip"):
        if parts[1] == "1":
            ok += 1
        else:
            bad += 1
            print("FAIL", line)
        continue
    if tag == "sq?":
        want = 1 if (cur["a"] == 0 or pow(cur["a"], (p - 1) // 2, p) == 1) else 0
        if want == int(parts[1]):
            ok += 1
        else:
            bad += 1
            print("FAIL legendre", cur["a"], parts[1], want)
        cur = {}
        continue
    val = int(parts[1], 16)
    if tag in ("a", "b"):
        cur[tag] = val
        continue
    a, b = cur["a"], cur["b"]
    want = {
        "add": (a + b) % p,
        "sub": (a - b) % p,
        "mul": a * b % p,
        "sq": a * a % p,
        "neg": (-a) % p,
        "inv": pow(a, p - 2, p),
    }[tag]
    if want == val:
        ok += 1
    else:
        bad += 1
        print("FAIL", tag, "got", hex(val), "want", hex(want))

print(f"{ok} checks passed, {bad} failed")
sys.exit(1 if bad else 0)
