#!/usr/bin/env python3
"""Summarise the output of bench/leak.c.

Usage: python3 tools/analyse_leak.py bench/results/leak.csv
"""
import csv, math, statistics as st, sys


def ranks(v):
    order = sorted(range(len(v)), key=lambda i: v[i])
    r = [0.0] * len(v)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and v[order[j + 1]] == v[order[i]]:
            j += 1
        avg = (i + j) / 2 + 1
        for k in range(i, j + 1):
            r[order[k]] = avg
        i = j + 1
    return r


def corr(x, y):
    n = len(x)
    mx, my = st.mean(x), st.mean(y)
    cov = sum((a - mx) * (b - my) for a, b in zip(x, y)) / n
    return cov / (st.pstdev(x) * st.pstdev(y)), cov


def main(path):
    sweep, rnd = {}, []
    for row in csv.DictReader(open(path)):
        l1, ms = int(row["l1"]), float(row["ms"])
        if row["kind"] == "sweep":
            sweep.setdefault(l1, []).append(ms)
        else:
            rnd.append((l1, ms))

    print("keys whose exponents all have the same magnitude")
    print(f"{'one-norm':>9} {'median ms':>10} {'min':>8} {'max':>8}")
    for l1 in sorted(sweep):
        v = sorted(sweep[l1])
        print(f"{l1:9d} {st.median(v):10.2f} {v[0]:8.2f} {v[-1]:8.2f}")

    xs = [a for a, _ in rnd]
    ys = [b for _, b in rnd]
    pear, cov = corr(xs, ys)
    spear, _ = corr(ranks(xs), ranks(ys))
    slope = cov / st.pvariance(xs)
    icept = st.mean(ys) - slope * st.mean(xs)
    resid = st.pstdev([y - (icept + slope * x) for x, y in rnd])

    # the one-norm of a uniform key in {-M,..,M}^n
    vals = [abs(v) for v in range(-5, 6)]
    per = sum(v * v for v in vals) / 11 - (sum(vals) / 11) ** 2
    sd_l1 = math.sqrt(74 * per)

    print(f"\nkeys as keygen draws them, n = {len(rnd)}")
    print(f"  one-norm       mean {st.mean(xs):7.2f}   sd {st.pstdev(xs):6.2f}"
          f"   (theory {sd_l1:.2f})")
    print(f"  time           median {st.median(ys):7.2f} ms   "
          f"range {min(ys):.1f} to {max(ys):.1f}")
    print(f"  Pearson  r     {pear:6.3f}")
    print(f"  Spearman r     {spear:6.3f}")
    print(f"  fit            ms = {icept:.2f} + {slope:.4f} * one-norm")
    print(f"  residual sd    {resid:.2f} ms, that is {resid/slope:.2f} steps")
    print(f"  one timing narrows the one-norm from sd {sd_l1:.2f} to "
          f"sd {resid/slope:.2f}, about {math.log2(sd_l1/(resid/slope)):.2f} bits")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "bench/results/leak.csv")
