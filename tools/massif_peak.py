#!/usr/bin/env python3
"""Peak heap and stack from a massif output file, in bytes.

Usage: python3 tools/massif_peak.py build/massif.out
"""
import re
import sys


def main(path):
    cur, peak_heap, peak_stack, peak_total = {}, 0, 0, 0
    for line in open(path):
        m = re.match(r"mem_(heap_B|heap_extra_B|stacks_B)=(\d+)", line.strip())
        if m:
            cur[m.group(1)] = int(m.group(2))
        if len(cur) == 3:
            heap = cur["heap_B"] + cur["heap_extra_B"]
            peak_heap = max(peak_heap, heap)
            peak_stack = max(peak_stack, cur["stacks_B"])
            peak_total = max(peak_total, heap + cur["stacks_B"])
            cur = {}
    print("  peak heap  %8d bytes" % peak_heap)
    print("  peak stack %8d bytes" % peak_stack)
    print("  peak total %8d bytes" % peak_total)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "build/massif.out")
