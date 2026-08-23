# What is in here

These files are the raw output of the programs in `bench/` and `test/` on one
machine, kept so that the tables in the paper and in `../../README.md` can be
traced back to something. Rerunning them anywhere else will give different
wall clock numbers and the same operation counts.

| file | produced by |
| --- | --- |
| `env.txt` | the machine, the kernel, the compiler and the C library |
| `timing-gcc-O2.txt` | `make bench` |
| `timing-gcc-O3-native.txt` | `bench/bench.c` built at `-O3 -march=native` |
| `timing-clang-O2.txt` | `make bench CC=clang` |
| `opcount.txt` | `make opcount` |
| `leak.csv` | `make leak` |
| `leak-summary.txt` | `python3 tools/analyse_leak.py bench/results/leak.csv` |
| `ctcheck.txt` | `make ctcheck` |
| `tvla.txt` | `make tvla` |
| `tvla.csv` | `make tvla`, the t statistic against the sample count |
| `fuzz.txt` | `make fuzz` |
| `coverage.txt` | `make coverage` |
| `memory.txt` | `make memory` |
| `kat.txt` | `make kat` |
