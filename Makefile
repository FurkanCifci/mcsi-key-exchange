# Reference implementation of MCSI.
#
#   make            build the library and the executables
#   make test       run the C test suite
#   make check      run the C tests, the Python tests and the cross check
#   make kat        print the known answer vectors
#   make bench      wall clock timings
#   make opcount    machine independent field operation counts
#   make sanitize   rebuild the tests with the address and undefined
#                   behaviour sanitizers and run them
#   make ctcheck    audit for secret dependent branches under valgrind
#   make leak       measure how far the running time follows the key
#   make clean

CC      ?= cc
CSTD    ?= -std=c11
OPT     ?= -O2
WARN     = -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion \
           -Wstrict-prototypes -Wmissing-prototypes -Wcast-qual
CFLAGS  ?= $(OPT) $(CSTD) $(WARN) -Iinclude
LDFLAGS ?=
PYTHON  ?= python3

BUILD   = build
SRC     = $(wildcard src/*.c)
OBJ     = $(patsubst src/%.c,$(BUILD)/%.o,$(SRC))
LIB     = $(BUILD)/libmcsi.a

BINS    = $(BUILD)/test_mcsi $(BUILD)/kat $(BUILD)/test_fp $(BUILD)/bench

.PHONY: all test check kat bench opcount leak sanitize ctcheck clean params

all: $(BINS)

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJ)
	$(AR) rcs $@ $(OBJ)

$(BUILD)/test_mcsi: test/test_mcsi.c $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BUILD)/kat: test/kat.c $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BUILD)/test_fp: test/test_fp.c $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BUILD)/bench: bench/bench.c $(LIB)
	$(CC) $(CFLAGS) -DBENCH_CFLAGS='"$(OPT) $(CSTD)"' $< $(LIB) -o $@ $(LDFLAGS)

# the counters have to be compiled into the library, so this target builds
# its own copy of every object file
$(BUILD)/opcount: bench/opcount.c $(SRC) | $(BUILD)
	$(CC) $(CFLAGS) -DMCSI_FP_COUNT $< $(SRC) -o $@ $(LDFLAGS)

test: $(BUILD)/test_mcsi
	./$(BUILD)/test_mcsi

kat: $(BUILD)/kat
	./$(BUILD)/kat

bench: $(BUILD)/bench
	./$(BUILD)/bench 41

opcount: $(BUILD)/opcount
	./$(BUILD)/opcount 25

$(BUILD)/leak: bench/leak.c $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

leak: $(BUILD)/leak
	./$(BUILD)/leak 12 200 3

# the full check: the C tests, the C field arithmetic against Python, the
# Python test suite, and the C and Python known answer vectors against each
# other.  This is what the paper's claim of cross validation refers to.
check: $(BUILD)/test_mcsi $(BUILD)/test_fp $(BUILD)/kat
	@echo "== C test suite =="
	./$(BUILD)/test_mcsi
	@echo
	@echo "== C field arithmetic against Python =="
	./$(BUILD)/test_fp > $(BUILD)/fp_out.txt
	$(PYTHON) test/check_fp.py $(BUILD)/fp_out.txt
	@echo
	@echo "== Python test suite =="
	$(PYTHON) test/test_ref.py --full
	@echo
	@echo "== known answer vectors, C against Python =="
	./$(BUILD)/kat > $(BUILD)/kat_c.txt
	$(PYTHON) ref/kat.py > $(BUILD)/kat_py.txt
	diff -u $(BUILD)/kat_c.txt $(BUILD)/kat_py.txt && echo "identical"

sanitize: | $(BUILD)
	$(CC) $(CSTD) -O1 -g -fsanitize=address,undefined \
	    -fno-omit-frame-pointer -Iinclude \
	    test/test_mcsi.c $(SRC) -o $(BUILD)/test_asan
	./$(BUILD)/test_asan

# Langley's ctgrind idea: hand the secret to valgrind as uninitialised memory
# and let memcheck point at every branch that depends on it.  Needs the
# valgrind development headers.
$(BUILD)/ct_check: test/ct_check.c $(SRC) | $(BUILD)
	$(CC) $(CSTD) -O1 -g -DMCSI_CT_AUDIT -Iinclude $< $(SRC) -o $@ $(LDFLAGS)

ctcheck: $(BUILD)/ct_check
	@for part in field symmetric ladder action; do \
	    echo "== $$part =="; \
	    valgrind --error-limit=no -q ./$(BUILD)/ct_check $$part; \
	done

# regenerate include/params512.h from the prime and the small primes
params:
	$(PYTHON) tools/gen_params.py > include/params512.h

clean:
	rm -rf $(BUILD)
