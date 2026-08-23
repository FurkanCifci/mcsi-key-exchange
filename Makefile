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
#   make tvla       Welch t-test for timing differences, two classes
#   make fuzz       feed random and mutated bytes to everything on the wire
#   make memory     sizes of the objects, the scratch space and the stack
#   make coverage   line coverage of the library, needs gcov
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

.PHONY: all test check kat bench opcount leak tvla fuzz memory coverage sanitize ctcheck clean params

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

$(BUILD)/memory: bench/memory.c $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BUILD)/onesession: bench/onesession.c $(LIB)
	$(CC) $(CFLAGS) -g $< $(LIB) -o $@ $(LDFLAGS)

memory: $(BUILD)/memory $(BUILD)/onesession $(LIB)
	./$(BUILD)/memory
	@echo
	@echo "code and static data, from the object files:"
	@size $(OBJ) | sed 's/^/  /'
	@echo
	@if command -v valgrind > /dev/null; then \
	    echo "heap and stack of one complete session, from massif:"; \
	    valgrind --tool=massif --stacks=yes \
	        --massif-out-file=$(BUILD)/massif.out ./$(BUILD)/onesession \
	        > /dev/null 2>&1; \
	    $(PYTHON) tools/massif_peak.py $(BUILD)/massif.out; \
	else echo "valgrind not installed, skipping the stack measurement"; fi

$(BUILD)/tvla: bench/tvla.c $(LIB)
	$(CC) $(CFLAGS) $< $(LIB) -o $@ $(LDFLAGS) -lm

tvla: $(BUILD)/tvla
	./$(BUILD)/tvla 400 200000 bench/results/tvla.csv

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

# the fuzzer is built with the sanitizers on purpose: without them a memory
# error in a rejected message would go unnoticed
fuzz: | $(BUILD)
	$(CC) $(CSTD) -O1 -g -fsanitize=address,undefined \
	    -fno-omit-frame-pointer -Iinclude \
	    test/fuzz.c $(SRC) -o $(BUILD)/fuzz
	./$(BUILD)/fuzz 200000 2000

# One set of instrumented objects, linked into both programs, so that the two
# runs accumulate into the same counters.
coverage:
	rm -rf $(BUILD)/cov && mkdir -p $(BUILD)/cov
	for f in $(SRC); do \
	    $(CC) $(CSTD) -O0 -g --coverage -Iinclude -c $$f \
	        -o $(BUILD)/cov/`basename $$f .c`.o; \
	done
	$(CC) $(CSTD) -O0 -g --coverage -Iinclude test/test_mcsi.c \
	    $(BUILD)/cov/*.o -o $(BUILD)/cov/test_cov
	$(CC) $(CSTD) -O0 -g --coverage -Iinclude test/fuzz.c \
	    $(BUILD)/cov/*.o -o $(BUILD)/cov/fuzz_cov
	./$(BUILD)/cov/test_cov > /dev/null
	./$(BUILD)/cov/fuzz_cov 20000 200 > /dev/null
	@echo
	@gcov -n -o $(BUILD)/cov $(SRC) | \
	    awk '/^File/{f=$$2; next} /^Lines executed/{if(f!=""){print f, $$0; f=""} else print "TOTAL", $$0}' | \
	    sed "s/'//g; s/Lines executed://"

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
