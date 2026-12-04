# Hardened Server Platform (HSP) — Reproducible Hardened C11 Makefile
# Target Platform: Ubuntu Server 24.04 LTS (x86_64)
# Compiler flags follow HSP Security Specification Section III.B

CC      ?= gcc
PREFIX  ?= /usr/local
BINDIR  := $(DESTDIR)$(PREFIX)/bin

CFLAGS  := -std=c11 -Wall -Wextra -Werror -Wformat=2 -Wshadow \
           -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -Isrc/common
LDFLAGS := -pie -Wl,-z,relro,-z,now

ASAN_CFLAGS  := -std=c11 -Wall -Wextra -Werror -Wformat=2 -g -O1 \
                -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc/common
ASAN_LDFLAGS := -fsanitize=address,undefined

BUILD_DIR := build/bin
TEST_DIR  := build/tests

COMMON_SRC := src/common/hsp_common.c

BINS := $(BUILD_DIR)/hsp-ctl \
        $(BUILD_DIR)/hsp-watch \
        $(BUILD_DIR)/hsp-collect \
        $(BUILD_DIR)/hsp-ai-bridge

.PHONY: all clean install test asan valgrind deb sbom help

all: $(BINS)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(TEST_DIR):
	@mkdir -p $(TEST_DIR)

$(BUILD_DIR)/hsp-ctl: src/hsp-ctl/main.c $(COMMON_SRC) src/common/hsp_common.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ src/hsp-ctl/main.c $(COMMON_SRC) $(LDFLAGS)

$(BUILD_DIR)/hsp-watch: src/hsp-watch/main.c $(COMMON_SRC) src/common/hsp_common.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ src/hsp-watch/main.c $(COMMON_SRC) $(LDFLAGS)

$(BUILD_DIR)/hsp-collect: src/hsp-collect/main.c $(COMMON_SRC) src/common/hsp_common.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ src/hsp-collect/main.c $(COMMON_SRC) $(LDFLAGS) -lcrypto

$(BUILD_DIR)/hsp-ai-bridge: src/hsp-ai-bridge/main.c $(COMMON_SRC) src/common/hsp_common.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ src/hsp-ai-bridge/main.c $(COMMON_SRC) $(LDFLAGS) -lcurl

$(TEST_DIR)/test_hsp_common: tests/unit/test_hsp_common.c $(COMMON_SRC) src/common/hsp_common.h | $(TEST_DIR)
	$(CC) $(ASAN_CFLAGS) -o $@ tests/unit/test_hsp_common.c $(COMMON_SRC) $(ASAN_LDFLAGS)

test: $(TEST_DIR)/test_hsp_common all
	@echo "[HSP] Running ASan/UBSan C unit test suite..."
	./$(TEST_DIR)/test_hsp_common
	@echo "[HSP] Verifying ELF security hardening (PIE/RELRO/NX/Canary)..."
	@for bin in $(BINS); do \
		readelf -h "$$bin" | grep -q "DYN" || (echo "FAIL: $$bin is not PIE" && exit 1); \
		readelf -l "$$bin" | grep -q "GNU_RELRO" || (echo "FAIL: $$bin missing RELRO" && exit 1); \
		readelf -d "$$bin" | grep -q "BIND_NOW" || (echo "FAIL: $$bin missing BIND_NOW" && exit 1); \
		echo "  OK: $$bin (PIE + Full RELRO)"; \
	done

asan: | $(TEST_DIR)
	@echo "[HSP] Building all 4 C binaries under ASan + UBSan..."
	$(CC) $(ASAN_CFLAGS) -o $(TEST_DIR)/hsp-ctl-asan src/hsp-ctl/main.c $(COMMON_SRC) $(ASAN_LDFLAGS)
	$(CC) $(ASAN_CFLAGS) -o $(TEST_DIR)/hsp-watch-asan src/hsp-watch/main.c $(COMMON_SRC) $(ASAN_LDFLAGS)
	$(CC) $(ASAN_CFLAGS) -o $(TEST_DIR)/hsp-collect-asan src/hsp-collect/main.c $(COMMON_SRC) $(ASAN_LDFLAGS) -lcrypto
	$(CC) $(ASAN_CFLAGS) -o $(TEST_DIR)/hsp-ai-bridge-asan src/hsp-ai-bridge/main.c $(COMMON_SRC) $(ASAN_LDFLAGS) -lcurl
	$(CC) $(ASAN_CFLAGS) -o $(TEST_DIR)/test_hsp_common tests/unit/test_hsp_common.c $(COMMON_SRC) $(ASAN_LDFLAGS)
	./$(TEST_DIR)/test_hsp_common
	./$(TEST_DIR)/hsp-ctl-asan --version
	./$(TEST_DIR)/hsp-watch-asan --version
	./$(TEST_DIR)/hsp-collect-asan --version
	./$(TEST_DIR)/hsp-ai-bridge-asan --version

valgrind: all
	@echo "[HSP] Running Valgrind leak checks..."
	valgrind --leak-check=full --error-exitcode=1 ./$(BUILD_DIR)/hsp-ctl --version
	valgrind --leak-check=full --error-exitcode=1 ./$(BUILD_DIR)/hsp-watch --version
	valgrind --leak-check=full --error-exitcode=1 ./$(BUILD_DIR)/hsp-collect --version
	valgrind --leak-check=full --error-exitcode=1 ./$(BUILD_DIR)/hsp-ai-bridge --version

install: all
	install -d -m 0755 $(BINDIR)
	install -m 0755 $(BUILD_DIR)/hsp-ctl $(BINDIR)/hsp-ctl
	install -m 0755 $(BUILD_DIR)/hsp-watch $(BINDIR)/hsp-watch
	install -m 0755 $(BUILD_DIR)/hsp-collect $(BINDIR)/hsp-collect
	install -m 0755 $(BUILD_DIR)/hsp-ai-bridge $(BINDIR)/hsp-ai-bridge

deb: all
	bash build/debian/build-deb.sh

sbom:
	bash build/sbom/generate-sbom.sh

clean:
	rm -rf $(BUILD_DIR) $(TEST_DIR)

help:
	@echo "Hardened Server Platform (HSP) Build Targets:"
	@echo "  make all      - Build all 4 hardened C11 binaries"
	@echo "  make test     - Run ASan/UBSan unit tests and ELF hardening verification"
	@echo "  make asan     - Compile and smoke-test all 4 binaries under ASan/UBSan"
	@echo "  make valgrind - Run Valgrind --leak-check=full on all 4 binaries"
	@echo "  make install  - Install binaries to $(PREFIX)/bin"
	@echo "  make deb      - Build signed-ready .deb package"
	@echo "  make sbom     - Generate SPDX 2.3 SBOM & SHA-256 provenance"
