BIN      := dotmap
ENTRY    := dotmap.ts
SRC      := dotmap.ts wordlist.ts
SANDBOX  := sandbox.sb
TEST     := dotmap_test.ts

DENY_FLAGS := --deny-net --deny-write --deny-run --deny-ffi --deny-env

.PHONY: all test run verify clean

all: $(BIN)

$(BIN): $(SRC)
	deno compile $(DENY_FLAGS) --output $(BIN) $(ENTRY)
	@chmod 755 $(BIN)
	@shasum -a 256 $(BIN) > $(BIN).sha256
	@echo "Built: $(BIN) (permissions baked in)"
	@echo "Checksum: $$(cat $(BIN).sha256)"

run: $(BIN)
	@shasum -a 256 -c $(BIN).sha256 >/dev/null 2>&1 || { echo "SECURITY: Binary checksum mismatch — run 'make clean && make' to rebuild."; exit 1; }
	sandbox-exec -f $(SANDBOX) ./$(BIN)

test:
	deno test --allow-read --allow-run $(TEST)

verify: $(BIN)
	@echo "--- Binary checksum ---"
	shasum -a 256 -c $(BIN).sha256
	@echo "--- Wordlist integrity ---"
	@./$(BIN) --verify

clean:
	rm -f $(BIN) $(BIN).sha256
