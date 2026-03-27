# AGENTS.md

This file provides guidance to coding agents when working with code in this repository.

## Build & Test Commands

```bash
make              # compile to self-contained binary (deno compile with --deny-net etc.)
make test         # run all tests: SHA-256 integrity, full 2048-word verification, reverse-lookup routing, and checksum coverage
make run          # compile + run through macOS kernel sandbox (interactive mode)
make clean        # remove compiled binary
```

Tests use subprocess spawning, and the interactive TTY coverage also requires `python3`, so use:
```bash
deno test --allow-read --allow-run dotmap_test.ts
```

To run the tool without compiling:
```bash
deno run --deny-net dotmap.ts 000000111111
deno run --deny-net dotmap.ts abandon
deno run --deny-net dotmap.ts --word zoo
deno run --deny-net dotmap.ts --words "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
```

## Architecture

Offline CLI tool that converts 12-bit binary dot patterns to BIP39 mnemonic words and reverse-lookups BIP39 words or phrases back to their dot-map binary form, for verifying seed phrases recorded as [dot maps](https://github.com/OneKeyHQ/bip39-dotmap).

**Module structure:**
- `wordlist.ts` — exports the 2048-word BIP39 English wordlist as an immutable array. SHA-256 verified against the official BIP-0039 spec. This is the single source of truth for the wordlist, imported by both `dotmap.ts` and `dotmap_test.ts`.
- `dotmap.ts` — entry point. Imports the wordlist, implements binary lookup plus single-word and phrase reverse lookup, validates mnemonic checksums with Web Crypto, and routes interactive / pipe / argument input through the same async dispatcher. Also handles terminal security (auto-clear scrollback on exit).
- `dotmap_test.ts` — imports `WORDLIST` directly (not via regex extraction). Tests all 2048 mappings in batches of 256 via subprocess, plus reverse-lookup, strict flag handling, pipe routing, and interactive dispatch behavior.

**Compilation:** `deno compile` produces a self-contained ~77MB binary with `--deny-net --deny-write --deny-run --deny-ffi --deny-env` baked in at compile time. Makefile tracks both `dotmap.ts` and `wordlist.ts` as dependencies but only passes the entry point to `deno compile`.

## Security Model

This tool handles sensitive cryptographic material (seed phrases). Two independent layers prevent network access:

1. **Deno runtime** — `--deny-net` enforced in Rust/V8, baked into compiled binary
2. **macOS kernel sandbox** — `sandbox.sb` denies all `network*` operations via `sandbox-exec`

Additional measures: interactive mode auto-clears terminal scrollback on quit/interrupt (`\x1b[3J\x1b[2J\x1b[H`), warns about shell history exposure for binary strings, words, and mnemonic phrases passed in argument mode, recommends interactive mode.

**When modifying this codebase:** never add external dependencies, network calls, or file I/O. The tool must remain fully offline and self-contained.

## Key Design Decisions

- **Word indexing is 1-based** (1–2048), matching the BIP39 dot map convention. Array access uses `WORDLIST[index - 1]`.
- **Short input right-pads with zeros:** `"1"` becomes `"100000000000"` (index 2048 = "zoo").
- **Reverse-lookup display stays in the project's 1-based 12-bit format:** checksum validation converts each displayed index back to canonical 0-based BIP39 ordinals and 11-bit mnemonic encoding internally.
- **Whitespace-delimited binary tokens are independent lookups:** in argument, pipe, and interactive mode, binary-only input containing spaces or tabs is split into separate binary lookups; use one contiguous 12-bit string for a single binary lookup.
- **Wordlist is a separate module** so tests can import it directly without fragile regex extraction from source.
