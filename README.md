# BIP39 Dot Map Lookup

Offline CLI tool that converts 12-bit binary dot patterns to BIP39 mnemonic words, and can reverse-lookup BIP39 words or phrases back to their dot-map binary form. For verifying mnemonic phrases recorded as [dot maps](https://github.com/OneKeyHQ/bip39-dotmap).

## Security

Two independent layers prevent network access — even if one is compromised, the other blocks it.

| Layer | Mechanism | Enforcement |
|-------|-----------|-------------|
| Deno runtime | `--deny-net` baked into binary at compile time | Rust (V8 sandbox) |
| macOS sandbox | `sandbox-exec` denies all `network*` operations | Kernel |

Additional measures:
- Zero external dependencies — wordlist embedded at compile time
- Interactive mode avoids shell history and `ps` exposure
- Interactive mode clears the terminal (including scrollback buffer) on quit/Ctrl+C/Ctrl+D
- Argument mode is supported for convenience, but interactive mode is safer for sensitive words and mnemonic phrases

## Usage

```bash
# Build (compiles to self-contained binary with permissions baked in)
make

# Interactive mode (recommended — safest)
make run          # with kernel sandbox
./dotmap          # without kernel sandbox

# Argument mode
./dotmap 000000111111 000000000001
./dotmap "000000000001 100000000000"
./dotmap abandon
./dotmap --word zoo
./dotmap --words "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# Pipe mode
echo "000000111111" | ./dotmap -
printf '000000000001 100000000000\n' | ./dotmap -
printf 'abandon ability able\n' | ./dotmap -

# Short input (trailing zeros auto-padded)
./dotmap 1        # → #2048 zoo
./dotmap 0000001  # → #32   advance
```

Bit weights (left to right): `2048 1024 512 256 128 64 32 16 8 4 2 1`

## Safest usage flow

1. Disconnect from network (Wi-Fi off / unplug)
2. `make run` (interactive mode through kernel sandbox)
3. Enter binary strings, words, or mnemonic phrases, use ↑/↓ to recall input history and ←/→ to edit, then verify the output
4. Type `q` or Ctrl+C to exit (interactive mode clears screen + scrollback)
5. Reconnect

## Reverse Lookup

Single words can be auto-detected or forced with `--word`:

```bash
./dotmap abandon
./dotmap --word zoo
```

Example output:

```text
  abandon  →  #1    000000000001  →  ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ●
```

Phrases use `--words` in argument mode so the shell keeps them as one logical input:

```bash
./dotmap --words "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
```

Example output:

```text
  abandon  →  #1    000000000001  →  ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ●
  abandon  →  #1    000000000001  →  ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ●
  about    →  #4    000000000100  →  ○ ○ ○ ○ ○ ○ ○ ○ ○ ● ○ ○

  Checksum: PASS
```

Interactive mode and pipe mode also accept words and phrases one line at a time. Binary-only input containing spaces or tabs is split into multiple independent binary lookups; if you need one 12-bit lookup, pass it as one contiguous binary string. For sensitive mnemonic phrases, prefer interactive mode over argument mode so the phrase is not exposed via shell history or process listings.

## Build & Test

Requires [Deno](https://deno.land). The full test suite also uses `python3` for interactive TTY coverage.

```bash
make          # compile
make test     # run all tests (SHA-256 integrity, full 2048-word verification, reverse-lookup routing, and checksum coverage)
make run      # compile + run through macOS kernel sandbox
make clean    # remove compiled binary
```

## References

- [BIP-0039 Specification](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- [OneKeyHQ Dot Map](https://github.com/OneKeyHQ/bip39-dotmap)
- [BIP-0039 English Wordlist](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt) (SHA-256: `2f5eed53...3b24dbda`)

## License

MIT. See [LICENSE](./LICENSE).
