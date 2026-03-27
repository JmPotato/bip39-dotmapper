# Changelog

## 1.0.0 — 2026-03-27

Initial release.

- Offline CLI for BIP39 dot map to mnemonic word lookup
- Three input modes: interactive (recommended), argument, pipe
- SHA-256 wordlist integrity verification at startup
- Runtime self-tests for defense-in-depth against wordlist tampering
- Dual-layer network denial: Deno `--deny-net` (Rust/V8) + macOS kernel sandbox
- Interactive mode auto-clears terminal scrollback on exit to prevent seed phrase leakage
- Shell history exposure warning in argument mode
- Full test suite: all 2048 binary-to-word mappings verified via subprocess
- Reverse lookup from BIP39 words and phrases to 12-bit dot-map binary output
- Checksum PASS/FAIL/SKIPPED reporting for mnemonic phrases
- Interactive mode and pipe mode now accept BIP39 words and phrases
- Binary-only input containing spaces or tabs is treated as multiple independent lookups
