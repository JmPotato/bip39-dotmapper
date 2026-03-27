/**
 * BIP39 Dot Map Lookup — offline CLI tool (Deno + TypeScript).
 *
 * Converts 12-bit binary dot patterns to BIP39 mnemonic words.
 *
 * Security:
 *   - Deno runtime: --deny-net (Rust-level network denial)
 *   - macOS sandbox: sandbox-exec blocks all network at kernel level
 *   - Zero dependencies, wordlist embedded at compile time
 *   - Interactive mode clears the terminal on exit to reduce scrollback leakage
 *
 * Usage:
 *   ./dotmap 000000111111              # single word
 *   ./dotmap 000000111111 000000000001  # multiple words
 *   ./dotmap                            # interactive mode (recommended)
 *   echo "000000111111" | ./dotmap -    # pipe from stdin
 *
 * Bit weights (left to right): 2048 1024 512 256 128 64 32 16 8 4 2 1
 */

import { WORDLIST, WORDLIST_SHA256 } from "./wordlist.ts";
import * as readline from "node:readline";
import { stdin as input, stdout as output } from "node:process";

// ─── Runtime self-test ──────────────────────────────────────────────
// Verifies the full pipeline (binary parsing + array indexing + wordlist)
// at startup. Catches tampering even if WORDLIST_SHA256 is also patched.

const SELF_TESTS: [string, number, string][] = [
  ["000000000001", 1, "abandon"],
  ["000000111111", 63, "amazing"],
  ["000100011111", 287, "cat"],
  ["100000000000", 2048, "zoo"],
];

for (const [binary, expectedIndex, expectedWord] of SELF_TESTS) {
  const index = parseInt(binary, 2);
  const word = WORDLIST[index - 1];
  if (index !== expectedIndex || word !== expectedWord) {
    throw new Error(
      `SECURITY: Self-test failed — ${binary} → expected #${expectedIndex} "${expectedWord}", got #${index} "${word}"`,
    );
  }
}

// ─── Terminal helpers ───────────────────────────────────────────────

const isTTY = Deno.stdin.isTerminal();
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Clear entire terminal including scrollback buffer. */
function clearScreen(): void {
  if (isTTY) {
    // \x1b[3J = clear scrollback buffer
    // \x1b[2J = clear visible screen
    // \x1b[H  = move cursor to top-left
    Deno.stdout.writeSync(encoder.encode("\x1b[3J\x1b[2J\x1b[H"));
  }
}

function write(s: string): void {
  try {
    Deno.stdout.writeSync(encoder.encode(s));
  } catch (e) {
    if (e instanceof Deno.errors.BrokenPipe) Deno.exit(0);
    throw e;
  }
}

function writeVerifyStatus(prefix = ""): void {
  write(`${prefix}Wordlist SHA-256: ${WORDLIST_SHA256}\n`);
  write(`${prefix}Words: ${WORDLIST.length} | First: ${WORDLIST[0]} | Last: ${WORDLIST[2047]}\n`);
  write(`${prefix}Status: PASS (wordlist + binary lookup verified at startup)\n`);
}

export function splitBufferedLines(remaining: string, chunk: string): { lines: string[]; remaining: string } {
  const parts = (remaining + chunk).split("\n");
  return {
    lines: parts.slice(0, -1),
    remaining: parts.at(-1) ?? "",
  };
}

// ─── Core logic ─────────────────────────────────────────────────────

function dotsToVisual(bits: string): string {
  return [...bits].map((b) => (b === "1" ? "●" : "○")).join(" ");
}

function formatBinaryToken(binaryStr: string): string {
  const raw = binaryStr.trim();

  if (raw.length === 0 || raw.length > 12 || !/^[01]+$/.test(raw)) {
    return `  ERROR: '${binaryStr.trim()}' is not a valid binary string (1-12 bits)`;
  }

  // Right-pad with zeros: e.g. "1" → "100000000000"
  const clean = raw.padEnd(12, "0");

  const index = parseInt(clean, 2);

  if (index < 1 || index > 2048) {
    return `  ERROR: index ${index} out of range (valid: 1-2048)`;
  }

  const word = WORDLIST[index - 1];
  const visual = dotsToVisual(clean);
  const padded = String(index).padEnd(5);
  return `  ${visual}  →  #${padded}${word}`;
}

function formatBinaryLookup(input: string): string {
  return input.trim().split(/\s+/).filter(Boolean).map(formatBinaryToken).join("\n");
}

function wordToIndex(word: string): number {
  return WORDLIST.indexOf(word) + 1;
}

function indexTo12BitBinary(index: number): string {
  return index.toString(2).padStart(12, "0");
}

function formatWordLookupLine(word: string, index: number): string {
  const binary = indexTo12BitBinary(index);
  const padded = String(index).padEnd(5);
  return `  ${word}  →  #${padded}${binary}  →  ${dotsToVisual(binary)}`;
}

function formatWordLookup(word: string): string {
  const clean = word.trim();
  const index = wordToIndex(clean);
  if (index === 0) {
    return `  ERROR: '${clean}' is not in the BIP39 English wordlist`;
  }

  return formatWordLookupLine(clean, index);
}

function displayIndexToMnemonicBits(index: number): string {
  return (index - 1).toString(2).padStart(11, "0");
}

function bitsToBytes(bits: string): ArrayBuffer {
  const buffer = new ArrayBuffer(bits.length / 8);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < bits.length; i += 8) {
    bytes[i / 8] = parseInt(bits.slice(i, i + 8), 2);
  }
  return buffer;
}

function bytesToBits(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(2).padStart(8, "0")).join("");
}

async function validateMnemonicChecksum(indices: number[]): Promise<boolean> {
  const bitstream = indices.map(displayIndexToMnemonicBits).join("");
  const checksumLength = indices.length / 3;
  const entropyLength = bitstream.length - checksumLength;
  const entropyBits = bitstream.slice(0, entropyLength);
  const checksumBits = bitstream.slice(entropyLength);
  const entropy = bitsToBytes(entropyBits);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", entropy));
  return checksumBits === bytesToBits(hash).slice(0, checksumLength);
}

async function formatPhraseLookup(phrase: string): Promise<string> {
  const words = phrase.trim().split(/\s+/).filter(Boolean);
  const entries: { word: string; index: number }[] = [];

  for (let i = 0; i < words.length; i++) {
    const word = words[i];
    const index = wordToIndex(word);
    if (index === 0) {
      return `  ERROR: word ${i + 1} '${word}' is not in the BIP39 English wordlist`;
    }
    entries.push({ word, index });
  }

  const lines = entries.map(({ word, index }) => formatWordLookupLine(word, index));
  const validMnemonicLengths = new Set([12, 15, 18, 21, 24]);

  if (!validMnemonicLengths.has(entries.length)) {
    return `${lines.join("\n")}\n\n  Checksum: SKIPPED (BIP39 checksum only applies to complete 12/15/18/21/24-word mnemonics; got ${entries.length} words)`;
  }

  const checksumValid = await validateMnemonicChecksum(entries.map(({ index }) => index));
  return `${lines.join("\n")}\n\n  Checksum: ${checksumValid ? "PASS" : "FAIL"}`;
}

type ForcedMode = "word" | "phrase" | null;

function detectInputMode(
  input: string,
  forcedMode: ForcedMode = null,
):
  | { kind: "binary" }
  | { kind: "word"; word: string }
  | { kind: "phrase"; phrase: string }
  | { kind: "invalid" } {
  const trimmed = input.trim();

  if (forcedMode === "word") {
    return { kind: "word", word: trimmed };
  }

  if (forcedMode === "phrase") {
    return { kind: "phrase", phrase: trimmed };
  }

  if (/^[01\s]+$/.test(trimmed)) {
    return { kind: "binary" };
  }

  const words = trimmed.split(/\s+/).filter(Boolean);
  if (words.length <= 1) {
    return { kind: "word", word: trimmed };
  }

  const hasBinaryWord = words.some((word) => /^[01]+$/.test(word));
  const hasNonBinaryWord = words.some((word) => !/^[01]+$/.test(word));

  if (hasBinaryWord && hasNonBinaryWord) {
    return { kind: "invalid" };
  }

  return { kind: "phrase", phrase: trimmed };
}

async function dispatchLookup(input: string, forcedMode: ForcedMode = null): Promise<string> {
  const mode = detectInputMode(input, forcedMode);
  switch (mode.kind) {
    case "binary":
      return formatBinaryLookup(input);
    case "word":
      return formatWordLookup(mode.word);
    case "phrase":
      return await formatPhraseLookup(mode.phrase);
    case "invalid":
      return `  ERROR: '${input.trim()}' is not a valid binary string or BIP39 word sequence`;
  }
}

export async function handleInteractiveLine(line: string): Promise<string> {
  return await dispatchLookup(line);
}

async function processInteractiveLine(line: string): Promise<"continue" | "quit"> {
  const command = parseInteractiveCommand(line);

  if (command === "quit") {
    clearScreen();
    return "quit";
  }

  if (command === "clear") {
    clearScreen();
    write("BIP39 Dot Map Lookup (interactive)\n");
    write("──────────────────────────────────\n\n");
    return "continue";
  }

  if (command === "verify") {
    writeVerifyStatus("  ");
    write("\n");
    return "continue";
  }

  write(await handleInteractiveLine(line) + "\n\n");
  return "continue";
}

export function parseInteractiveCommand(line: string): "clear" | "verify" | "quit" | null {
  switch (line) {
    case "c":
      return "clear";
    case "v":
      return "verify";
    case "q":
    case "quit":
    case "exit":
      return "quit";
    default:
      return null;
  }
}

// ─── Interactive mode ───────────────────────────────────────────────

async function interactiveMode(): Promise<void> {
  write("BIP39 Dot Map Lookup (interactive)\n");
  write("──────────────────────────────────\n");
  write("Bit weights: 2048 1024 512 256 128 64 32 16 8 4 2 1\n");
  write("Commands: 'c' to clear screen, 'v' to check integrity, 'q' to quit, ↑/↓ for history, ←/→ to edit\n");
  write("Exit with Ctrl+C or Ctrl+D (clears screen in interactive mode)\n\n");

  const rl = readline.createInterface({
    input,
    output,
    terminal: true,
    historySize: 100,
    removeHistoryDuplicates: false,
    prompt: "→ ",
  });

  try {
    rl.on("SIGINT", () => {
      clearScreen();
      Deno.exit(0);
    });

    rl.prompt();

    for await (const rawLine of rl) {
      const line = rawLine.trim();
      if (!line) {
        rl.prompt();
        continue;
      }

      const status = await processInteractiveLine(line);
      if (status === "quit") {
        rl.close();
        return;
      }

      rl.prompt();
    }

    clearScreen();
  } finally {
    rl.close();
  }
}

// ─── Stdin pipe mode ────────────────────────────────────────────────

async function pipeMode(): Promise<void> {
  const buf = new Uint8Array(4096);
  let remaining = "";

  while (true) {
    const n = await Deno.stdin.read(buf);
    if (n === null) break;

    const split = splitBufferedLines(remaining, decoder.decode(buf.subarray(0, n)));
    remaining = split.remaining;

    for (const line of split.lines) {
      const trimmed = line.trim();
      if (trimmed) write(await dispatchLookup(trimmed) + "\n");
    }
  }

  if (remaining.trim()) {
    write(await dispatchLookup(remaining.trim()) + "\n");
  }
}

// ─── Main ───────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const args = Deno.args;

  if (args.length === 0) {
    if (isTTY) {
      // Interactive mode
      try {
        await interactiveMode();
      } catch (e) {
        if (e instanceof Deno.errors.Interrupted) {
          clearScreen();
        } else {
          throw e;
        }
      }
    } else {
      // Pipe mode (stdin is not a terminal)
      await pipeMode();
    }
    return;
  }

  if (args.includes("--verify") && !(args.length === 1 && args[0] === "--verify")) {
    write("ERROR: --verify cannot be combined with other arguments\n");
    return;
  }

  if (args.includes("-") && !(args.length === 1 && args[0] === "-")) {
    write("ERROR: - must be used alone\n");
    return;
  }

  // Verify mode
  if (args.length === 1 && args[0] === "--verify") {
    writeVerifyStatus();
    return;
  }

  // Stdin pipe mode with explicit "-" argument
  if (args.length === 1 && args[0] === "-") {
    await pipeMode();
    return;
  }

  const hasWordFlag = args.includes("--word");
  const hasWordsFlag = args.includes("--words");

  if (hasWordFlag && hasWordsFlag) {
    write("ERROR: --word and --words cannot be used together\n");
    return;
  }

  if (args[0] === "--word") {
    const tokens = args[1]?.trim().split(/\s+/).filter(Boolean) ?? [];
    if (args.length !== 2 || tokens.length !== 1) {
      write("ERROR: --word expects exactly one BIP39 word\n");
      return;
    }

    write(await dispatchLookup(args[1], "word") + "\n");
    return;
  }

  if (hasWordFlag) {
    write("ERROR: --word expects exactly one BIP39 word\n");
    return;
  }

  if (args[0] === "--words") {
    const tokens = args[1]?.trim().split(/\s+/).filter(Boolean) ?? [];
    if (args.length !== 2) {
      write("ERROR: --words cannot be combined with extra positional arguments\n");
      return;
    }

    if (tokens.length < 2) {
      write("ERROR: --words expects a space-separated BIP39 phrase of at least two words\n");
      return;
    }

    write(await dispatchLookup(args[1], "phrase") + "\n");
    return;
  }

  if (hasWordsFlag) {
    write("ERROR: --words cannot be combined with extra positional arguments\n");
    return;
  }

  // Argument mode — process each arg
  for (const arg of args) {
    write(await dispatchLookup(arg) + "\n");
  }

  // Security warning for argument mode (only if TTY)
  if (isTTY) {
    write(
      "\n\x1b[33m⚠ Security: binary strings, words, and mnemonic phrases passed as arguments are visible in shell history and process list.\n" +
      "  Consider using interactive mode (no arguments) instead, especially for sensitive mnemonic phrases.\n" +
      "  Run 'clear' or 'reset' to clear terminal scrollback.\x1b[0m\n",
    );
  }
}

if (import.meta.main) {
  // Handle SIGINT (Ctrl+C) — clear screen before exit
  Deno.addSignalListener("SIGINT", () => {
    clearScreen();
    Deno.exit(0);
  });

  await main();
}
