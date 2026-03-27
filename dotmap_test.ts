/**
 * Tests for BIP39 Dot Map Lookup.
 *
 * Verifies:
 *   1. Wordlist integrity — SHA-256 matches official BIP39 English wordlist
 *   2. Full verification — all 2048 binary→word mappings
 *   3. Right-pad — short input auto-pads trailing zeros
 *   4. Error handling — invalid inputs
 *   5. Dot pattern visual — ● / ○ output matches binary input for all 2048 words
 *
 * Run: deno test --allow-read --allow-run dotmap_test.ts
 */

import {
  assertEquals,
  assertStringIncludes,
} from "https://deno.land/std@0.224.0/assert/mod.ts";
import {
  handleInteractiveLine,
  parseInteractiveCommand,
  splitBufferedLines,
} from "./dotmap.ts";
import { WORDLIST, WORDLIST_SHA256 } from "./wordlist.ts";

// ─── Helper ─────────────────────────────────────────────────────────

async function runDotmap(...args: string[]): Promise<string> {
  const cmd = new Deno.Command("deno", {
    args: ["run", "--deny-net", "dotmap.ts", ...args],
    stdout: "piped",
    stderr: "piped",
  });
  const output = await cmd.output();
  return new TextDecoder().decode(output.stdout).trim();
}

async function runInteractiveSession(...inputs: string[]): Promise<string> {
  const script = `
import base64
import os
import pty
import select
import subprocess
import sys
import time

payloads = [base64.b64decode(item) for item in sys.argv[1:]]
master, slave = pty.openpty()
proc = subprocess.Popen(
    ['deno', 'run', '--deny-net', 'dotmap.ts'],
    stdin=slave,
    stdout=slave,
    stderr=slave,
    close_fds=True,
)
os.close(slave)

def read_available(timeout):
    out = bytearray()
    deadline = time.time() + timeout
    while time.time() < deadline:
        readable, _, _ = select.select([master], [], [], 0.05)
        if not readable:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)

output = bytearray(read_available(0.5))
for payload in payloads:
    os.write(master, payload)
    output.extend(read_available(0.5))

proc.wait(timeout=2)
os.close(master)
sys.stdout.buffer.write(bytes(output))
`;

  const cmd = new Deno.Command("python3", {
    args: ["-c", script, ...inputs.map((input) => btoa(input))],
    stdout: "piped",
    stderr: "piped",
  });
  const output = await cmd.output();
  return new TextDecoder().decode(output.stdout);
}

function parseResults(text: string): Map<number, string> {
  const results = new Map<number, string>();
  for (const line of text.split("\n")) {
    const m = line.match(/#(\d+)\s+(\S+)/);
    if (m) results.set(parseInt(m[1]), m[2]);
  }
  return results;
}

// ─── 1. Wordlist integrity ──────────────────────────────────────────

Deno.test("wordlist: SHA-256 matches official BIP39 English wordlist", async () => {
  // The runtime check in wordlist.ts already verifies at import time.
  // This test double-checks and ensures WORDLIST_SHA256 matches the official hash.
  const OFFICIAL_SHA256 =
    "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

  assertEquals(WORDLIST.length, 2048);
  assertEquals(WORDLIST_SHA256, OFFICIAL_SHA256, "Exported hash constant is wrong");

  const hash = Array.from(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(WORDLIST.join("\n") + "\n"),
      ),
    ),
  )
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  assertEquals(hash, OFFICIAL_SHA256, "SHA-256 mismatch with official BIP39 English wordlist");
});

// ─── 2. Full verification — all 2048 mappings ───────────────────────

Deno.test("full: all 2048 binary→word mappings are correct", async () => {
  const toBin = (n: number) => n.toString(2).padStart(12, "0");
  const allBinaries = Array.from({ length: 2048 }, (_, i) => toBin(i + 1));

  const BATCH = 256;
  let passed = 0;
  const failures: string[] = [];

  for (let offset = 0; offset < 2048; offset += BATCH) {
    const batch = allBinaries.slice(offset, offset + BATCH);
    const output = await runDotmap(...batch);
    const results = parseResults(output);

    for (let j = 0; j < batch.length; j++) {
      const index = offset + j + 1;
      const expected = WORDLIST[index - 1];
      const actual = results.get(index);
      if (actual === expected) passed++;
      else failures.push(`#${index} ${toBin(index)}: expected "${expected}", got "${actual}"`);
    }
  }

  if (failures.length > 0) {
    throw new Error(`${failures.length} mismatches:\n${failures.join("\n")}`);
  }
  assertEquals(passed, 2048);
});

// ─── 3. Right-pad (short input) ─────────────────────────────────────

Deno.test("right-pad: '1' → #2048 zoo", async () => {
  const output = await runDotmap("1");
  assertStringIncludes(output, "#2048");
  assertStringIncludes(output, "zoo");
});

Deno.test("right-pad: '0000001' → #32 advance", async () => {
  const output = await runDotmap("0000001");
  assertStringIncludes(output, "#32");
  assertStringIncludes(output, "advance");
});

// ─── 4. Error cases ─────────────────────────────────────────────────

Deno.test("error: all zeros → out of range", async () => {
  const output = await runDotmap("000000000000");
  assertStringIncludes(output, "ERROR");
});

Deno.test("error: non-binary characters", async () => {
  const output = await runDotmap("01234");
  assertStringIncludes(output, "ERROR");
});

Deno.test("error: too many bits", async () => {
  const output = await runDotmap("0000000000001");
  assertStringIncludes(output, "ERROR");
});

Deno.test("word: auto-detects a single BIP39 word", async () => {
  const output = await runDotmap("abandon");
  assertStringIncludes(output, "abandon");
  assertStringIncludes(output, "#1");
  assertStringIncludes(output, "000000000001");
  assertStringIncludes(output, "○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ●");
});

Deno.test("word: --word forces reverse lookup", async () => {
  const output = await runDotmap("--word", "zoo");
  assertStringIncludes(output, "zoo");
  assertStringIncludes(output, "#2048");
  assertStringIncludes(output, "100000000000");
});

Deno.test("flags: --words rejects a single word", async () => {
  const output = await runDotmap("--words", "abandon");
  assertStringIncludes(output, "ERROR");
  assertStringIncludes(output, "at least two words");
});

Deno.test("error: invalid single word reports wordlist failure", async () => {
  const output = await runDotmap("aband0n");
  assertStringIncludes(output, "ERROR");
  assertStringIncludes(output, "not in the BIP39 English wordlist");
});

Deno.test("flags: strict flag combinations are rejected", async () => {
  assertStringIncludes(await runDotmap("--word", "abandon", "extra"), "ERROR: --word expects exactly one BIP39 word");
  assertStringIncludes(
    await runDotmap("--word", "abandon", "--words", "abandon ability"),
    "ERROR: --word and --words cannot be used together",
  );
  assertStringIncludes(
    await runDotmap("--words", "abandon ability", "extra"),
    "ERROR: --words cannot be combined with extra positional arguments",
  );
  assertStringIncludes(await runDotmap("-", "extra"), "ERROR: - must be used alone");
  assertStringIncludes(await runDotmap("abandon", "-"), "ERROR: - must be used alone");
  assertStringIncludes(
    await runDotmap("abandon", "--verify"),
    "ERROR: --verify cannot be combined with other arguments",
  );
});

Deno.test("words: --words prints one line per word and checksum PASS", async () => {
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const output = await runDotmap("--words", phrase);
  assertStringIncludes(output, "abandon");
  assertStringIncludes(output, "about");
  assertStringIncludes(output, "Checksum: PASS");
});

Deno.test("words: checksum FAIL for valid words with invalid mnemonic checksum", async () => {
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
  const output = await runDotmap("--words", phrase);
  assertStringIncludes(output, "Checksum: FAIL");
});

Deno.test("words: checksum PASS for a valid 24-word mnemonic", async () => {
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
  const output = await runDotmap("--words", phrase);
  assertStringIncludes(output, "art");
  assertStringIncludes(output, "Checksum: PASS");
});

Deno.test("words: checksum skipped for non-standard phrase length", async () => {
  const output = await runDotmap("--words", "abandon ability able");
  assertStringIncludes(output, "Checksum: SKIPPED");
});

Deno.test("error: mixed malformed input is rejected", async () => {
  const output = await runDotmap("abandon 1010");
  assertStringIncludes(output, "ERROR");
  assertStringIncludes(output, "not a valid binary string or BIP39 word sequence");
});

Deno.test("error: invalid word in phrase reports its position with no partial output", async () => {
  const output = await runDotmap("--words", "abandon ability aband0n");
  assertStringIncludes(output, "ERROR: word 3 'aband0n'");
  assertEquals(output.includes("000000000001"), false);
});

// ─── 5. Dot pattern visual ───────────────────────────────────────

function binaryToDots(binary: string): string {
  return [...binary].map((b) => (b === "1" ? "●" : "○")).join(" ");
}

Deno.test("dots: visual pattern matches binary input", async () => {
  const cases: [string, string][] = [
    ["000000000001", "○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ●"],  // #1    — single rightmost dot
    ["100000000000", "● ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ○"],  // #2048 — single leftmost dot
    ["000000111111", "○ ○ ○ ○ ○ ○ ● ● ● ● ● ●"],  // #63   — right half filled
    ["000100011111", "○ ○ ○ ● ○ ○ ○ ● ● ● ● ●"],  // #287  — scattered (cat)
    ["010101010101", "○ ● ○ ● ○ ● ○ ● ○ ● ○ ●"],  // #1365 — alternating
    ["011111111111", "○ ● ● ● ● ● ● ● ● ● ● ●"],  // #2047 — all but leftmost
  ];

  for (const [binary, expectedDots] of cases) {
    const output = await runDotmap(binary);
    assertStringIncludes(output, expectedDots, `dot mismatch for ${binary}`);
  }
});

Deno.test("dots: right-padded short input shows correct 12-dot pattern", async () => {
  // "1" pads to "100000000000" → leftmost dot only
  const output1 = await runDotmap("1");
  assertStringIncludes(output1, "● ○ ○ ○ ○ ○ ○ ○ ○ ○ ○ ○");

  // "0000001" pads to "000000100000" → single dot in position 7
  const output2 = await runDotmap("0000001");
  assertStringIncludes(output2, "○ ○ ○ ○ ○ ○ ● ○ ○ ○ ○ ○");
});

Deno.test("dots: all 2048 dot patterns match their binary input", async () => {
  const toBin = (n: number) => n.toString(2).padStart(12, "0");
  const allBinaries = Array.from({ length: 2048 }, (_, i) => toBin(i + 1));

  const BATCH = 256;
  let verified = 0;
  const failures: string[] = [];

  for (let offset = 0; offset < 2048; offset += BATCH) {
    const batch = allBinaries.slice(offset, offset + BATCH);
    const output = await runDotmap(...batch);

    for (const line of output.split("\n")) {
      const m = line.match(/#(\d+)/);
      if (!m) continue;
      const index = parseInt(m[1]);
      const expectedDots = binaryToDots(toBin(index));
      if (line.includes(expectedDots)) {
        verified++;
      } else {
        failures.push(`#${index} ${toBin(index)}: expected "${expectedDots}" not found in "${line.trim()}"`);
      }
    }
  }

  if (failures.length > 0) {
    throw new Error(`${failures.length} dot pattern mismatches:\n${failures.join("\n")}`);
  }
  assertEquals(verified, 2048);
});

// ─── 6. --verify flag ──────────────────────────────────────────

Deno.test("verify: --verify flag reports wordlist info", async () => {
  const output = await runDotmap("--verify");
  assertStringIncludes(output, "SHA-256");
  assertStringIncludes(output, "2048");
  assertStringIncludes(output, "PASS");
});

Deno.test("args: multiple positional inputs remain independent lookups", async () => {
  const output = await runDotmap("000000000001", "abandon");
  assertStringIncludes(output, "abandon");
  assertStringIncludes(output, "000000000001");
});

Deno.test("flags: --verify cannot be combined with other args", async () => {
  const output = await runDotmap("--verify", "abandon");
  assertStringIncludes(output, "ERROR");
  assertStringIncludes(output, "cannot be combined with other arguments");
});

// ─── 6. Space-separated input ────────────────────────────────────

Deno.test("spaces: binary with spaces is accepted", async () => {
  const output = await runDotmap("000000000001 100000000000");
  assertStringIncludes(output, "#1");
  assertStringIncludes(output, "abandon");
  assertStringIncludes(output, "#2048");
  assertStringIncludes(output, "zoo");
});

Deno.test("spaces: binary with tabs is accepted", async () => {
  const output = await runDotmap("000000000001\t100000000000");
  assertStringIncludes(output, "#1");
  assertStringIncludes(output, "abandon");
  assertStringIncludes(output, "#2048");
  assertStringIncludes(output, "zoo");
});

// ─── 7. Pipe mode ────────────────────────────────────────────────

Deno.test("pipe: reads binary strings from stdin", async () => {
  const cmd = new Deno.Command("deno", {
    args: ["run", "--deny-net", "dotmap.ts", "-"],
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  });
  const child = cmd.spawn();
  const writer = child.stdin.getWriter();
  await writer.write(new TextEncoder().encode("000000000001\n000000111111\n"));
  await writer.close();
  const { stdout } = await child.output();
  const text = new TextDecoder().decode(stdout);
  assertStringIncludes(text, "abandon");
  assertStringIncludes(text, "amazing");
});

Deno.test("pipe: reads phrase lines from stdin", async () => {
  const cmd = new Deno.Command("deno", {
    args: ["run", "--deny-net", "dotmap.ts", "-"],
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  });
  const child = cmd.spawn();
  const writer = child.stdin.getWriter();
  await writer.write(new TextEncoder().encode("abandon ability able\n"));
  await writer.close();
  const { stdout } = await child.output();
  const text = new TextDecoder().decode(stdout);
  assertStringIncludes(text, "abandon");
  assertStringIncludes(text, "ability");
  assertStringIncludes(text, "able");
  assertStringIncludes(text, "Checksum: SKIPPED");
});

// ─── 8. Interactive commands ─────────────────────────────────────

Deno.test("interactive commands: recognized commands", () => {
  assertEquals(parseInteractiveCommand("c"), "clear");
  assertEquals(parseInteractiveCommand("v"), "verify");
  assertEquals(parseInteractiveCommand("q"), "quit");
  assertEquals(parseInteractiveCommand("quit"), "quit");
  assertEquals(parseInteractiveCommand("exit"), "quit");
  assertEquals(parseInteractiveCommand("clear"), null);
  assertEquals(parseInteractiveCommand("verify"), null);
  assertEquals(parseInteractiveCommand("000000000001"), null);
});

Deno.test("interactive routing: non-command input is delegated to the shared lookup dispatcher", async () => {
  const output = await handleInteractiveLine("abandon ability able");
  assertStringIncludes(output, "abandon");
  assertStringIncludes(output, "ability");
  assertStringIncludes(output, "Checksum: SKIPPED");
});

Deno.test("interactive routing: space-separated binary inputs are handled independently", async () => {
  const output = await handleInteractiveLine("000000000001 100000000000");
  assertStringIncludes(output, "#1");
  assertStringIncludes(output, "abandon");
  assertStringIncludes(output, "#2048");
  assertStringIncludes(output, "zoo");
});

Deno.test("buffered lines: splits complete lines and preserves trailing fragment", () => {
  const result = splitBufferedLines("abandon", " ability\nable\npar");
  assertEquals(result.lines, ["abandon ability", "able"]);
  assertEquals(result.remaining, "par");
});

Deno.test("interactive: up arrow recalls previous input via TTY history", async () => {
  const output = await runInteractiveSession("000000000001\r", "\x1b[A\r", "q\r");
  assertEquals(output.match(/#1\s+abandon/g)?.length ?? 0, 2);
});

Deno.test("interactive: left arrow moves cursor for in-line editing", async () => {
  const output = await runInteractiveSession("00000000001\x1b[D0\r", "q\r");
  assertStringIncludes(output, "#1    abandon");
});
