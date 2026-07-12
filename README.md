# pe-diff

A command-line tool for visualizing instruction-level differences between PE binaries (.exe/.dll). It uses `LIEF` to parse the PE structure and `capstone` to disassemble and compare functions byte-by-byte and instruction-by-instruction.

## Features

- **Architecture Support:** Supports ARM64, ARM, X86_64, and X86.
- **Function Checksums:** Quickly identifies modified functions via SHA-256 byte hashing.
- **Instruction-Level Diff:** Identifies the exact mnemonic and operand differences between the original and patched binaries directly in the CLI.
- **Batch Patches:** Automatically generates batch hexadecimal patches which ensure unique byte patterns for safe find-and-replace patching across binaries.

## Installation

```bash
uv sync
```

## Usage

```bash
uv run pe-diff <source_binary> <patched_binary>
```

For batch patch generation:

```bash
uv run pe-diff <source_binary> <patched_binary> -b
```
