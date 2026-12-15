# AOT translator spike (experimental)

This folder now contains the first executable experiment for the proposed offline
x86-64-to-AArch64 path:

- `tools/x64_to_arm64_aot.py` accepts a single straight-line function and emits
  little-endian AArch64 machine-code words.
- The supported x86-64 subset is intentionally tiny: `MOV EAX,imm32`,
  `ADD EAX,imm32`, `XOR EAX,EAX`, `NOP`, and terminal `RET`.
- The output uses the AArch64 scalar-return convention (W0). ADD uses W1 as a
  temporary. Each supported instruction has an explicit encoding. Tests include
  200 deterministic randomized scalar-return comparisons between a small x86
  reference model and a decoder/executor for the emitted AArch64 subset.
- Unsupported, truncated, malformed, or out-of-contract input is rejected with
  the source byte offset. There is no fallback to guessed semantics.

## Run

```bash
python tools/x64_to_arm64_aot.py function.bin -o function.arm64.bin
python -m unittest discover -s tests -v
```

## What this proves — and does not prove

This proves only that the repository has a small, deterministic AOT translation
slice with encoding tests, fail-closed behavior, and randomized differential
checks for the supported scalar-return subset. It does not
parse PE files, discover functions, preserve general x86 flags/register state,
handle Win64 ABI calls, exceptions, SIMD, indirect branches, or Xbox APIs. It
does not execute the emitted code, integrate it into the iPad app, or run the
game. The next engineering gate is independent validation of emitted words
against an AArch64 assembler/disassembler and a trusted x86 reference, followed
by a real PE function extraction path.
