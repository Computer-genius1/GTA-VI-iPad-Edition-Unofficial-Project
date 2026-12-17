# AOT translator spike (experimental)

This folder now contains the first executable experiment for the proposed offline
x86-64-to-AArch64 path:

- `tools/x64_to_arm64_aot.py` accepts a single straight-line function and emits
  little-endian AArch64 machine-code words.
- The supported x86-64 subset is intentionally tiny: `MOV EAX,imm32`,
  `ADD`, `SUB`, `AND`, `OR`, or `XOR EAX,imm32`, `XOR EAX,EAX`, `NOP`, and terminal `RET`.
- The output uses the AArch64 scalar-return convention (W0). Immediate arithmetic/logic operations materialize the constant in W1 and apply it to W0. Each supported instruction has an explicit encoding. Tests include
  200 deterministic randomized scalar-return comparisons between a small x86
  reference model and a decoder/executor for the emitted AArch64 subset.
- Unsupported, truncated, malformed, or out-of-contract input is rejected with
  the source byte offset. There is no fallback to guessed semantics.

## Run

```bash
python tools/x64_to_arm64_aot.py function.bin -o function.arm64.bin
python -m unittest discover -s tests -v
```

## PE function extraction bridge

The PE inspector can now extract one AMD64 function using the PE exception
directory's `RUNTIME_FUNCTION` (`.pdata`) table:

```bash
python tools/pe_aot_pipeline.py game_scarlett_master.exe \
  --function-rva 0x056A1EC8 \
  --output entry-function.arm64.bin
```

The extractor validates the PE32+ AMD64 header, exception-table bounds and
12-byte record layout, sorted function starts, the selected function range,
its executable-section permissions, raw-file backing, and the associated
aligned `UNWIND_INFO` location. Extraction is capped at 1 MiB by default and
can be lowered with `--max-function-size`. It writes raw bytes only: no image
rebasing, import resolution, relocation application, decryption, or execution.
The AOT translator still rejects functions larger than its 4 KiB input cap
or containing any unsupported instruction. The combined pipeline is covered by
a synthetic PE fixture that extracts a function through `.pdata` and translates
it into AArch64 words and emits an x86-byte-offset to ARM64-byte-offset source map; the pipeline does not execute the output. This bridge has synthetic PE tests;
the actual supplied executable still needs to be present for a real extraction
run.

## First scan against the supplied executable

The first real `.pdata` AOT-acceptance scan is now recorded in
[REAL_EXECUTABLE_AOT_TRIAGE_2026-12-16.md](REAL_EXECUTABLE_AOT_TRIAGE_2026-12-16.md).
Of 297,866 runtime functions within the translator's 4 KiB limit, **zero**
were accepted by the current scalar-only translator; another 1,391 functions
were over the size limit. The earliest rejected functions contain ordinary
compiler prologues with register saves and stack allocation, which the
translator does not support. This is expected evidence that the prototype is
far too narrow for real game code—not a claim that those functions are
intrinsically untranslatable.

The next step is to add a mature x86-64 decoder/semantic reference and a small
IR that models register widths, flags, memory effects, control flow, and
source offsets. Win64 call/stack preservation must be addressed before
compiler-generated prologues and epilogues can be translated safely. Do not
widen the translator by guessing instruction semantics.

## What this proves — and does not prove

This proves only that the repository has a small, deterministic AOT translation
slice with encoding tests, fail-closed behavior, and randomized differential
checks for the supported scalar-return subset. It does not
parse PE files, discover functions, preserve general x86 flags/register state, handle Win64 ABI calls, exceptions,
SIMD, indirect branches, or Xbox APIs. It
does not execute the emitted code, integrate it into the iPad app, or run the
game. The macOS iPad-build workflow now assembles the emitted words into a Mach-O
object with Apple's Clang and disassembles that object with LLVM's AArch64
disassembler, checking that MOVZ/MOVK, ADD/SUB/AND/ORR/EOR, NOP, and RET
encodings decode and that no word is unknown. This validates encoding recognition independently of the
small in-repository decoder; it still does not execute the generated function.
The PE extraction bridge is now present but only synthetic fixtures have exercised it. The next engineering gate is to select small, independently understood functions from the supplied executable, validate their instruction semantics with a mature decoder, and compare translated results against a trusted native x86-64 reference before widening the AOT subset.
