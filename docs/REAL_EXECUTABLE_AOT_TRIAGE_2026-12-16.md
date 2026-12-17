# Real executable AOT compatibility triage — 2026-12-16

## Result

A read-only scan was run against the user-supplied `game_scarlett_master.exe` using the repository's current bounded AOT acceptance rules. The executable was analyzed locally with a small harness mirroring the repository's `scan` and `translate` acceptance logic; the proprietary input was not uploaded to GitHub, and CI continues to test synthetic fixtures rather than this file.

| Measurement | Result |
|---|---:|
| Input size | 120,181,760 bytes |
| Input SHA-256 | `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993` |
| AMD64 `.pdata` runtime-function records | 299,257 |
| Functions within the 4,096-byte translator limit | 297,866 |
| Functions larger than the translator limit | 1,391 |
| Functions accepted by the current AOT subset | **0** |
| Functions rejected / outside the current subset | 297,866 |

The current translator accepts only straight-line scalar-return functions made from `MOV EAX,imm32`, immediate `ADD/SUB/AND/OR/XOR EAX`, `XOR EAX,EAX`, `NOP`, and terminal `RET`. It does not yet parse general prefixes, register saves, stack frames, memory operands, branches, calls, or the Win64 ABI. Therefore, zero accepted functions is an honest measure of the current prototype's narrowness—not evidence that the executable contains no translatable code.

## What the first rejected functions show

The earliest functions begin with ordinary compiler-generated prologues such as:

- `56 57 53 48 83 EC 20` — register saves followed by stack allocation.
- `56 48 83 EC 20` — register save followed by stack allocation.
- `41 56 56 57 53 48 83 EC 38` — extended-register and nonvolatile-register saves followed by stack allocation.

These are outside the translator's current scalar-only contract. The most common first-byte rejection reasons were `0x56` (179,006 functions), `0x41` (80,306), and `0x48` (35,653). These are first-byte buckets from a fail-closed translator, not a complete instruction-frequency analysis: `0x41` and `0x48` are commonly REX prefixes, and the current AOT parser does not yet consume general prefixes.

Ten small functions reached a `RET` without a known EAX definition. The scanner did not assume that their return value was meaningful or invent one.

## Engineering conclusion

The current AOT experiment is not yet a viable route to broad game execution. The next CPU milestone is not to blindly add opcodes. It is to:

1. Introduce a mature x86-64 decoder/semantic reference for selecting and validating real functions.
2. Build a small intermediate representation that records register widths, flags, memory effects, control flow, and source offsets.
3. Implement the Win64 calling convention and stack/register preservation before translating compiler-generated prologues and epilogues.
4. Select a small, independently understood function from the supplied executable, translate it, and compare its results and side effects against a trusted native x86-64 reference.
5. Add only instruction families exercised by that validated function, with differential tests.

This report is static analysis only. No executable code was run, no AArch64 output was executed, and no proprietary game data was added to the repository. The result does not establish authenticity, provenance, or licensing of the input file, and it does not demonstrate game startup or gameplay on iPad.
