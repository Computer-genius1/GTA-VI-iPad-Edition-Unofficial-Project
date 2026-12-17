# Real executable function compatibility scan — 2026-12-16

## Scope

A read-only scan was run against the user-supplied `game_scarlett_master.exe`.
The scanner parses the AMD64 PE32+ exception directory once, validates sorted
runtime-function records, restricts candidates to file-backed executable
sections, and tests functions no larger than 4,096 bytes against the current
experimental translator in `tools/x64_to_arm64_aot.py`.

No executable or translated code was run. The source executable was not changed
or copied into the repository. A translator acceptance would mean only that
the current narrow scalar-return instruction subset accepts the bytes; it
would not establish ABI correctness or game compatibility.

## Results

| Measurement | Result |
|---|---:|
| Runtime-function records | 299,257 |
| Functions over 4,096 bytes (not passed to translator) | 1,391 |
| Functions tested by current translator | 297,866 |
| Accepted by current translator | 0 |
| Rejected as unsupported or invalid | 297,866 |

The dominant first-byte rejection categories were:

| First unsupported opcode | Functions |
|---|---:|
| `0x56` (legacy PUSH r/m register form) | 179,006 |
| `0x41` (REX.B prefix family) | 80,306 |
| `0x48` (REX.W prefix family) | 35,653 |
| `0x55` | 1,257 |
| `0x53` | 1,011 |
| `0x40` | 338 |
| `0x50` | 111 |
| `0x4C` | 65 |

These are byte-level first rejection categories, not a complete instruction
histogram. Prefix bytes such as `0x41`, `0x48`, and `0x4C` are not standalone
instructions; their frequency shows why a real prefix-aware x86-64 decoder is
needed before meaningful translation coverage can be measured.

## Engineering decision

Do not expand the translator by treating these bytes as isolated opcodes.
The next prerequisite is a proper instruction decoder that understands legacy
prefixes, REX, ModRM, SIB, displacement/immediate lengths, and instruction
boundaries. Then add a conservative instruction-semantics layer with explicit
register/flag/memory effects and differential tests. The current translator's
straight-line EAX-return model cannot safely represent the observed function
prologues, register saves, memory operations, calls, branches, SIMD, or Win64
ABI behavior.

## Reproduction

```bash
python tools/x64_function_compat_scan.py game_scarlett_master.exe \
  --max-function-size 4096 \
  --output function-compatibility-report.json
```

The scan is a triage report only. It does not load, relocate, decrypt, patch,
or execute the executable, and it does not establish that the file is a
complete or authentic game build.
