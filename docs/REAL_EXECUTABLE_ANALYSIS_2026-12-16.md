# Real Executable Static Analysis — 2026-12-16

## Scope and safety

This report records read-only static inspection of the user-supplied `game_scarlett_master.exe`. The executable was **not launched, loaded, emulated, patched, or executed**. No proprietary executable bytes or game assets are included in this report.

## Input identity

- File: `game_scarlett_master.exe`
- Size: 120,181,760 bytes
- SHA-256: `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`
- Format: PE32+
- Machine: AMD64 / x86-64 (`0x8664`)
- Image base: `0x140000000`
- Entry-point RVA: `0x056A1EC8`
- Section count: 10

## Sections

| Section | RVA | Virtual size | Raw size |
|---|---:|---:|---:|
| .text | `0x1000` | 99,875,174 | 99,875,328 |
| .rdata | `0x5F41000` | 9,047,052 | 9,047,552 |
| .data | `0x67E2000` | 71,222,168 | 6,434,304 |
| .pdata | `0xABCF000` | 3,591,084 | 3,591,168 |
| .retplne | `0xAF3C000` | 228 | 512 |
| .tls | `0xAF3D000` | 5,249 | 5,632 |
| .voltbl | `0xAF3F000` | 1,828 | 2,048 |
| .xbld | `0xAF40000` | 1,721 | 2,048 |
| .reloc | `0xAF41000` | 1,221,456 | 1,221,632 |
| .xbld | `0xB06C000` | 220 | 512 |

## AMD64 runtime-function metadata

The PE exception data directory points to `.pdata` at RVA `0xABCF000`, with a size of 3,591,084 bytes. The directory is exactly divisible into 12-byte AMD64 runtime-function entries.

- Runtime-function records parsed: **299,257**
- Valid ranges (`BeginAddress < EndAddress`): **299,257**
- Sorted by `BeginAddress`: **yes**
- Median recorded function range: **117 bytes**
- Largest recorded function range: **129,632 bytes**

The entry point `0x056A1EC8` has an exact matching runtime-function record:
- Begin: `0x056A1EC8`
- End: `0x056A1EDA`
- Unwind-info RVA: `0x06798E40`
- Recorded range: 18 bytes

Its disassembly begins:
```asm
sub rsp, 0x28
call 0x056A1EDC
add rsp, 0x28
jmp  0x056A1D54
```

Both control-flow destinations resolve to separate runtime-function records:
- Call destination `0x056A1EDC`: range `[0x056A1EDC, 0x056A1F88)`, 172 bytes.
- Tail-jump destination `0x056A1D54`: range `[0x056A1D54, 0x056A1EC5)`, 369 bytes.

This confirms that the entry point is a small control-flow thunk, not a self-contained scalar-return function.

## Compatibility check against the current AOT prototype

The current `tools/x64_to_arm64_aot.py` prototype accepts only a narrow straight-line subset:
- `MOV EAX, imm32`
- `ADD EAX, imm32` after a known EAX definition
- `XOR EAX, EAX`
- `NOP`
- terminal `RET`, with a known EAX return value

A read-only scan tested all 299,257 runtime-function ranges against that exact byte grammar, applying the prototype's 4,096-byte maximum function-size limit.

- Accepted functions: **0**
- Functions over the 4,096-byte limit: **1,391**
- The remaining functions were rejected at their first unsupported opcode or another explicit grammar condition.

Most common first-byte rejection counts among functions within the size limit:
- `0x56`: 179,006
- `0x41`: 80,306
- `0x48`: 35,653

These are opcode-byte rejection counts, not a complete instruction-frequency analysis. In particular, this scan does **not** decode every instruction or establish the full instruction mix. It establishes that the current prototype is far too narrow to translate any function in this executable.

## Engineering conclusion and next work

1. Preserve the existing fail-closed translator; do not relax it by guessing instruction lengths or semantics.
2. Add a real x86-64 decoder and a bounded instruction/basic-block inventory stage.
3. Use `.pdata` to enumerate functions, then prioritize small leaf functions and simple blocks for differential translation tests.
4. Before expanding translation, explicitly model calling convention, register/flag effects, memory access, branches, relocations, and exception/unwind behavior.
5. Keep all analysis static until a separately designed, isolated test harness is ready.

**Status:** real executable metadata and function boundaries have been inspected successfully. No game boot, runtime compatibility, or gameplay has been demonstrated. This report is an analysis milestone, not a playable port.
