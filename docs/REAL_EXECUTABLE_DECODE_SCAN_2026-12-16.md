# Supplied executable: instruction-boundary coverage scan

## Input and method

This is a read-only scan of the user-supplied executable. The input bytes are
not included in the repository and were not modified or executed.

- File: `game_scarlett_master.exe`
- Size: 120,181,760 bytes
- SHA-256: `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`
- Function source: AMD64 PE exception directory / `.pdata`
- Function size ceiling: 4,096 bytes per function
- Decoder: repository's bounded, fail-closed x86-64 instruction-boundary decoder

## Results

| Measure | Count |
|---|---:|
| Runtime-function records in `.pdata` | 299,257 |
| Functions within the 4,096-byte scan limit | 297,866 |
| Fully decoded byte ranges | 297,861 |
| Ranges where decoding stopped | 5 |
| Functions over the configured size limit | 1,391 |
| Complete decode rate among eligible functions | **99.99832%** |

The five stopped ranges were:

| Function RVA | Reason |
|---|---|
| `0x562B8D0` | EVEX map 5 is not yet recognized |
| `0x562DD16` | EVEX map 5 is not yet recognized |
| `0x562E4CA` | EVEX map 5 is not yet recognized |
| `0x55EB230` | Truncated instruction at the end of the bounded function range |
| `0x5635560` | Unsupported one-byte opcode `0x1F` |

The decoder recognizes common integer and control-flow forms, stack operations,
ModRM/SIB addressing, selected atomic and bit operations, 0F 38/3A forms, VEX
and selected EVEX prefixes, and common SIMD instruction-length patterns.

## Important interpretation

**99.99832% is instruction-boundary coverage, not semantic correctness.**
The decoder determines lengths for a bounded set of instruction families. It
does not prove that every byte is reachable code, validate all opcode-specific
constraints, resolve branch targets, model register/flag effects, implement
Windows or Xbox ABI behavior, translate the functions to ARM64, or execute
anything. A function can be fully length-decoded and still be completely
unsupported by the translator/runtime.

The 1,391 functions above the size ceiling were deliberately not scanned by
this pass. They are not counted as decoder failures.

## Next engineering gates

1. Compare the five remaining stopped ranges with a mature independent decoder
   such as Intel XED, Zydis, or Capstone.
2. Add semantic decoding metadata (register reads/writes, flags, memory effects,
   branch targets) only where independently validated.
3. Build an instruction-by-instruction differential harness before translating
   any additional instruction family.
4. Keep unsupported Xbox imports, graphics, memory, storage, audio, and input
   services separate from CPU-decoder progress.

This scan is a meaningful analysis milestone, but it does not establish that
the supplied executable can boot or run on iPadOS.
