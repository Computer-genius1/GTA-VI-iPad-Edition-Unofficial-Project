# Bounded x86-64 decoder milestone

This change adds a fail-closed instruction-boundary decoder for static triage.
It recognizes a limited set of common x86-64 integer, stack, memory-operand,
call, branch, return, and selected 0F-map encodings. It parses legacy/REX
prefixes (including REX invalidation by a following legacy prefix), ModRM, SIB (including 32-bit address-size override), and displacement/immediate lengths for recognized forms. It now includes common VEX and bounded EVEX vector encodings, EVEX maps 5 and 6 (AVX-512 FP16 families), the 0F 38/3A maps, selected atomic/bit operations, fences, packed conversions, common setcc forms, and legacy 0F 1F /0 multi-byte NOP forms.
Unknown encodings stop decoding with a byte offset. Recent regression coverage includes address-size override/SIB, REX-prefix ordering, EVEX maps 5/6, and 0F 1F /0 NOP lengths. The reachable-path scanner also tracks byte ownership and rejects control-flow targets that land inside an already-decoded instruction, preventing overlapping instruction streams from being counted as valid coverage. The latest PE-inspector CI run passes all 54 repository tests, including three new direct-control-flow edge cases: [run 49963479920](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49963479920).

## What this enables

- Measure whether real .pdata functions can be decoded completely within
  the currently supported instruction families.
- Identify common instruction families and first unsupported locations.
- Build evidence for the next translator implementation steps.
- Run an optional reachable-control-flow scan that follows direct conditional/unconditional branches, continues after direct calls, and skips bytes bypassed by direct jumps. Indirect jumps conservatively terminate a path; this is not full CFG recovery and must not be interpreted as semantic correctness.
- The reachable-path report records direct CALL targets separately (without traversing callees), and records direct branch/CALL targets that leave the current function range. This makes unresolved cross-function edges visible instead of silently dropping them; target lists are capped in the report while total counts are retained.

## What it does not enable

This is not a complete x86-64 decoder, semantic disassembler, emulator, or
x86-to-ARM64 translator. It does not validate every opcode-extension constraint,
execute instructions, track register/flag state, resolve branches, or prove
that decoded bytes form valid reachable instruction paths. Some forms are
length-decoded generically; map support does not imply every opcode in that map
is architecturally valid. Semantic legality still requires a mature decoder
such as Intel XED, Zydis, or Capstone and differential testing. Do not use the
result to execute or patch the supplied executable.

## Tests

Run: python -m unittest discover -s tests -v\n\nFor a read-only PE function coverage report, run:\n\n    python tools/x64_decode_scan.py game_scarlett_master.exe --output decode-scan.json

For a supplementary reachable-path scan (not comparable to the linear byte-coverage
percentage), add `--control-flow`:
    
    python tools/x64_decode_scan.py game_scarlett_master.exe --control-flow --output reachable-scan.json

The next milestone is to run this against bounded .pdata functions, audit decode
coverage, then run both scan modes on the supplied executable. The reachable-path mode
must be audited against indirect branches and jump tables before its results
are treated as reliable. Add semantic translation only for individually
specified and tested instruction forms.
