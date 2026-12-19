# GTA VI iPad Edition — Unofficial Compatibility Research

An independent research project investigating the feasibility of running an authorized Xbox Scarlett-targeted x86-64 executable locally on Apple Silicon iPad hardware.

**This is not an official Rockstar Games product, not affiliated with Rockstar Games or Take-Two Interactive, and not currently a working GTA VI port.** The repository does not distribute Rockstar source code, game binaries, map data, models, textures, audio, or other proprietary content.

## Fresh development direction

Development is now guided by the user-supplied `game_scarlett_master.exe`, which was inspected locally in read-only mode. The executable bytes are not stored in this repository. Its SHA-256 matches the reference hash already recorded by the project; that establishes byte identity with the reference, not provenance, authorship, licensing, or authenticity. The inspected file is an AMD64 PE32+ Windows GUI image with 10 sections, 68 imported modules / 587 symbols, 599,676 relocation entries, 299,257 AMD64 exception-table entries (8,653 unique unwind records, 529 handlers, 500 chained records), and two TLS callbacks. It imports Xbox Scarlett/GDK components including `d3d12_xs.dll`, `xmem.dll`, `xg_xs.dll`, `XboxBvhBuilder.dll`, Xbox audio/input, and video components. These findings do not prove that the file is a complete or authentic GTA VI build. See the [static executable assessment](docs/SUPPLIED_SCARLETT_EXECUTABLE_ASSESSMENT.md) and [complete imported-module inventory](docs/SUPPLIED_SCARLETT_IMPORT_MODULES.md).

## How much work remains?

**Overall status: early compatibility research / proof-of-concept. This project is not close to a playable GTA VI iPad release yet.** There is no honest single completion percentage: the remaining work includes several independent, very large subsystems, and the current prototypes have not yet been proven against a real game startup on an iPad.

### Completed foundations
- Read-only PE inspection, bounded guest image/memory structures, relocation handling, TLS/TEB/PEB scaffolding, and a limited instruction interpreter.
- A native SwiftUI/Metal diagnostic app that builds for the iPad simulator and compiles for an unsigned physical-device target.
- Synthetic tests for selected loader, interpreter, import-dispatch, TLS, decoder, and translation behavior.
- A small host-side x86-64-to-ARM64 AOT experiment. It currently handles only a tiny straight-line scalar subset; it is **not** a general translator and is **not connected to the iPad app**.

### Major work still outstanding

| Area | Current state | Remaining work |
|---|---|---|
| Real executable analysis | Static metadata inspected; corrected decoder scan still pending | Re-run both scan modes with the corrected decoder; independently validate instruction legality and identify reachable startup code |
| CPU execution | Limited interpreter plus tiny standalone AOT experiment | Build a production-capable AOT/IR pipeline, cover the instructions actually reached, preserve flags/registers/memory semantics, and validate with differential tests |
| Guest process and ABI | Partial loader, stack, TLS, TEB/PEB and import-thunk scaffolding | Complete Win64 ABI behavior, exceptions/unwinding, security initialization, threading, callbacks, and real-image startup validation |
| Imports and Xbox services | 68 modules / 587 imported symbols inventoried; 31 pairs marked implemented with test evidence; 40 exact resolver matches | 547 symbols still have no exact resolver match; nine exact resolver matches are not marked implemented. Build and validate required Windows/Xbox service adapters rather than returning fabricated results |
| Memory system | Sparse image map and bounded overlays | Guest heap, virtual allocation, working-set behavior, address-space/alias semantics, and memory-pressure handling |
| Graphics | Metal triangle capability test only | D3D12.X-to-Metal device/queue/resource/descriptor/synchronization/presentation translation, Xbox shader translation, and GPU residency/streaming |
| Storage, input, audio and media | Dependencies catalogued | Implement the required GDK/DirectStorage, controller, audio/APU, video, networking and platform service contracts |
| Integration and performance | No real game boot | Connect all subsystems, diagnose real startup failures, test on physical iPad hardware, and achieve stable rendering, controls, audio, streaming and frame pacing |

### Milestones required before calling it playable

1. **Real startup trace:** run the supplied executable's TLS callbacks and entry point in the controlled guest environment on an actual iPad, with no guessed import results.
2. **Stable runtime:** resolve the required startup imports, memory allocation, ABI, exception and threading behavior.
3. **First real rendered game frame:** create a working D3D12.X compatibility path and translate the required shaders/resources to Metal.
4. **Playable test session:** integrate storage/asset streaming, input, audio, rendering and performance work on the target iPad.
5. **Release readiness:** repeatable builds, installation/signing, crash handling, compatibility documentation and testing on supported devices.

The stages are dependencies, not a promise or schedule. A blocker in the CPU execution strategy or Xbox graphics interfaces could require major architectural changes. The project may ultimately prove infeasible on iPadOS; that has not been ruled out.

## Technical status

- [x] Inspect executable format, architecture, sections and imported modules.
- [x] Record the input file's SHA-256 in the assessment.
- [x] Document the proposed compatibility architecture.
- [x] Add a dependency-free, read-only PE32+ inspector with synthetic unit tests and GitHub Actions CI.
- [x] Add bounded AMD64 `.pdata`-guided function extraction with PE32+ validation, sorted runtime-function metadata, executable-section/raw-backing checks, and a 1 MiB default cap; synthetic extraction, rejection, size-limit, and combined PE-to-AOT pipeline tests pass in [run 49688556189](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49688556189).
- [x] Build a native iPad Metal capability prototype (SwiftUI + MetalKit); simulator and unsigned device-target builds pass in CI.
- [x] Add an on-device, read-only PE32+ inspector that imports a user-selected executable, reports its headers/imported modules, and computes SHA-256 locally.
- [x] Add a bounded interpreter-only x86-64 instruction prototype with synthetic self-tests (limited subset; not a general emulator).
- [x] Add a fail-closed x86-64 instruction-boundary decoder covering common integer, stack, ModRM/SIB, branch/call, selected atomic/bit, 0F 38/3A, and VEX forms; 54 repository unit tests pass in [run 49963479920](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49963479920), including new checks for direct CALL targets and out-of-range control-flow edges. Recent fixes cover address-size override/SIB parsing, REX-prefix ordering, EVEX maps 5/6, and valid 0F 1F /0 NOP lengths. This is not a complete semantic decoder or translator.
- [x] Add a bounded `.pdata` decode-coverage scanner with both conservative linear-sweep and optional reachable direct-control-flow modes; the latter follows direct branches and skips bytes bypassed by direct jumps, while indirect jumps terminate paths. It tracks instruction-byte ownership and rejects branches into instruction interiors so overlapping decode streams cannot be counted as valid coverage. It is read-only and does not execute or translate code. See [decoder milestone](docs/X64_INSTRUCTION_DECODER_MILESTONE.md).
- [ ] Re-run the bounded decoder against the supplied executable using the corrected decoder. The earlier 99.99832% scan is historical and superseded: its decoder incorrectly accepted invalid one-byte `1F` as NOP and predates EVEX map 5/6 support. Do not treat that percentage as current coverage. See [historical scan and correction note](docs/REAL_EXECUTABLE_DECODE_SCAN_2026-12-16.md).
- [x] Add a sparse PE image map plan, bounded file-backed RVA reader, zero-fill handling, and capped in-memory patch overlay.
- [x] Add a sparse guest virtual-address space that translates image VAs to validated RVAs, supports bounded reads and permission-checked overlays, and avoids allocating the full PE image.
- [x] Initialize a bounded guest TLS template and zero-fill block, write the guest TLS index, rebase callback addresses, and execute callbacks before the entry point through bounded code windows; synthetic callback tests pass, but the supplied executable's callbacks have not yet been run.
- [x] Add minimal guest TEB/PEB memory, GS-relative addressing, a TLS vector, stack bounds, and a bounded command-line/argv environment.
- [x] Apply validated PE32+ DIR64 relocations to a rebased sparse guest image through a page-based, bounded loader-only overlay; target reads are batched by 4 KiB page, and the original executable remains unchanged.
- [x] Store patches in a byte-mask page overlay rather than one dictionary entry per patched byte, capped at 8 MiB of patched data.
- [x] Fetch relocated executable instructions through the overlay and verify a rebased synthetic PE entry point can read its relocated guest data.
- [x] Add a shared x86-64 guest-memory interface and connect the sparse PE address space to the interpreter; synthetic PE tests now exercise RIP-relative image-data reads through that bridge.
- [x] Connect the executable-only PE page cache to a bounded x86-64 interpreter probe that starts at the PE entry-point offset; the probe reads up to a 16 MiB executable window (up to 4,096 PE pages) and enforces a 65,536-instruction budget, including cross-page CALL/RET within that window.
- [x] Validate relocation targets against mapped image ranges and apply DIR64 fixups in a bounded guest-only overlay; the current synthetic tests exercise rebasing, relocated instruction fetch, and RIP-relative guest data reads.
- [x] Inventory PE data directories, AMD64 exception/unwind metadata, TLS template/index/callback metadata, load-configuration security/CFG pointers, DLL characteristics, and IAT slot RVAs.
- [x] Add an ordered import-to-IAT binding plan that preserves each symbol's evidence status.
- [x] Add 31 imported module/symbol pairs marked implemented with test evidence across Windows bootstrap, CRT startup, synchronization/library-loader, app-notification, and partial XMem memory services. Exact module/symbol matches install guest IAT thunks; nested calls are bounded, and unknown imports remain unresolved. Exact module/symbol matches install guest IAT thunks; nested calls are bounded, and unknown imports remain unresolved.
- [x] Add a bounded guest heap and `xmem.dll!XMemAlloc` adapter to the actual PE process-memory model. It returns 16-byte-aligned guest addresses, supports up to 1 MiB per allocation and 64 MiB total, and is covered by dispatcher and process-memory read/write tests. Only observed allocation size/attribute shapes are accepted; physical Xbox memory and deallocation are not emulated.
- [x] Add a module-level platform-service coverage catalog and display grouped graphics, memory, input, networking, audio/media, storage, threading, security, and runtime dependencies in the iPad inspector.
- [x] Add bounded indirect CALL/JMP/PUSH support, dispatch registered guest import thunks (including tail-return semantics for imported JMP thunks), and fetch in-image guest CALL targets through on-demand code windows; out-of-image targets fail closed.
- [x] Add bounded BSF/BSR bit-scan, 32-/64-bit BSWAP, immediate byte-register MOV (including AH and R8B forms), 8-/16-/32-/64-bit CMPXCHG, parity-aware conditional branches/moves/sets, 32-/64-bit ADC/SBB register and memory forms, and bounded LEAVE stack-frame restoration with synthetic regression tests.
- [x] Decode common multi-byte NOP (0F 1F /0) forms with ModRM/SIB/displacement handling and verify condition-flag preservation; reject duplicate guest IAT slot assignments before writing import thunks, with regression tests.
- [x] Validate the bounded VEX2 AVX subset against the supplied startup path: self-zero `VXORPS`, `VZEROUPPER`, and 256-bit `VMOVUPS` loads/stores of initialized YMM registers, including RIP-relative data loads. Synthetic tests cover the real load/store path; this does not prove the full executable reaches it.
- [ ] Validate `SetUnhandledExceptionFilter`, `InitializeSListHead`, and the five partial XMem adapters against the supplied executable's exact IAT slots in the opt-in real-image test. Synthetic adapter tests pass, but the supplied executable has not yet been run through this path; the `0x20000001` working-set response is a bounded guest-budget model and still needs an actual startup trace.
- [x] Add a bounded 512 MiB guest working-set budget for the observed `0x20000001` startup check. It reports the executable image plus tracked stack/TLS/heap usage in the first two qwords; allocations increase usage and `XMemFree` decreases it. This is a guest compatibility budget, not Xbox hardware telemetry or a measurement of iPad physical memory.
- [x] Statically identify and document all 23 direct `XMemVirtualAlloc` call sites, their Win64 five-argument call shape, representative allocation/protection values, and the missing guest virtual-address allocator requirements; no allocation adapter is claimed until the Xbox-specific flag and lifetime semantics are validated.
- [x] Validate newly implemented one-operand 8-/32-/64-bit MUL/IMUL and CBW/CWDE/CDQE/CWD/CDQ/CQO instructions with the expanded regression suite and full iPad workflow (run 626).
- [x] Validate the synthetic entry-stub SUB/CALL/ADD/JMP sequence test in the full iPad workflow (run 626).
- [x] Run the first read-only `.pdata` AOT-acceptance scan against the supplied executable: 297,866 functions within the current 4 KiB limit were rejected by the tiny scalar-only translator, and 1,391 exceeded that limit. This confirms the AOT prototype is not yet suitable for real game functions; see [real executable AOT triage](docs/REAL_EXECUTABLE_AOT_TRIAGE_2026-12-16.md).
- [ ] Prove a viable x86-64 execution strategy for real workloads under iPadOS. A tiny fail-closed host-side x86-64-to-AArch64 AOT spike now translates a narrow scalar-return subset and passes randomized differential tests; it is not a general translator and is not integrated into the iPad app. See [AOT translator spike](docs/AOT_TRANSLATOR_SPIKE.md) and [iPadOS gameplay execution strategy](docs/IPADOS_GAMEPLAY_EXECUTION_STRATEGY.md).
- [ ] Research Xbox runtime, graphics, memory, storage and audio interfaces.
- [ ] Demonstrate any game execution on physical iPad hardware.

**No GTA VI gameplay is currently running on iPad.** An Xbox executable cannot simply be renamed, wrapped, or exported as an IPA. iPadOS has different executable-loading, code-signing, JIT, sandbox, and graphics constraints. The feasibility of local execution remains unproven.

## Nine-stage execution roadmap

The stages below track engineering work, not a prediction that the supplied game executable will ultimately run on iPad.

1. **PE instruction fetch and interpreter bridge — prototype complete.** Up to 16 MiB of contiguous executable bytes can be fetched across 4,096 PE pages and interpreted with a 65,536-instruction ceiling. Direct/indirect guest CALLs can request a separate bounded code window on demand; unsupported external jumps and out-of-image targets still fail closed.
2. **PE image loading — partial.** Header/section validation, sparse file-backed reads, zero-fill, guest virtual addresses, bounded overlays, and synthetic DIR64 rebasing exist. A complete loader still needs broader mapping semantics and production-scale validation against the supplied executable.
3. **Windows/Xbox import dispatch — early prototype.** The 68-module / 587-symbol import map and IAT slot plan exist. The compatibility ledger marks 31 imported module/symbol pairs implemented with test evidence across Windows bootstrap APIs and selected CRT initializer/argv/argc/locale/stdio/math helpers and thread-local cleanup. The resolver contains 40 exact module/symbol matches; 547 imported symbols have no exact resolver match, and nine resolver matches are not marked implemented in the ledger. These counts describe different stages and must not be conflated. Guest CALLs can resolve functions through bounded on-demand code windows. Broad Xbox graphics, physical-memory, and media services remain unimplemented; only partial XMem memory adapters exist.
4. **Guest process environment — partial.** The interpreter can use a bounded guest stack and sparse guest image memory. TLS template/index initialization, callback-address rebasing, a minimal TEB/PEB, GS-relative access, TLS vector, stack bounds, and bounded command-line/argv storage are implemented. A bounded TLS callback runner now executes callbacks through on-demand guest code windows; the synthetic callback test passes, but the supplied executable's callbacks have not yet been run. Exception/unwind execution, security-cookie initialization, full ABI details, and platform services remain incomplete.
5. **x86-64 CPU coverage — partial.** The interpreter supports a deliberately limited instruction subset, including startup-oriented CPUID, BT, ADC, SBB, RDTSC, BSF, BSR, BSWAP, byte-register immediate MOV, CMPXCHG, LEAVE, and parity-aware Jcc/CMOVcc/SETcc operations. ADC/SBB cover 32-/64-bit register and memory forms; CMPXCHG covers 8-/16-/32-/64-bit register and memory forms. Synthetic regression tests cover carry/overflow, register-versus-memory destinations, both LEAVE stack models, and parity conditions. The supplied executable's full instruction stream has not been validated against this subset.
6. **Xbox system services — cataloged, not implemented.** The imported modules are now grouped into service domains and surfaced in the inspector. Xbox memory allocation/mapping, threading, synchronization, storage, input, online services, and platform-specific APIs still need behavioral contracts and adapters.
7. **Graphics translation — not started.** `d3d12_xs.dll`, `XboxBvhBuilder.dll`, `xg_xs.dll`, and the Xbox FidelityFX loader are categorized, but there is no Xbox D3D12/GDK-to-Metal translation layer.
8. **Peripheral and media services — not started.** `xapu.dll`, `AcpHal.dll`, `Bink2Scarlett.dll`, `GameInput.dll`, Winsock, WinHTTP, and GDK HTTP dependencies are cataloged but not adapted.
9. **Integrated startup and gameplay — not reached.** No full executable startup, game boot, or playable session has been demonstrated.

### AOT translation experiment checkpoint

A first constrained host-side AOT spike now exists in `tools/x64_to_arm64_aot.py`. It accepts only straight-line `MOV EAX,imm32`, `ADD/SUB/AND/OR/XOR EAX,imm32`, `XOR EAX,EAX`, `NOP`, and terminal `RET`, emitting AArch64 scalar-return machine-code words. It rejects unsupported or malformed bytes with an offset. Tests include 200 deterministic randomized comparisons across the supported x86 arithmetic/logic subset and a small executor for the emitted AArch64 subset; Apple's Clang and LLVM independently assemble/disassemble the emitted instruction families in the iPad workflow. The iPad workflow [run 49687955224](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49687955224) also used Apple's Clang and LLVM's AArch64 disassembler to independently assemble and decode the generated words, and successfully built the simulator app, unsigned physical-device target, and unsigned IPA. The `.pdata` extractor now feeds a one-command PE-to-AOT pipeline in `tools/pe_aot_pipeline.py`. A synthetic PE test confirms that a function is located by RVA, extracted from its executable section, translated into AArch64 words, and mapped back to its source offsets. The pipeline and extraction tests pass in [run 49688556189](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49688556189). This remains a tiny prototype: it does not preserve the general Win64 ABI or flags, is not integrated into the iPad app, and has not executed any game code.

### Latest verified engineering checkpoint

The latest fully successful iPad workflow is [run 49963479956](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49963479956), on commit `bd06a044a05493a50fb887aa8343119135ff798b`. It passed all 54 repository Python tests, the iPad Simulator build, unsigned physical-device target compile, and packaging/upload of Simulator, device-app, and unsigned IPA artifacts. The IPA remains unsigned and requires signing before normal installation. The AOT arithmetic expansion and LLVM validation were included in the earlier successful workflow [run 49959098819](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49959098819). Neither workflow executes the supplied game executable or demonstrates game startup/gameplay. A separate read-only AOT acceptance scan of the supplied executable found zero functions accepted by the current tiny scalar-only translator among 297,866 functions at or below 4 KiB (1,391 additional functions exceeded that limit); this is documented in [real executable AOT triage](docs/REAL_EXECUTABLE_AOT_TRIAGE_2026-12-16.md). Static preflight of the supplied 120,181,760-byte file recorded 68 import modules, 587 symbols, 598,282 unique mapped DIR64 relocation targets, a 5,248-byte TLS template, and two TLS callbacks. Its TLS callbacks and entry point have not yet been executed by the Swift probe.

## Self-built Windows test programs

The guest engine is validated end to end on small open-source Windows programs built in this repository with MinGW-w64 ([`tests/fixtures/win64`](tests/fixtures/win64), rebuilt reproducibly by `build.sh`). The PE inspector tests run both from their PE entry point to process exit and check their console output:

- `hello_console.exe`: no C runtime; calls kernel32 `GetStdHandle`, `WriteFile` and `ExitProcess`.
- `crt_hello.exe`: MinGW's normal msvcrt startup (TLS callback, `__getmainargs`, `_initterm`, CRT locks), then `malloc`, `strcpy`, `printf` and `free` in `main`, and `exit(0)`.

Supporting this added a single-threaded msvcrt/kernel32 subset (heap, string, stdio and `printf`-family adapters with msvcrt-compatible formatting), guest storage for C runtime data imports, named errors for imports that have no adapter, and interpreter support for the LOCK prefix, 8-/16-bit and accumulator immediate arithmetic, CMOVS/CMOVNS, wrapping LEA and FNINIT. Known limits: one guest thread, `exit()` does not yet run `atexit` callbacks, no guest file system, and `printf` rejects `%n` and wide-character conversions.

## PE inspector

A standard-library-only, read-only PE32+ metadata inspector is available at [`tools/inspect_pe.py`](tools/inspect_pe.py). It reports architecture, sections, data directories, imported module names, file size, and SHA-256. It does not execute or modify the input. See [tools/README.md](tools/README.md). Synthetic unit tests run through the **PE inspector tests** GitHub Actions workflow.

## Native iPad probe and executable inspection

A SwiftUI/MetalKit iPad app lives in [`ios/VictoriaProbe`](ios/VictoriaProbe). It discovers the Metal device, reports supported GPU families and memory limits, compiles a small Metal shader at runtime, and draws a live full-screen triangle. It also lets the user select an authorized executable through the iPad document picker and inspect PE32+ headers, sections, DLL flags, data directories, import symbols and their IAT slots, relocation targets, AMD64 exception-table count, TLS metadata, and SHA-256 locally. A sparse guest address-space layer now translates image virtual addresses to validated RVAs and supports bounded reads plus section-permission-checked in-memory overlays without allocating the full image. The overlay stores patched bytes in 4 KiB pages with byte masks, caps patched data at 8 MiB, and batches relocation target reads by page so large relocation tables do not require one file open per target. The entry-point probe now supplies a minimal guest process-memory object combining that sparse image with a 64 KiB guest stack, bounded TLS block/vector, minimal TEB/PEB, GS base, and command-line/argv storage, so supported stack, TLS, GS-relative, and RIP-relative image data accesses can be interpreted. TLS template bytes and zero-fill are initialized, the TLS index is set, and callback addresses are rebased. A bounded TLS callback runner now executes callbacks through on-demand guest code windows; the synthetic callback test passes, but the supplied executable's two callbacks have not yet been run. The x86-64 interpreter now includes tested BSF/BSR bit-scan, BSWAP byte-swap, MOV r8, imm8 forms (including legacy high-byte and REX-extended registers), 8-/16-/32-/64-bit CMPXCHG, parity-aware Jcc/CMOVcc/SETcc, 32-/64-bit ADC/SBB, bounded LEAVE forms, one-operand 8-/32-/64-bit MUL/IMUL, CBW/CWDE/CDQE/CWD/CDQ/CQO, and a bounded VEX2 AVX subset with 256-bit `VMOVUPS` loads/stores of initialized YMM registers, including RIP-relative guest data reads, plus self-zeroing `VXORPS` and `VZEROUPPER`, in addition to its existing limited startup-oriented instruction subset, and accepts a shared guest-memory interface, and a synthetic PE-backed test verifies RIP-relative code can read data through the sparse image address space. A bounded executable-page cache feeds up to a 16 MiB executable window (up to 4,096 PE pages, with a 1 MiB lookback and up to 15 MiB forward) to the interpreter, which begins at the correct offset and is limited to 65,536 instructions. Direct/indirect guest CALLs can fetch additional executable windows on demand; registered indirect JMPs through import thunks dispatch and return from the current guest frame. The import resolver and compatibility ledger currently distinguish 40 exact resolver matches from 31 imported pairs marked implemented with test evidence; nine exact matches still lack that ledger status, and 547 imported symbols have no exact resolver match. `_initterm` and `_initterm_e` run bounded initializer targets, and unknown imports remain unresolved. The UI exposes this as a bounded entry-point probe. It interprets only supported x86-64 instructions; missing guest memory, unsupported instructions, unregistered jumps, and out-of-image control flow fail closed. The selected source file is not uploaded, launched natively, modified, or decrypted; loader/runtime patches exist only in a separate bounded guest-memory overlay. This is not a full PE loader or Windows/Xbox process environment, and no game startup or gameplay has been demonstrated. See [the probe guide](ios/VictoriaProbe/README.md) and the [Xbox service compatibility matrix](docs/XBOX_SERVICE_COMPATIBILITY_MATRIX.md).

## Architecture and research notes

- [Supplied Scarlett executable assessment](docs/SUPPLIED_SCARLETT_EXECUTABLE_ASSESSMENT.md)
- [Supplied executable runtime dependency assessment](docs/SUPPLIED_SCARLETT_RUNTIME_DEPENDENCIES.md)
- [Complete imported-module inventory](docs/SUPPLIED_SCARLETT_IMPORT_MODULES.md)
- [Earlier Scarlett executable notes](docs/SCARLETT_EXECUTABLE_ASSESSMENT.md)
- [iPad compatibility architecture and milestones](docs/IPAD_COMPATIBILITY_ARCHITECTURE.md)

## Repository focus

The former Godot/GDScript procedural city prototype has been removed from the active repository. The project is now focused on the native SwiftUI/Metal iPad runtime, x86-64 compatibility research, and supporting test/build tools. Its removal does not affect the original Git history.

## Development rules

- Use authorized, unencrypted inputs and public technical documentation.
- Do not implement DRM circumvention or redistribute proprietary game files.
- Start with synthetic test binaries and isolated compatibility tests.
- Label findings as verified, inferred, or unknown.
- Do not claim success until reproducible tests run on actual iPad hardware.

## License and trademarks

The project's original code and documentation are licensed under the terms in [LICENSE](LICENSE). All Grand Theft Auto and related trademarks and proprietary game content remain the property of their respective owners. This unofficial project is not endorsed by or associated with Rockstar Games or Take-Two Interactive.

## Playable-game-first development priority (2026-12-17)

The active objective is to reach a real, reproducible game-startup path on iPad—not to maximize the number of standalone diagnostics. New work should be judged by whether it moves the supplied, authorized executable closer to executing its own startup code and producing an actual game frame.

### Immediate engineering order

1. **Make the guest process execute meaningful startup code.** Prioritize the real executable's entry path, Win64 register/stack/flag behavior, exception/unwind requirements, and the exact imports reached by startup. Add CPU instructions when a real execution trace demonstrates they are needed; do not expand decoder coverage for its own sake.
2. **Implement the memory/runtime contracts startup actually uses.** Focus on the guest allocator, virtual-memory mapping/protection behavior, synchronization/thread primitives, and the Xbox memory adapters reached by the executable. Validate structure layouts and semantics against authoritative evidence or observed call sites; do not return fabricated success values.
3. **Reach the first genuine game initialization milestone.** Record a reproducible trace showing the guest entry point progressing through real initialization rather than stopping at an unsupported instruction/import. Then work toward loading the first real game subsystem.
4. **Bring up graphics and input in the app.** The first target is a real frame produced by the game's own rendering path through a documented translation layer, followed by basic touch/controller input and audio.
5. **Build and test on the M4 iPad Pro.** A host-side or simulator result is useful only as an intermediate step; milestone claims require physical-device evidence.

### Work deliberately deprioritized

Standalone PE inventory, decoder-coverage percentages, AOT acceptance scans, and additional Metal capability reports are paused unless they directly answer a blocker encountered while executing the game. Existing diagnostics remain in the repository as supporting tools; they are no longer the primary measure of progress.

### Definition of progress

The next meaningful milestone is **the supplied executable advancing through a verified section of its real startup path on the guest runtime**. A diagnostic IPA, successful synthetic tests, or an original procedural city scene does not count as GTA VI gameplay. The project must not claim a playable GTA VI build until the game's own code is running and a playable session has been demonstrated on physical iPad hardware.
