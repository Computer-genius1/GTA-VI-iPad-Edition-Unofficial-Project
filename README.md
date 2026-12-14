# GTA VI iPad Edition — Unofficial Compatibility Research

An independent research project investigating the feasibility of running an authorized Xbox Scarlett-targeted x86-64 executable locally on Apple Silicon iPad hardware.

**This is not an official Rockstar Games product, not affiliated with Rockstar Games or Take-Two Interactive, and not currently a working GTA VI port.** The repository does not distribute Rockstar source code, game binaries, map data, models, textures, audio, or other proprietary content.

## Fresh development direction

Development is now guided by the user-supplied `game_scarlett_master.exe`, which was inspected locally in read-only mode. The executable bytes are not stored in this repository. Its SHA-256 matches the reference hash already recorded by the project; that establishes byte identity with the reference, not provenance, authorship, licensing, or authenticity. The inspected file is an AMD64 PE32+ Windows GUI image with 10 sections, 68 imported modules / 587 symbols, 599,676 relocation entries, 299,257 AMD64 exception-table entries (8,653 unique unwind records, 529 handlers, 500 chained records), and two TLS callbacks. It imports Xbox Scarlett/GDK components including `d3d12_xs.dll`, `xmem.dll`, `xg_xs.dll`, `XboxBvhBuilder.dll`, Xbox audio/input, and video components. These findings do not prove that the file is a complete or authentic GTA VI build. See the [static executable assessment](docs/SUPPLIED_SCARLETT_EXECUTABLE_ASSESSMENT.md) and [complete imported-module inventory](docs/SUPPLIED_SCARLETT_IMPORT_MODULES.md).

## Technical status

- [x] Inspect executable format, architecture, sections and imported modules.
- [x] Record the input file's SHA-256 in the assessment.
- [x] Document the proposed compatibility architecture.
- [x] Add a dependency-free, read-only PE32+ inspector with synthetic unit tests and GitHub Actions CI.
- [x] Build a native iPad Metal capability prototype (SwiftUI + MetalKit); simulator and unsigned device-target builds pass in CI.
- [x] Add an on-device, read-only PE32+ inspector that imports a user-selected executable, reports its headers/imported modules, and computes SHA-256 locally.
- [x] Add a bounded interpreter-only x86-64 instruction prototype with synthetic self-tests (limited subset; not a general emulator).
- [x] Add a sparse PE image map plan, bounded file-backed RVA reader, zero-fill handling, and capped in-memory patch overlay.
- [x] Add a sparse guest virtual-address space that translates image VAs to validated RVAs, supports bounded reads and permission-checked overlays, and avoids allocating the full PE image.
- [x] Initialize a bounded guest TLS template and zero-fill block, write the guest TLS index, rebase callback addresses, and execute callbacks before the entry point through bounded code windows; synthetic callback tests pass, but the supplied executable's callbacks have not yet been run.
- [x] Add minimal guest TEB/PEB memory, GS-relative addressing, a TLS vector, stack bounds, and a bounded command-line/argv environment.
- [x] Apply validated PE32+ DIR64 relocations to a rebased sparse guest image through a page-based, bounded loader-only overlay; target reads are batched by 4 KiB page, and the original executable remains unchanged.
- [x] Store patches in a byte-mask page overlay rather than one dictionary entry per patched byte, capped at 8 MiB of patched data.
- [x] Fetch relocated executable instructions through the overlay and verify a rebased synthetic PE entry point can read its relocated guest data.
- [x] Add a shared x86-64 guest-memory interface and connect the sparse PE address space to the interpreter; synthetic PE tests now exercise RIP-relative image-data reads through that bridge.
- [x] Connect the executable-only PE page cache to a bounded x86-64 interpreter probe that starts at the PE entry-point offset; the probe reads up to a 16 MiB executable window (up to 4,096 PE pages) and enforces a 256-instruction budget, including cross-page CALL/RET within that window.
- [x] Validate relocation targets against mapped image ranges and apply DIR64 fixups in a bounded guest-only overlay; the current synthetic tests exercise rebasing, relocated instruction fetch, and RIP-relative guest data reads.
- [x] Inventory PE data directories, AMD64 exception/unwind metadata, TLS template/index/callback metadata, load-configuration security/CFG pointers, DLL characteristics, and IAT slot RVAs.
- [x] Add an ordered import-to-IAT binding plan that preserves each symbol's evidence status.
- [x] Add 27 imported module/symbol pairs marked implemented with test evidence covering Windows bootstrap APIs and CRT startup, initializer, argv/argc, locale, stdio, math, and thread-local cleanup helpers. Exact module/symbol matches install guest IAT thunks; nested calls are bounded, and unknown imports remain unresolved.
- [x] Add a module-level platform-service coverage catalog and display grouped graphics, memory, input, networking, audio/media, storage, threading, security, and runtime dependencies in the iPad inspector.
- [x] Add bounded indirect CALL/JMP/PUSH support, dispatch registered guest import thunks, and fetch in-image guest CALL targets through on-demand code windows; out-of-image targets fail closed.
- [x] Add bounded BSF/BSR bit-scan, 32-/64-bit BSWAP, immediate byte-register MOV (including AH and R8B forms), 8-/16-/32-/64-bit CMPXCHG, parity-aware conditional branches/moves/sets, 32-/64-bit ADC/SBB register and memory forms, and bounded LEAVE stack-frame restoration with synthetic regression tests.
- [ ] Validate newly implemented one-operand 8-/32-/64-bit MUL/IMUL and CBW/CWDE/CDQE/CWD/CDQ/CQO instructions with the expanded regression suite and a full iPad workflow; implementation and tests are committed, with the latest verification run queued.
- [ ] Prove a viable x86-64 execution strategy for real workloads under iPadOS.
- [ ] Research Xbox runtime, graphics, memory, storage and audio interfaces.
- [ ] Demonstrate any game execution on physical iPad hardware.

**No GTA VI gameplay is currently running on iPad.** An Xbox executable cannot simply be renamed, wrapped, or exported as an IPA. iPadOS has different executable-loading, code-signing, JIT, sandbox, and graphics constraints. The feasibility of local execution remains unproven.

## Nine-stage execution roadmap

The stages below track engineering work, not a prediction that the supplied game executable will ultimately run on iPad.

1. **PE instruction fetch and interpreter bridge — prototype complete.** Up to 16 MiB of contiguous executable bytes can be fetched across 4,096 PE pages and interpreted with a 256-instruction ceiling. Direct/indirect guest CALLs can request a separate bounded code window on demand; unsupported external jumps and out-of-image targets still fail closed.
2. **PE image loading — partial.** Header/section validation, sparse file-backed reads, zero-fill, guest virtual addresses, bounded overlays, and synthetic DIR64 rebasing exist. A complete loader still needs broader mapping semantics and production-scale validation against the supplied executable.
3. **Windows/Xbox import dispatch — early prototype.** The 68-module / 587-symbol import map and IAT slot plan exist. The compatibility ledger marks 27 imported module/symbol pairs implemented with test evidence across Windows bootstrap APIs and selected CRT initializer/argv/argc/locale/stdio/math helpers and thread-local cleanup. The resolver contains 33 exact module/symbol matches; 554 imported symbols have no exact resolver match, and six resolver matches are not marked implemented in the ledger. These counts describe different stages and must not be conflated. Guest CALLs can resolve functions through bounded on-demand code windows. No Xbox service adapters exist.
4. **Guest process environment — partial.** The interpreter can use a bounded guest stack and sparse guest image memory. TLS template/index initialization, callback-address rebasing, a minimal TEB/PEB, GS-relative access, TLS vector, stack bounds, and bounded command-line/argv storage are implemented. A bounded TLS callback runner now executes callbacks through on-demand guest code windows; the synthetic callback test passes, but the supplied executable's callbacks have not yet been run. Exception/unwind execution, security-cookie initialization, full ABI details, and platform services remain incomplete.
5. **x86-64 CPU coverage — partial.** The interpreter supports a deliberately limited instruction subset, including startup-oriented CPUID, BT, ADC, SBB, RDTSC, BSF, BSR, BSWAP, byte-register immediate MOV, CMPXCHG, LEAVE, and parity-aware Jcc/CMOVcc/SETcc operations. ADC/SBB cover 32-/64-bit register and memory forms; CMPXCHG covers 8-/16-/32-/64-bit register and memory forms. Synthetic regression tests cover carry/overflow, register-versus-memory destinations, both LEAVE stack models, and parity conditions. The supplied executable's full instruction stream has not been validated against this subset.
6. **Xbox system services — cataloged, not implemented.** The imported modules are now grouped into service domains and surfaced in the inspector. Xbox memory allocation/mapping, threading, synchronization, storage, input, online services, and platform-specific APIs still need behavioral contracts and adapters.
7. **Graphics translation — not started.** `d3d12_xs.dll`, `XboxBvhBuilder.dll`, `xg_xs.dll`, and the Xbox FidelityFX loader are categorized, but there is no Xbox D3D12/GDK-to-Metal translation layer.
8. **Peripheral and media services — not started.** `xapu.dll`, `AcpHal.dll`, `Bink2Scarlett.dll`, `GameInput.dll`, Winsock, WinHTTP, and GDK HTTP dependencies are cataloged but not adapted.
9. **Integrated startup and gameplay — not reached.** No full executable startup, game boot, or playable session has been demonstrated.

### Latest verified engineering checkpoint

The synthetic PE tests now exercise the bounded path: validate a PE image, create a sparse guest address space at a different image base, apply a DIR64 relocation into the guest-only overlay, fetch relocated executable code in a bounded window, and interpret a RIP-relative read from relocated guest data. The interpreter also has cross-page CALL/RET, GS-relative TEB/PEB access, and nested CRT initializer tests. A source-file comparison verifies that relocation does not modify the original executable. Synthetic PE tests install exact-match IAT stubs and invoke the Windows bootstrap APIs and CRT helpers; unknown imports remain unresolved. Synthetic tests cover TLS template/index initialization, TEB/PEB fields, GS-relative access, TLS vector setup, command-line/argv storage, and bounded TLS callback execution. The latest fully successful iPad workflow remains [run 566](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49272521314), which passed the interpreter/PE test stage, iPad Simulator build, unsigned physical-device target compile, and unsigned IPA packaging for the one-operand MUL/IMUL implementation. Its artifacts include Simulator, device, and unsigned IPA bundles. The expanded MUL/IMUL and accumulator sign-extension regression suite exposed two test-vector encoding/setup mistakes (not evidence of a runtime game failure): the CDQE test omitted a byte from its EAX immediate, and the CWD preservation test expected upper RDX bits that it had never initialized. Both test vectors have been corrected. The independent PE inspector workflow passed again ([run 207](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49278089242)); [iPad workflow run 575](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49278089235) is queued to validate the corrected expanded suite and continue through simulator/device builds and unsigned IPA packaging. A separate PE-inspector workflow also passed ([test workflow](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49197455756)). The 16-bit CMPXCHG register and memory forms are now included in the passing test/build checkpoint. These are synthetic tests and build artifacts, not a boot attempt of the supplied game executable. A fresh static preflight of the supplied 120,181,760-byte executable matched its recorded SHA-256 and confirmed 68 import modules, 587 symbols, 598,282 unique mapped DIR64 relocation targets, a 5,248-byte TLS template, and two TLS callbacks. The four Windows bootstrap imports and `_initterm_e` IAT slot match the source assessment. The synthetic TLS callback runner is tested, but the supplied executable has not yet been run through the Swift probe; this preflight is metadata/disassembly only.

## PE inspector

A standard-library-only, read-only PE32+ metadata inspector is available at [`tools/inspect_pe.py`](tools/inspect_pe.py). It reports architecture, sections, data directories, imported module names, file size, and SHA-256. It does not execute or modify the input. See [tools/README.md](tools/README.md). Synthetic unit tests run through the **PE inspector tests** GitHub Actions workflow.

## Native iPad probe and executable inspection

A SwiftUI/MetalKit iPad app lives in [`ios/VictoriaProbe`](ios/VictoriaProbe). It discovers the Metal device, reports supported GPU families and memory limits, compiles a small Metal shader at runtime, and draws a live full-screen triangle. It also lets the user select an authorized executable through the iPad document picker and inspect PE32+ headers, sections, DLL flags, data directories, import symbols and their IAT slots, relocation targets, AMD64 exception-table count, TLS metadata, and SHA-256 locally. A sparse guest address-space layer now translates image virtual addresses to validated RVAs and supports bounded reads plus section-permission-checked in-memory overlays without allocating the full image. The overlay stores patched bytes in 4 KiB pages with byte masks, caps patched data at 8 MiB, and batches relocation target reads by page so large relocation tables do not require one file open per target. The entry-point probe now supplies a minimal guest process-memory object combining that sparse image with a 64 KiB guest stack, bounded TLS block/vector, minimal TEB/PEB, GS base, and command-line/argv storage, so supported stack, TLS, GS-relative, and RIP-relative image data accesses can be interpreted. TLS template bytes and zero-fill are initialized, the TLS index is set, and callback addresses are rebased. A bounded TLS callback runner now executes callbacks through on-demand guest code windows; the synthetic callback test passes, but the supplied executable's two callbacks have not yet been run. The x86-64 interpreter now includes tested BSF/BSR bit-scan, BSWAP byte-swap, MOV r8, imm8 forms (including legacy high-byte and REX-extended registers), 8-/16-/32-/64-bit CMPXCHG, parity-aware Jcc/CMOVcc/SETcc, 32-/64-bit ADC/SBB, and bounded LEAVE forms, in addition to its existing limited startup-oriented instruction subset, and accepts a shared guest-memory interface, and a synthetic PE-backed test verifies RIP-relative code can read data through the sparse image address space. A bounded executable-page cache feeds up to a 16 MiB executable window (up to 4,096 PE pages, with a 1 MiB lookback and up to 15 MiB forward) to the interpreter, which begins at the correct offset and is limited to 256 instructions. Direct/indirect guest CALLs can fetch additional executable windows on demand. The import resolver and compatibility ledger currently distinguish 33 exact resolver matches from 27 imported pairs marked implemented with test evidence; six exact matches still lack that ledger status, and 554 imported symbols have no exact resolver match. `_initterm` and `_initterm_e` run bounded initializer targets, and unknown imports remain unresolved. The UI exposes this as a bounded entry-point probe. It interprets only supported x86-64 instructions; missing guest memory, unsupported instructions, and unsupported jumps and out-of-image control flow fail closed. The selected source file is not uploaded, launched natively, modified, or decrypted; loader/runtime patches exist only in a separate bounded guest-memory overlay. This is not a full PE loader or Windows/Xbox process environment, and no game startup or gameplay has been demonstrated. See [the probe guide](ios/VictoriaProbe/README.md) and the [Xbox service compatibility matrix](docs/XBOX_SERVICE_COMPATIBILITY_MATRIX.md).

## Architecture and research notes

- [Supplied Scarlett executable assessment](docs/SUPPLIED_SCARLETT_EXECUTABLE_ASSESSMENT.md)
- [Supplied executable runtime dependency assessment](docs/SUPPLIED_SCARLETT_RUNTIME_DEPENDENCIES.md)
- [Complete imported-module inventory](docs/SUPPLIED_SCARLETT_IMPORT_MODULES.md)
- [Earlier Scarlett executable notes](docs/SCARLETT_EXECUTABLE_ASSESSMENT.md)
- [iPad compatibility architecture and milestones](docs/IPAD_COMPATIBILITY_ARCHITECTURE.md)

## Existing prototype

The earlier Godot/GDScript procedural city prototype remains in the repository as historical material. It is not the Xbox compatibility runtime and is not the basis for claims of GTA VI compatibility. It will be archived or removed only as a deliberate repository change.

## Development rules

- Use authorized, unencrypted inputs and public technical documentation.
- Do not implement DRM circumvention or redistribute proprietary game files.
- Start with synthetic test binaries and isolated compatibility tests.
- Label findings as verified, inferred, or unknown.
- Do not claim success until reproducible tests run on actual iPad hardware.

## License and trademarks

The project's original code and documentation are licensed under the terms in [LICENSE](LICENSE). All Grand Theft Auto and related trademarks and proprietary game content remain the property of their respective owners. This unofficial project is not endorsed by or associated with Rockstar Games or Take-Two Interactive.
