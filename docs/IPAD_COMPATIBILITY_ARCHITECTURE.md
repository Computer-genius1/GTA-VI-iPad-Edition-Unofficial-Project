# iPad Compatibility Architecture

## Project objective

Investigate whether an authorized, unencrypted Xbox Scarlett-targeted x86-64 executable can be supported locally on iPadOS. The first target device is Apple Silicon iPad hardware. This is a research and engineering project, not an official Rockstar Games port.

## Proposed component boundaries

| Component | Responsibility | Initial status |
|---|---|---|
| Binary Inspector | Read PE headers, sections, imports, relocations and image layout | Read-only PE32+ inspector; validated sparse mapping plan, bounded file-backed RVA reads, import inventory and relocation metadata |
| Image Memory Model | Represent file-backed and zero-fill image ranges with bounded patching | Sparse read-only view plus capped in-memory patch overlay; no full image allocation |
| Relocation Prototype | Apply PE32+ base relocations safely | Transactional DIR64 helper for small synthetic images only; actual executable relocations remain unapplied |
| Executable Runtime | Map and execute compatible x86-64 code | Experimental bounded interpreter for selected synthetic instructions; separate sparse read-only image view and patch overlay are not a loader or execution engine |
| Xbox API Compatibility | Implement only documented/observed platform interfaces | Not started |
| Graphics Translation | Translate Xbox D3D12.X commands, resources and shaders toward Metal | Not started |
| Memory/Streaming | Model allocation, texture layouts, storage queues and fences | Not started |
| Audio/Input | Bridge supported audio and controller/touch input | Not started |
| iPad Host App | Native app lifecycle, file import, diagnostics and Metal device checks | Metal probe plus local read-only PE import/inspection scaffold implemented; physical-device validation pending |

## Platform reality

An Xbox Scarlett PE executable is not an iPad application. The CPU architecture being x86-64 does not make the binary directly executable on an Apple Silicon iPad. The project must first prove a viable execution model under iPadOS restrictions, then establish that the Xbox APIs and graphics workload can be implemented.

Apple's Metal API provides the native GPU rendering and compute foundation. The app should query actual GPU capabilities at runtime and select appropriate rendering paths instead of assuming every iPad supports the same features. The current probe checks Metal 3, Metal 4 (on iPadOS 26+), and Apple GPU family 9 support.

The native probe is a first independent milestone only. Its bounded x86-64 interpreter demonstrates a limited set of operations on synthetic byte sequences, including arithmetic flags, a bounded data stack, and nested relative CALL/RET using a separate 64-entry return-address stack. A fixed-size memory helper supports checked byte/word reads and writes with read-only/read-write modes; MOV load/store supports base-register, SIB base/index/scale, and signed 8-bit/32-bit displacement forms. RIP-relative addressing and other unimplemented forms remain unsupported. None of this is real program execution. It does not run the supplied executable or establish that the Xbox graphics pipeline can be translated.

## Development principles

- Keep the compatibility runtime separate from the iPad user interface.
- Use public specifications and original synthetic test programs for initial implementation.
- Do not bundle game binaries or proprietary game assets in the repository.
- Do not decrypt, bypass DRM, or patch license checks.
- Keep an explicit evidence ledger: verified, inferred, unknown, blocked.
- Do not claim a successful port until a reproducible on-device test demonstrates it.

## Milestones

### Phase 0 — Input assessment
- [x] Record the supplied executable's SHA-256 and size.
- [x] Inspect the attached PE32+ x86-64 file locally and verify its SHA-256 against the repository's recorded reference value (provenance remains unverified).
- [x] Identify Xbox-specific imported modules and record the complete 68-module / 587-symbol import inventory.
- [ ] Establish provenance and completeness of the supplied input.

### Phase 1 — Native platform and feasibility prototypes
- [x] Create a dependency-free, read-only PE metadata inspector with synthetic unit tests.
- [x] Create a native SwiftUI/MetalKit iPad app scaffold.
- [x] Add a runtime Metal shader, render pipeline, and full-screen triangle.
- [x] Add runtime GPU capability and memory-limit diagnostics.
- [x] Add GitHub Actions to compile the app for the iOS Simulator.
- [x] Confirm successful simulator and unsigned iOS device-target builds in CI (Xcode 16.4).
- [x] Add in-app document-picker import and local SHA-256 / PE32+ header / section / import-module inspection for an authorized executable.
- [x] Parse named and ordinal symbols from PE32+ import lookup tables to build a first-pass API dependency inventory.
- [x] Pair each imported symbol with its IAT slot RVA in the inventory and JSON export.
- [x] Add synthetic PE fixtures for the Swift parser, including malformed relocation blocks and sparse oversized files.
- [x]- [x] Validate section/file alignment, image/header sizing, raw/virtual section bounds, overlap, and executable entry-point placement before RVA translation.
- [ ] Add delay-load imports, export parsing, exception/unwind record parsing, and a tested import resolver.
- [x] Add sparse image mapping metadata for headers and sections, including file-backed bytes, zero-fill, alignment padding and permissions.
- [x] Inventory non-empty standard PE data directories, distinguishing security-directory file offsets from RVA-based directories.
- [x] Export PE DLL characteristics and decode common dynamic-base, high-entropy VA, NX and Guard CF flags.
- [x] Validate AMD64 runtime-function ranges and unique UNWIND_INFO headers/code-slot boundaries; count versions, flags, handlers and chained records.
- [x] Validate TLS template ranges, writable index storage, callback-array termination and executable callback targets.
- [ ] Implement unwind semantics/exception dispatch and TLS callback lifecycle; parse load-config structures and delay-load imports.
- [x] Add a bounded read-only RVA view that reads file-backed data and synthesizes zero-fill bytes on demand.
- [x] Add a capped patch overlay with separate runtime and loader write permissions; source files remain unchanged.
- [x] Add a transactional DIR64 relocation applier for small synthetic images; no relocation is applied to the supplied executable.
- [x] Validate each non-ABSOLUTE relocation target against mapped header/section ranges while inspecting the real file; relocation values remain unapplied.
- [x] Add a static entry-point hexadecimal preview; no disassembly or execution is performed.
- [ ] Install and run the unsigned device build on physical M4 iPad Pro hardware (requires signing and device access).
- [ ] Document iPadOS execution, signing, JIT and sandbox constraints.
- [x] Add an interpreter-only x86-64 subset prototype (MOV immediate/register, ADD, SUB, XOR, CMP, short JMP/JZ/JNZ, PUSH/POP, NOP, relative CALL/RET) with bounded synthetic self-tests; no JIT or executable loading.
- [x] Add a fixed-size synthetic virtual-memory region with bounded reads/writes, little-endian 64-bit access and read-only/read-write protection.
- [x] Connect bounds-checked MOV load/store forms to the synthetic memory region, including SIB base/index/scale and signed displacement decoding.
- [x] Add bounded relative CALL/RET control flow with a separate 64-entry return-address stack and nested-call/depth-limit tests.
- [x] Add signed two-operand IMUL for register operands at 32- and 64-bit widths, including truncation and overflow tests; memory-form IMUL remains unsupported.
- [x] Expand the addressing decoder with RIP-relative and SIB/base/index/scale/displacement forms; unsupported encodings remain explicitly rejected.
- [x] Add bounded FF-group indirect CALL/JMP/PUSH forms for register or mapped-memory operands; control-flow targets must resolve inside the synthetic program region, and external targets are rejected.
- [ ] Determine a legally and technically viable CPU execution strategy for real workloads; the current interpreter is a limited test harness, not a production CPU backend.

### Phase 2 — Compatibility foundations
- [x] Add Swift unit tests for PE parsing, named and ordinal imports, image layout, sparse reads, patch permissions, synthetic DIR64 relocation, JSON export, and malformed inputs.
- [x] Add import symbol fixtures covering named and ordinal imports.
- [ ] Build a tested import resolver and register compatibility adapters only with implementation evidence.
- [x] Add an evidence-based import compatibility ledger; symbols remain unreviewed until a tested adapter is registered.
- [ ] Define Xbox API compatibility interfaces from documented behavior.
- [ ] Prototype texture-format and shader translation with synthetic inputs.
- [ ] Test memory, synchronization, storage and audio abstractions.

### Phase 3 — Integration
- [ ] Integrate only components that have passed isolated tests.
- [ ] Add diagnostics, crash reporting controls and performance telemetry.
- [ ] Validate on actual iPad hardware.
- [ ] Publish honest compatibility results and limitations.

## Current status

The repository contains a native Metal diagnostic app, a static inspector for the attached executable's PE32+ structure, a sparse read-only image view, a bounded patch overlay, and synthetic relocation tests. The attached file is 120,181,760 bytes, has a 0x0B06D000 image size, 10 sections, 68 import modules / 587 symbols (all 587 mapped to IAT slot RVAs), 599,676 relocation entries, 299,257 AMD64 exception entries, and 2 TLS callbacks. Xbox-specific imports include D3D12.X, Xbox BVH, XMem, GameInput, GDK HTTP, APU/audio and Scarlett video components. These dependencies remain unimplemented and unreviewed. The app is a platform probe, not a game engine or compatibility runtime. No GTA VI gameplay is running on iPad. The existing Godot city prototype is not the Xbox executable runtime and must not be represented as one. It is retained as historical prototype material until a deliberate archival or removal decision is made.

- [x] Extend MOVZX/MOVSX to register sources, including legacy AH/BH/CH/DH handling when no REX prefix is present; memory forms remain bounds-checked.

- [x] Add bounds-checked 32-/64-bit mapped-memory arithmetic and logical forms for ADD, OR, AND, SUB, XOR, CMP and TEST, with non-mutating compare/test coverage.
