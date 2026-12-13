# iPad Compatibility Architecture

## Project objective

Investigate whether an authorized, unencrypted Xbox Scarlett-targeted x86-64 executable can be supported locally on iPadOS. The first target device is Apple Silicon iPad hardware. This is a research and engineering project, not an official Rockstar Games port.

## Proposed component boundaries

| Component | Responsibility | Initial status |
|---|---|---|
| Binary Inspector | Read PE headers, sections, import modules and symbols, relocations, TLS and metadata | Read-only PE32+ header/section/import-symbol/relocation inspector with Swift synthetic fixtures and malformed-layout tests |
| Executable Runtime | Map and execute compatible x86-64 code | Experimental bounded interpreter for selected synthetic instructions, arithmetic flags, short conditional branches, relative CALL/RET with a 64-entry return stack, and isolated PUSH/POP; synthetic memory is wired to bounded MOV base/SIB/displacement addressing forms |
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
- [x] Review reported PE32+ x86-64 metadata and imports (fresh verification of the actual file pending).
- [x] Identify Xbox-specific imported modules.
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
- [x] Add synthetic PE fixtures for the Swift parser, including malformed relocation blocks and sparse oversized files.\n- [x] Validate section/file alignment, image/header sizing, raw/virtual section bounds, overlap, and executable entry-point placement before RVA translation.\n- [ ] Add delay-load imports, exports, exception-directory analysis, and a tested import resolver.
- [ ] Install and run the unsigned device build on physical M4 iPad Pro hardware (requires signing and device access).
- [ ] Document iPadOS execution, signing, JIT and sandbox constraints.
- [x] Add an interpreter-only x86-64 subset prototype (MOV immediate/register, ADD, SUB, XOR, CMP, short JMP/JZ/JNZ, PUSH/POP, NOP, relative CALL/RET) with bounded synthetic self-tests; no JIT or executable loading.
- [x] Add a fixed-size synthetic virtual-memory region with bounded reads/writes, little-endian 64-bit access and read-only/read-write protection.
- [x] Connect bounds-checked MOV load/store forms to the synthetic memory region, including SIB base/index/scale and signed displacement decoding.
- [x] Add bounded relative CALL/RET control flow with a separate 64-entry return-address stack and nested-call/depth-limit tests.
- [x] Add signed two-operand IMUL for register operands at 32- and 64-bit widths, including truncation and overflow tests; memory-form IMUL remains unsupported.
- [x] Expand the addressing decoder with RIP-relative and SIB/base/index/scale/displacement forms; unsupported encodings remain explicitly rejected.
- [ ] Determine a legally and technically viable CPU execution strategy for real workloads; the current interpreter is a limited test harness, not a production CPU backend.

### Phase 2 — Compatibility foundations
- [x] Add Swift unit tests for PE parsing, image layout, relocation inventory, JSON export, and malformed inputs.\n- [ ] Add import symbol fixtures and a tested import resolver.
- [ ] Build an import-resolution model that maps each observed module/symbol to a documented compatibility status.
- [ ] Define Xbox API compatibility interfaces from documented behavior.
- [ ] Prototype texture-format and shader translation with synthetic inputs.
- [ ] Test memory, synchronization, storage and audio abstractions.

### Phase 3 — Integration
- [ ] Integrate only components that have passed isolated tests.
- [ ] Add diagnostics, crash reporting controls and performance telemetry.
- [ ] Validate on actual iPad hardware.
- [ ] Publish honest compatibility results and limitations.

## Current status

The repository contains a native Metal diagnostic app and a static executable inspector. The app is a platform probe, not a game engine or compatibility runtime. No GTA VI gameplay is running on iPad. The existing Godot city prototype is not the Xbox executable runtime and must not be represented as one. It is retained as historical prototype material until a deliberate archival or removal decision is made.

- [x] Extend MOVZX/MOVSX to register sources, including legacy AH/BH/CH/DH handling when no REX prefix is present; memory forms remain bounds-checked.

- [x] Add bounds-checked 32-/64-bit mapped-memory arithmetic and logical forms for ADD, OR, AND, SUB, XOR, CMP and TEST, with non-mutating compare/test coverage.
