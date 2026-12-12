# iPad Compatibility Architecture

## Project objective

Investigate whether an authorized, unencrypted Xbox Scarlett-targeted x86-64 executable can be supported locally on iPadOS. The first target device is Apple Silicon iPad hardware. This is a research and engineering project, not an official Rockstar Games port.

## Proposed component boundaries

| Component | Responsibility | Initial status |
|---|---|---|
| Binary Inspector | Read PE headers, sections, imports, relocations, TLS and metadata | Static inspection completed manually; tool not yet implemented |
| Executable Runtime | Map and execute compatible x86-64 code | Unproven on iPadOS |
| Xbox API Compatibility | Implement only documented/observed platform interfaces | Not started |
| Graphics Translation | Translate Xbox D3D12.X commands, resources and shaders toward Metal | Not started |
| Memory/Streaming | Model allocation, texture layouts, storage queues and fences | Not started |
| Audio/Input | Bridge supported audio and controller/touch input | Not started |
| iPad Host App | Native app lifecycle, file import, diagnostics and Metal device checks | Not started |

## Platform reality

An Xbox Scarlett PE executable is not an iPad application. The CPU architecture being x86-64 does not make the binary directly executable on an Apple Silicon iPad. The project must first prove a viable execution model under iPadOS restrictions, then establish that the Xbox APIs and graphics workload can be implemented.

Apple's Metal APIs and shader-conversion tools may inform the graphics research, but they are not a substitute for the Xbox runtime, executable loader, or system services.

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
- [x] Confirm PE32+ x86-64 format and inspect sections/imports.
- [x] Identify Xbox-specific imported modules.
- [ ] Establish provenance and completeness of the supplied input.

### Phase 1 — Feasibility prototypes
- [ ] Create a standalone PE metadata inspector with unit tests.
- [ ] Create a native iPad Metal capability and rendering test app.
- [ ] Document iPadOS execution, signing, JIT and sandbox constraints.
- [ ] Determine a legally and technically viable CPU execution strategy.

### Phase 2 — Compatibility foundations
- [ ] Implement synthetic tests for PE parsing and import resolution.
- [ ] Define Xbox API compatibility interfaces from documented behavior.
- [ ] Prototype texture-format and shader translation with synthetic inputs.
- [ ] Test memory, synchronization, storage and audio abstractions.

### Phase 3 — Integration
- [ ] Integrate only components that have passed isolated tests.
- [ ] Add diagnostics, crash reporting controls and performance telemetry.
- [ ] Validate on actual iPad hardware.
- [ ] Publish honest compatibility results and limitations.

## Current status

No GTA VI gameplay is running on iPad. The existing Godot city prototype is not the Xbox executable runtime and must not be represented as one. It is retained in the repository as historical prototype material until a deliberate archival or removal decision is made.
