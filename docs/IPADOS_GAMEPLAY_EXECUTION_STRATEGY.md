# iPadOS gameplay execution strategy

## Decision

The current 65,536-instruction x86-64 interpreter is a diagnostic and compatibility-research tool. It is not a viable engine for a full open-world game. Raising its instruction limit or adding isolated opcodes will not solve the scale problem: the supplied PE contains hundreds of thousands of function entries, and the game expects a large Xbox system and graphics environment.

The project must prove a production CPU execution strategy before spending more time expanding the interpreter. For a native iPad app, the leading strategy to investigate is **offline ahead-of-time (AOT) translation from x86-64 guest functions to ARM64 code**, with the generated ARM64 output packaged into a signed app or built locally from the user's own authorized input. The iPad runtime would then provide the guest ABI, memory model, exception behavior, and Xbox API adapters. This is a proposal, not an implemented or validated backend.

## Why the Mac approaches do not directly solve iPad

Recent public research projects describe materially different approaches:

- [XSXEmu](https://github.com/daeken/XSXEmu) runs x86-64 guest code in an x86-64 macOS process under Rosetta 2. Its README says the game has not created a D3D12 device or produced a frame. Rosetta is a macOS execution facility; this is not an iPadOS runtime that can be embedded in this app.
- [VIa / Mandy-MacOS](https://github.com/ProjectLeonida/Mandy-MacOS) also uses an x86-64 macOS host under Rosetta 2 and a native Metal graphics path. Its published status reports gameplay on one M4 Pro Mac, but at roughly 2 FPS with substantial memory use and visual faults. This is useful architectural research, not a drop-in iPad implementation.
- [Leonida CE](https://github.com/IAmNotSiob/leonida-ce) uses static recompilation for a Windows x64 host. Its public status reports first-boot UI and setup, but not playable gameplay. Its pipeline is evidence that static recompilation is being pursued in this problem space; its Windows runtime and Vulkan backend do not directly target iPadOS/Metal.

These projects are independent research and their status is self-reported in their repositories. Their code and licenses must be reviewed before any reuse. No third-party code is copied by this document.

## Required AOT proof of concept

1. **Function discovery:** consume PE exception/unwind metadata and verified control-flow evidence to identify function boundaries. Preserve indirect-call targets and data references; do not assume every .pdata range is a complete function graph.
2. **Instruction lifting:** translate a deliberately small x86-64 subset into a typed intermediate representation (IR). Unsupported instructions must be reported with RVA and context, not silently approximated.
3. **ARM64 emission:** emit relocatable ARM64 object code for the IR on a build host. Do not generate executable pages at runtime on iPad.
4. **Differential tests:** run synthetic x86 fixtures in a trusted reference executor and compare architectural state, flags, and guest-memory effects against the translated ARM64 implementation. Add randomized/property tests for each instruction family.
5. **Guest ABI bridge:** preserve Win64 register/stack conventions, guest virtual addresses, thread-local state, callbacks, and exception/unwind semantics. Host pointers must never leak into guest address space.
6. **Incremental game-code admission:** translate and validate a small, reachable startup slice from the user's local executable. Maintain a fail-closed unresolved-function/import report. Do not claim game startup until the real executable passes this lane on target hardware.

## Runtime blockers after CPU execution

A CPU backend alone is not enough. The supplied image imports 68 modules and 587 symbols. The current ledger has 28 imported pairs marked implemented with test evidence; 550 symbols have no exact resolver match. In particular:

- **Memory:** a bounded guest heap, virtual-address allocator, physical/virtual alias model, and working-set accounting are still missing. The current working-set adapter deliberately refuses the observed startup mode rather than fabricate statistics.
- **Exceptions:** the image has a large AMD64 runtime-function table. Parsing metadata is not the same as dispatching guest exceptions or unwinding guest frames.
- **Graphics:** there is no D3D12.X-to-Metal device, command queue/list, resource, descriptor, synchronization, presentation, or RDNA2 shader translation backend in this project.
- **Storage, input, audio and media:** the imported GDK, DirectStorage/XVD, GameInput, XAudio/APU and Bink interfaces need explicit adapters and evidence-backed contracts.
- **Performance and memory:** the game workload is far beyond the synthetic test harness. Memory footprint, GPU residency, streaming and frame pacing must be measured on the actual iPad model.

## Immediate engineering priorities

1. Freeze interpreter feature expansion except for instructions proven necessary by a real startup trace.
2. Add a standalone host-side AOT compiler prototype and a tiny x86-64-to-ARM64 differential test corpus.
3. Run the opt-in real-image probe on the supplied executable and record the first actual failure with RVA, instruction bytes, register state, and import call.
4. Implement the smallest evidence-backed guest memory subsystem needed by that trace; do not guess Xbox allocation flags or working-set values.
5. Keep the Metal triangle as a GPU capability test only. Start graphics translation only after CPU startup and memory contracts have a traceable path to a real D3D12.X call.

## Exit criteria

The AOT experiment is successful only when translated synthetic fixtures match their x86 reference results and the generated ARM64 code executes in a signed iPad app. The game-startup milestone requires the supplied executable's TLS callbacks and entry point to run on physical iPad hardware without unsupported instructions, unresolved required imports, or fabricated service results. The gameplay milestone additionally requires a real D3D12.X device/command path, translated shaders, assets/storage, input, audio, and a sustained rendered game frame.

**Current result: no AOT backend, game startup, or gameplay has been demonstrated.** The strategy above is the proposed path to test, not a claim that iPad gameplay is near.