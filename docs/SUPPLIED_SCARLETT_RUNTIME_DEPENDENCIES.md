# Supplied Scarlett Executable: Runtime Dependency Assessment

## Scope and provenance

This document records metadata from the locally supplied `game_scarlett_master.exe`. The executable itself is user-provided input and is not committed to this repository. The SHA-256 below is a fingerprint of the inspected file, not proof of publisher, authenticity, licensing, or that the file is an official game build.

- File size: 120,181,760 bytes (approximately 114.6 MiB)
- SHA-256: `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`
- Format: PE32+
- Machine: AMD64 / x86-64 (`0x8664`)
- Optional-header magic: PE32+ (`0x020B`)
- Preferred image base: `0x140000000`
- Entry-point RVA: `0x056A1EC8`
- SizeOfImage: `0x0B06D000` (approximately 185.8 MiB)
- Section count: 10
- Import libraries: 68
- Imported symbols: 587
- Base-relocation directory: RVA `0x0AF41000`, size `0x12A350`
- Base-relocation entries: 599,676 (598,282 DIR64; 1,394 ABSOLUTE)
- TLS template: RVA `0x0AF3D000`, size `0x1480`; zero-fill: 0
- TLS index RVA: `0x06E08B2C`
- TLS callback RVAs: `0x055DD4F4`, `0x055E2EBC`
- AMD64 runtime-function entries: 299,257
- Unique unwind-info records: 8,653

The file was re-opened and statically parsed in the current session. Its SHA-256 matches the historical fingerprint already recorded in project notes; this is a consistency check only, not proof of provenance or authenticity.

## Section layout

| Section | RVA | Virtual size | Raw size | Permissions |
|---|---:|---:|---:|---|
| `.text` | `0x1000` | `0x05F3F966` | `0x05F3FA00` | R-X |
| `.rdata` | `0x05F41000` | `0x008A0C0C` | `0x008A0E00` | R-- |
| `.data` | `0x067E2000` | `0x043EC398` | `0x00622E00` | RW- |
| `.pdata` | `0x0ABCF000` | `0x0036CBAC` | `0x0036CC00` | R-- |
| `.retplne` | `0x0AF3C000` | `0xE4` | `0x200` | no section access bits set |
| `.tls` | `0x0AF3D000` | `0x1481` | `0x1600` | RW- |
| `.voltbl` | `0x0AF3F000` | `0x724` | `0x800` | no section access bits set |
| `.xbld` | `0x0AF40000` | `0x6B9` | `0x800` | RW- |
| `.reloc` | `0x0AF41000` | `0x12A350` | `0x12A400` | R-- |
| `.xbld` | `0x0B06C000` | `0xDC` | `0x200` | RW- |

The 185 MiB image is still too large to load as one contiguous buffer. The current design uses sparse, section-backed reads and a page-oriented patch overlay. Static relocation preflight found 2,763 blocks and 598,282 unique DIR64 targets; all targets map to image sections and the 4,786,256 patched bytes fit the current 8 MiB overlay cap.

## High-impact import families

The 68 imported modules span ordinary Windows/CRT services and platform-specific Xbox dependencies. The following imports are especially important:

| Module / family | Examples | iPad compatibility impact |
|---|---|---|
| `d3d12_xs.dll` | `D3D12XboxCreateDevice`, `D3D12ConfigureVirtualMemoryX` | Core graphics-device and virtual-memory behavior is Xbox-specific. Requires a substantial D3D12-to-Metal translation layer; not implemented. |
| `XboxBvhBuilder.dll` | Xbox BVH/ray-tracing acceleration-structure operations | Requires translating Xbox ray-tracing structures and command behavior to supported Metal capabilities; not implemented. |
| `xmem.dll` | physical-page allocation/mapping, transfer, virtual allocation | Xbox memory model and physical-page semantics do not map directly to iPadOS; not implemented. |
| `AcpHal.dll`, `xapu.dll`, `chad.dll` | APU memory mapping, DSP activation/commands, audio processing | Platform-specific audio/APU services; no compatible adapter exists. |
| `GameInput.dll` | ordinal 1 | Game input device abstraction needs an explicit iPad controller/touch adapter. |
| `XCRDAPI.dll` | `DStorageGetFactory` | Xbox DirectStorage dependency; requires a storage/IO scheduling compatibility layer. |
| `libHttpClient.GDK.dll` | Xbox HTTP call APIs | GDK networking/session behavior is not implemented. |
| `Bink2Scarlett.dll` | Bink video decode and frame-buffer APIs | Scarlett-specific video path requires a compatible decoder/output adapter. |
| `amd_fidelityfx_loader_xbox.dll` | FidelityFX context/dispatch APIs | Xbox graphics integration and shader/backend behavior need replacement or translation. |
| Windows Media Foundation / WinHTTP / Winsock / COM | Media, HTTP, sockets, COM | Some concepts have iPadOS analogues, but ABI and behavior-compatible implementations are still needed. |
| MSVC CRT / C++ runtime | `MSVCP140.dll`, `VCRUNTIME140.dll`, API-set CRT modules | Requires compatible runtime ABI, exception handling, thread-local storage, and startup behavior. |

This list is an import inventory, not proof that every imported function is called on the game's startup path. A future trace must establish actual call paths and startup ordering.

## Entry-point startup path (static disassembly)

The PE entry-point RVA is `0x056A1EC8` (image VA `0x1456A1EC8`). A read-only disassembly of the first startup stub shows:

- The entry stub reserves stack space, calls an internal routine at VA `0x1456A1EDC`, restores stack space, and jumps to VA `0x1456A1D54`.
- The early startup helper uses `GetSystemTimeAsFileTime`, `GetCurrentThreadId`, `GetCurrentProcessId`, and `QueryPerformanceCounter` through IAT slots, and also calls `InitializeSListHead` through its own import slot.
- The next startup routine at `0x1456A1D54` references Xbox memory-allocation-hook state and calls internal routines before progressing further.
- It contains indirect calls through image memory and branches based on initialization state. This means the IAT, writable data, stack, relative branches, and indirect control flow must all be correct before the startup path can proceed.

This is static disassembly, not a trace from running the executable. It does not prove which later paths are reached. The current prototype allows up to 65,536 interpreted instructions per guest execution (up from the original 256-instruction diagnostic cap), and can fetch up to a 16 MiB executable window (up to 4,096 4 KiB PE pages) containing the PE entry-point RVA and interpret a bounded x86-64 subset from the correct offset, including relative CALL/RET across page boundaries inside that window. Direct/indirect guest CALLs can request additional bounded code windows for executable targets outside the initial window; unsupported jumps and out-of-image targets still fail closed. For this file, the `.text` section clips the actual window to RVA `0x055A1000`–`0x05F41000` (2,464 pages), which includes the entry point, both TLS callbacks, and statically identified early startup helper targets.

The guest process foundation now includes a sparse image address space, page-oriented DIR64 relocation overlay, bounded stack, TLS template/zero-fill and index initialization, TLS vector, rebased callback addresses, minimal TEB/PEB memory, GS-relative access, and bounded command-line/argv storage. The bounded TLS callback runner executes callbacks before the entry point through on-demand guest code windows. The regression suite now executes the exact process-attach instruction paths extracted from both TLS callbacks in the supplied executable (SHA-256 recorded above), verifying return behavior, stack restoration, and nonvolatile-register preservation. This is an isolated callback-code test; the full image's callbacks have not yet been run end-to-end through the real PE loader. The guest import dispatcher now has regression coverage across Windows bootstrap, CRT, synchronization/library-loader, app-notification, and XMem memory APIs: six Windows bootstrap APIs (including `InitializeSListHead` and `SetUnhandledExceptionFilter`), nineteen CRT startup/initializer/argv/argc/locale/stdio/math/thread-local helpers, four synchronization/library-loader imports, four app-state notification adapters, two dynamically resolved condition-variable exports, and five partial XMem memory adapters. Static parsing of the supplied executable identifies 40 exact module/symbol resolver matches across its 587 imported symbols; 31 are marked implemented in the compatibility ledger and nine exact matches are not yet marked implemented. All 40 exact-match imports have IAT slots. The two condition-variable exports are resolved dynamically by `GetProcAddress` and therefore do not have direct IAT slots. The remaining 547 of 587 imported symbols have no exact resolver match; broad Xbox graphics, physical-page, storage, audio, and input services remain unimplemented beyond partial XMem memory shims. The new `InitializeSListHead` adapter zeroes the 16-byte guest header and rejects non-16-byte-aligned pointers; it does not emulate concurrent lock-free push/pop operations. The `XMemIsToolsMemAvailable` adapter virtualizes the observed startup capability check as available, without providing a real tools-memory partition. `XMemGetWorkingSetStatistics` accepts only the observed flag `0x2000000A` and writes a deterministic zero snapshot over the observed `0x78`-byte buffer; it does not report actual host working-set statistics. The observed `0x20000001` startup mode now reports a bounded 512 MiB guest title budget and the process model's tracked image/stack/TLS/heap usage in the first two qwords. The executable image size is included as guest usage; heap allocations increase usage and `XMemFree` decreases it. This is a virtual guest budget, not Xbox hardware telemetry or a measurement of actual iPad physical memory. The caller reads only those two qwords and requires at least `0x06400001` bytes remaining; the model fails closed if tracked usage exceeds the budget. The `XMemTransferMemory` adapter is deliberately partial: static disassembly at call-site RVA `0x0221608E` shows direction `1` and computes the size as `min(16 MiB, roundUp(delta, 2 MiB))`. The guest has no separate Xbox memory partitions, so the observed direction and 2 MiB-granular size range through 16 MiB are modeled as no-op success; unknown directions, sizes, or granularity return `FALSE`. This does not transfer memory between real partitions. The interpreter now supports a bounded VEX2 AVX data path observed in the supplied executable: 256-bit `VMOVUPS` loads and stores for initialized YMM registers, including RIP-relative image-data reads, self-zeroing `VXORPS`, and `VZEROUPPER`. Other VEX/AVX encodings remain unsupported.

The 40 exact import-bound Windows/CRT/synchronization/app-notification/XMem pairs with recorded IAT RVAs are:
| Module | Symbol | IAT RVA |
|---|---|---:|
| `api-ms-win-core-processthreads-l1-1-0.dll` | `GetCurrentProcessId` | `0x067934B0` |
| `api-ms-win-core-errorhandling-l1-1-0.dll` | `SetUnhandledExceptionFilter` | `0x067939C8` |
| `api-ms-win-core-processthreads-l1-1-0.dll` | `GetCurrentThreadId` | `0x067934B8` |
| `api-ms-win-core-interlocked-l1-1-0.dll` | `InitializeSListHead` | `0x067942C8` |
| `api-ms-win-core-profile-l1-1-0.dll` | `QueryPerformanceCounter` | `0x06793550` |
| `api-ms-win-core-libraryloader-l1-2-0.dll` | `GetModuleHandleW` | `0x06793528` |
| `api-ms-win-core-libraryloader-l1-2-0.dll` | `GetProcAddress` | `0x06793530` |
| `api-ms-win-core-synch-l1-1-0.dll` | `CreateEventW` | `0x06793AB8` |
| `api-ms-win-core-synch-l1-1-0.dll` | `InitializeCriticalSectionAndSpinCount` | `0x06793AE8` |
| `api-ms-win-core-sysinfo-l1-1-0.dll` | `GetSystemTimeAsFileTime` | `0x06793BC0` |
| `api-ms-win-crt-stdio-l1-1-0.dll` | `__p__commode` | `0x067943B0` |
| `api-ms-win-crt-stdio-l1-1-0.dll` | `_set_fmode` | `0x06794410` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `__p___argc` | `0x06794498` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `__p___argv` | `0x067944A0` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_configure_narrow_argv` | `0x067944B8` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_crt_atexit` | `0x067944C0` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_errno` | `0x067944C8` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_get_errno` | `0x067944D8` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_get_narrow_winmain_command_line` | `0x067944E0` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_initialize_narrow_environment` | `0x067944E8` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_initialize_onexit_table` | `0x067944F0` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_initterm` | `0x067944F8` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_initterm_e` | `0x06794500` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_invalid_parameter_noinfo_noreturn` | `0x06794510` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_register_onexit_function` | `0x06794518` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_register_thread_local_exe_atexit_callback` | `0x06794520` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_set_app_type` | `0x06794530` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | `_set_errno` | `0x06794538` |
| `api-ms-win-crt-locale-l1-1-0.dll` | `_configthreadlocale` | `0x06794568` |
| `api-ms-win-crt-math-l1-1-0.dll` | `__setusermatherr` | `0x067945D0` |
| `api-ms-win-crt-time-l1-1-0.dll` | `_time64` | `0x067945B8` |
| `api-ms-win-core-psm-appnotify-l1-1-0.dll` | `RegisterAppStateChangeNotification` | `0x06793B38` |
| `api-ms-win-core-psm-appnotify-l1-1-0.dll` | `UnregisterAppStateChangeNotification` | `0x06793B40` |
| `api-ms-win-core-psm-appnotify-l1-1-1.dll` | `RegisterAppConstrainedChangeNotification` | `0x06793B50` |
| `api-ms-win-core-psm-appnotify-l1-1-1.dll` | `UnregisterAppConstrainedChangeNotification` | `0x06793B58` |
| `xmem.dll` | `XMemAlloc` | `0x06793A00` |
| `xmem.dll` | `XMemFree` | `0x06793A18` |
| `xmem.dll` | `XMemAlloc` | `0x06793A00` |
| `xmem.dll` | `XMemGetWorkingSetStatistics` | `0x06793A30` |
| `xmem.dll` | `XMemIsToolsMemAvailable` | `0x06793A38` |
| `xmem.dll` | `XMemTransferMemory` | `0x06793A50` |

Static disassembly identifies `_initterm_e` at IAT RVA `0x06794500`; the entry path calls its thunk at VA `0x145F406D0` after the security-cookie routine. The four app-state notification import adapters are also implemented and covered by synthetic dispatcher tests, with their exact IAT RVAs now recorded below. The two dynamically resolved synchronization exports are registered as guest-only thunks and are returned only for the exact export names. The remaining 548 imported symbols are not mapped by the current guest dispatcher. The first real `_initterm_e` table contains three non-null initializer pointers. Static tracing of the third initializer at RVA `0x055DD354` identified `InitializeCriticalSectionAndSpinCount`, `GetModuleHandleW`, `GetProcAddress`, and a fallback `CreateEventW` call. It dynamically requests `SleepConditionVariableCS` and `WakeAllConditionVariable` from `api-ms-win-core-synch-l1-2-0.dll`; those two exact exports now resolve to guest-only thunks. The critical-section adapter initializes the 40-byte x64 structure, and unnamed events receive deterministic guest handles. Because the runtime has no guest thread scheduler, `SleepConditionVariableCS` currently reports a deterministic timeout rather than pretending to block; full synchronization semantics remain incomplete. The guest dispatcher validates initializer arrays and recursively interprets non-null function pointers inside bounded executable code windows fetched on demand. It caps the table at 4,096 entries, aggregate initializer execution at 65,536 instructions, and nested depth at eight. `_initterm_e` stops on the first nonzero initializer result. Synthetic tests cover success and early failure; targets outside executable image sections fail closed.

The actual file has been statically parsed against the current compatibility findings. The test suite now has an opt-in real-image integration mode: set `SCARLETT_EXECUTABLE_PATH` to the supplied executable when running `build/pe-inspector-tests`; it prints the image fingerprint, relocation/TLS metadata, invokes the real relocation + TLS + entry-point probe, and checks that the source file hash is unchanged. That mode has not yet been run against the supplied file in this session. The iPad app also keeps the document picker's security-scoped access active during both inspection and the later startup probe, and startup failures now identify whether relocation, TLS initialization, a specific TLS callback, or the entry point failed. The executable still cannot run as a process: unsupported instructions/control flow, the full Windows x64 ABI, exception/unwind handling, and most Windows/Xbox imports remain incomplete.

## Load-configuration metadata

The PE32+ load-configuration directory is present at RVA `0x06158D20`, size `0x138`. Its declared structure size is `0x138`. It contains a security-cookie pointer and Control Flow Guard check/dispatch pointer locations. The guard-function table pointer/count and guard flags are zero in this file's load-configuration record.

The inspector now converts these image VAs to RVAs and validates that the referenced locations lie within mapped image sections. The security-cookie storage must also reside in writable section memory. This is metadata validation only; it does not initialize the cookie or implement CFG.

## Current verification status (2026-12-14)

- The supplied executable was recovered from the user's Library and rechecked byte-for-byte: 120,181,760 bytes, SHA-256 `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`, PE32+ AMD64, 68 import descriptors, and 587 imported symbols. Static import parsing confirms 40 exact resolver matches and 547 unmatched symbols. `InitializeSListHead` is imported from `api-ms-win-core-interlocked-l1-1-0.dll` at IAT RVA `0x067942C8`; `XMemAlloc`, `XMemFree`, `XMemGetWorkingSetStatistics`, `XMemIsToolsMemAvailable`, and `XMemTransferMemory` are imported from `xmem.dll` at IAT RVAs `0x06793A00`, `0x06793A18`, `0x06793A30`, `0x06793A38`, and `0x06793A50`.
- Static relocation parsing validated 2,763 blocks, 599,676 entries, and 598,282 unique DIR64 targets. A separate byte-level rebasing audit applied a `0x01000000` delta to every DIR64 value: all 598,282 targets mapped to file-backed image bytes and none overflowed. The first relocation targets include both TLS callback pointers, and the audited values rebase to the expected guest addresses. This independent audit is not yet a successful Swift relocation-loader run against the complete file.
- The exact process-attach byte paths of TLS callbacks at RVAs `0x055DD4F4` and `0x055E2EBC` are now regression-tested in the interpreter. The tests verify the first callback returns after its attach guard and the second restores RBX/RBP/RSI/RDI/R14 and RSP before returning. Detach/thread-attach branches are not covered by this test.
- The iPad build now maintains security-scoped file access across inspection and startup-probe reads. Probe errors are annotated with the failing loader/TLS/entry-point stage.
- The test runner supports a real-image opt-in: `SCARLETT_EXECUTABLE_PATH=/path/to/game_scarlett_master.exe build/pe-inspector-tests`. The opt-in test now checks the supplied build's fingerprint, both `InitializeSListHead` and `XMemTransferMemory` IAT RVAs, resolver counts, and the guest thunks written into those real IAT slots. The complete Swift real-image execution mode has not yet been run in this session. The `InitializeSListHead` and partial `XMemTransferMemory` adapters are committed with alignment, memory, observed-range, and fail-closed tests. The interpreter now dispatches an indirect JMP through a registered IAT thunk and returns from the current guest frame, matching the supplied startup helper's tail-jump form; a synthetic LEA-plus-IAT-to-SList test covers that control flow and verifies guest RSP is restored. The startup report and iPad diagnostic screen now count and display the import stubs actually reached, not merely the IAT entries bound. The opt-in real-image test requires the supplied startup path to reach `InitializeSListHead` at least once if entry-point execution returns. The full iPad workflow for these latest changes is pending.

## XMem allocation call-site evidence (static disassembly)

A follow-up disassembly traced three direct calls through the executable's XMem allocation thunk. The thunk at VA `0x145F3FD90` performs an indirect jump through IAT RVA `0x06793A00`, which resolves to the `xmem.dll!XMemAlloc` import. The observed call sites provide useful ABI evidence:

| Call-site RVA | RCX (size) | RDX (attributes) | Observed use |
|---|---:|---:|---|
| `0x01D6BE29` | `0x60000` | `0xF0814000` or `0` | Stores returned RAX at object offset `+0x490`; subsequent code uses the allocation as a base pointer and initializes two 4 KiB regions. |
| `0x02474572` | `0x80` | Loaded from global VA `0x1475E7A08` (RVA `0x075E7A08`) | Stores returned RAX in global VA `0x1475E7A00` (RVA `0x075E7A00`); subsequent AVX stores initialize fields within the allocation. |
| `0x05B52570` | Loaded from global VA `0x149AEA510` (RVA `0x09AEA510`) | `0xF0814000` or `0` | Stores returned RAX in global VA `0x149AEA500` (RVA `0x09AEA500`). |

At these observed sites, the evidence supports a two-argument shape of `XMemAlloc(size, attributes)` with the returned guest pointer in RAX. It does not establish the full attributes contract, alignment guarantees, physical-memory behavior, allocation lifetime rules, or how every XMem allocation family interacts. The first site demonstrates a 384 KiB request; the second is a small 128-byte request. These observations are not sufficient to safely emulate physical-page allocation or the separate `XMemVirtualAlloc` API.

The `0x0247454E` working-set call occurs immediately before the 128-byte allocation. It requests flag `0x20000001`, subtracts the second qword of the returned 0x78-byte statistics structure from the first, and requires the difference to be at least `0x06400001` (about 100 MiB) before proceeding. A zero-filled or guessed snapshot would enter the failure branch. This strengthens the case for a real, bounded guest-memory accounting model rather than a fabricated statistics response. A first bounded `XMemAlloc` adapter and guest heap are now implemented. The guest heap returns aligned guest virtual addresses backed by isolated byte-array regions, supports allocations up to 1 MiB each and 64 MiB total, and preserves reads/writes through `X64ProcessMemory`. The allocator accepts only the observed sizes up to 1 MiB and attribute values `0` or `0xF0814000`; unsupported flags and sizes fail with a null result. `XMemFree` releases only an exact guest allocation whose attribute value matches the original allocation. Neither adapter emulates Xbox physical-memory partitions, physical-page placement, or the complete allocation contract. `XMemVirtualAlloc` remains unimplemented.

## First targeted startup-path slice (static disassembly)

The function beginning at VA `0x142474500` (RVA `0x02474500`) provides a concrete early-startup compatibility target. Its observed sequence includes:

1. Two calls through the `SetUnhandledExceptionFilter` IAT slot (`0x067939C8`), which now has a stateful guest adapter that returns the previous filter pointer.
2. `XMemGetWorkingSetStatistics(0x20000001, stats)` through IAT RVA `0x06793A30`; the caller subtracts the second qword from the first and requires at least `0x06400001` bytes remaining. The bounded guest-budget model now reports the 512 MiB title budget and tracked guest usage.
3. `XMemAlloc(0x80, attributes)` through IAT RVA `0x06793A00`; the result is saved in a global and initialized with 256-bit vector loads/stores.
4. `XMemFree(pointer, attributes)` through IAT RVA `0x06793A18`; the new heap model releases only the exact allocation when the attribute value matches.

The interpreter now has the corresponding bounded 256-bit VEX2 `VMOVUPS` load/store path, including RIP-relative image-data loads. Synthetic tests cover the guest-budget calculation, stateful exception-filter registration, allocation/free lifetime, and vector data movement.

**This is not yet a successful execution of that function in the supplied executable.** The same function contains indirect vtable calls whose targets/semantics have not been validated and an `int3` instruction at VA `0x142474606`. The next decisive step is to run the complete real-image entry-point probe on the iPad and capture the first actual failure or the first verified startup progress beyond this slice. No startup or gameplay success is claimed.

## XMemVirtualAlloc call-site evidence (static disassembly)

The import table places `xmem.dll!XMemVirtualAlloc` at IAT RVA `0x06793A58`; its import thunk is at image RVA `0x05F3FCC0`. Static scanning finds 23 direct calls to that thunk in the executable's `.text` section. The call sites consistently set RCX to zero for the requested base address, pass a byte count in RDX, an allocation-type-like value in R8, and a protection-like value in R9. They also write a fifth 32-bit argument at the Win64 stack home/argument slot `[RSP+0x20]` before calling.

Representative observed calls:

| Call-site RVA | Requested bytes (RDX) | R8 | R9 | Fifth argument |
|---|---:|---:|---:|---:|
| `0x0193E220` | Runtime value from R8 before setup | `0x20003000` | `0x283` | `0x2004` |
| `0x01D6E64F` | Runtime value from RCX | `0x20403000` | `0x181` | `0x4` |
| `0x01E1D00A` | Runtime value from RSI | `0x20402000` | `0x21` | `0x4` |
| `0x01E1D039` | Same saved size | `0x20402000` | `0x3` | `0x801` |
| `0x022163AD` | Runtime value from RCX | `0x20402000` | `0x21` | `0x4` |
| `0x024786B9` | `0x10000` | `0x20401000` | `0x283` | `0x42404` |
| `0x05BA6C30` | `0x01400000` | `0x20403000` | `0x181` | `0x4` |
| `0x05EB1FBD` | Runtime value from RCX | `0x20402000` | `0x23` | `0x2404` |

These observations establish a five-argument Win64 call shape at the sampled sites, with the return pointer tested in RAX. They do not yet establish the exact semantics of the XMem-specific R8/R9/fifth-argument bitfields, alignment rules, address constraints, page accounting, or deallocation contract. The repeated null requested-base argument suggests the observed allocations request runtime-selected guest addresses, so a correct adapter needs a bounded guest virtual-address allocator and mapped-page lifetime tracking—not a fabricated pointer into the host process.

The XMemVirtualAlloc thunk is statically distinct from the ordinary Windows `VirtualAlloc` import. Treating its flags as Win32 constants without verifying the Xbox contract would be unsafe. No `XMemVirtualAlloc` adapter is implemented. The 23 call sites, mixed protection-like values, and fifth-argument flags are now recorded as concrete reverse-engineering targets for a future guest virtual-memory subsystem.

## What this means for execution

The next real milestones are:

1. Run the opt-in Swift real-image integration path against the recovered executable and diagnose the first actual relocation, TLS-callback, import, or entry-point failure. Static Python parsing is not a substitute for this run.
2. Validate the bounded `0x20000001` guest-budget model against an actual startup trace. Extend the `XMemAlloc`/`XMemFree` heap as call-site evidence requires, then implement a separate guest virtual-address allocator and physical-page model for the 23 observed `XMemVirtualAlloc` calls. Keep unobserved flags and unknown imports fail-closed.
3. Expand the Windows x64 guest ABI carefully: stack arguments, shadow space, nonvolatile-register rules, exception/unwind behavior, and bounded nested calls.
4. Prototype the Xbox D3D12.X-to-Metal boundary and shader translation independently with synthetic API/command tests; do not claim game rendering until the real executable reaches it.
5. Add Xbox storage, audio, input, networking, and service adapters only as their startup call paths and contracts are established.

The current repository has a bounded x86-64 interpreter, a 16 MiB-window PE entry-point probe, sparse guest image/stack/TLS memory, a page-oriented DIR64 relocation overlay, bounded multi-window guest CALL/initializer fetching, a TLS callback runner, and regression-tested guest import adapters across Windows bootstrap, CRT, synchronization/library-loader, app-notification, and XMem memory services, including attribute-aware XMemAlloc/XMemFree allocation and release plus a tracked guest working-set budget. The relocation path is capped at a 2 MiB directory, 1,000,000 entries, and 8 MiB of patched bytes. The actual file's relocation directory (`0x12A350` bytes, 599,676 entries) is within those limits, and static parsing verified 598,282 unique DIR64 targets. The two real TLS callbacks' process-attach paths are now exercised in isolation by regression tests, but the full relocation pass, callback sequence, and entry-point probe have not yet been run against the complete supplied executable. There is no complete PE process loader, full x86-64 execution engine, Windows/Xbox ABI, broad import coverage (547 of 587 imports have no exact resolver match), or D3D12-to-Metal backend. The supplied executable is not currently runnable by the iPad app.

## Safety and distribution

Do not commit the executable, proprietary assets, extracted code, or runtime data. Keep analysis metadata and synthetic test fixtures only. Do not attempt to bypass DRM, encryption, licensing, or platform security.
