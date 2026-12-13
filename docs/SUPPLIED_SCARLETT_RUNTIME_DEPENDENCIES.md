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
- Base-relocation entries: 599,676
- TLS callbacks: 2
- AMD64 runtime-function entries: 299,257
- Unique unwind-info records: 8,653

The local file's SHA-256 matches the historical fingerprint already recorded in project notes. That is a consistency check only.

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

The image is not suitable for the current 1 MiB synthetic CPU sandbox as a whole. A real loader must preserve sparse/segmented backing and avoid allocating a single giant buffer or one dictionary entry per relocation.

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
- The called routine initializes a security-cookie value using `GetSystemTimeAsFileTime`, `GetCurrentThreadId`, `GetCurrentProcessId`, and `QueryPerformanceCounter` through IAT slots.
- The next startup routine at `0x1456A1D54` references Xbox memory-allocation-hook state and calls internal routines before progressing further.
- It contains indirect calls through image memory and branches based on initialization state. This means the IAT, writable data, stack, relative branches, and indirect control flow must all be correct before the startup path can proceed.

This is static disassembly, not a trace from running the executable. It does not prove which later paths are reached. The current prototype can fetch up to a 1 MiB executable window (256 4 KiB PE pages) (16 PE pages) containing the PE entry-point RVA and interpret a bounded x86-64 subset from the correct offset, including relative CALL/RET across 4 KiB page boundaries inside that window. It has a sparse guest image address space, a bounded guest stack and TLS block, a page-oriented DIR64 relocation overlay, TLS template/zero-fill and index initialization, and callback-address rebasing (callbacks are not executed). Four deterministic guest-side adapters now have synthetic tests. An exact module/symbol resolver installs their guest stubs into the sparse guest IAT overlay, and the bounded interpreter dispatches indirect CALLs to those stubs. They use fixed guest values rather than host services. The four exact import pairs observed in the supplied executable are:
- `api-ms-win-core-sysinfo-l1-1-0.dll!GetSystemTimeAsFileTime`
- `api-ms-win-core-processthreads-l1-1-0.dll!GetCurrentThreadId`
- `api-ms-win-core-processthreads-l1-1-0.dll!GetCurrentProcessId`
- `api-ms-win-core-profile-l1-1-0.dll!QueryPerformanceCounter`
All other imported symbols remain unresolved; this is a narrow bootstrap subset, not a Windows API implementation. The module/symbol mapping still needs validation against the supplied executable's complete import table. The executable still cannot run as a process: control flow leaving the 1 MiB window, most instructions, the full Windows x64 ABI, TLS callback execution, security-cookie initialization, exception/unwind handling, and most Windows/Xbox imports remain incomplete. The actual supplied executable has not been re-opened or run through this new path in the current session.

## Load-configuration metadata

The PE32+ load-configuration directory is present at RVA `0x06158D20`, size `0x138`. Its declared structure size is `0x138`. It contains a security-cookie pointer and Control Flow Guard check/dispatch pointer locations. The guard-function table pointer/count and guard flags are zero in this file's load-configuration record.

The inspector now converts these image VAs to RVAs and validates that the referenced locations lie within mapped image sections. The security-cookie storage must also reside in writable section memory. This is metadata validation only; it does not initialize the cookie or implement CFG.

## What this means for execution

The next real milestones are:

1. Complete a sparse PE image loader that validates and materializes only bounded pages/segments.
2. Implement a bounded, page-oriented relocation overlay capable of handling the actual relocation volume without a huge per-byte dictionary.
3. Resolve imports into an explicit module/symbol table. Unknown symbols must fail closed; they must not be replaced by fake success stubs.
4. Implement the minimum safe Windows ABI/runtime needed for a controlled synthetic startup program.
5. Build and test platform adapters one family at a time, beginning with basic process/thread, memory, synchronization, file, and timing services.
6. Only after the non-graphics startup path is understood should graphics, audio, input, networking, and Xbox-specific subsystems be tackled.

The current repository has a bounded x86-64 interpreter, a 1 MiB-window PE entry-point probe, sparse guest image/stack memory, a page-oriented DIR64 relocation overlay, and four deterministic guest bootstrap import stubs. The relocation path is capped at a 2 MiB directory, 1,000,000 entries, and 8 MiB of patched bytes; the reported Scarlett relocation directory (0x12A400 bytes, 599,676 entries) is within those numeric limits, but its complete relocation pass has not been tested against the actual executable in this session. There is still no complete PE loader, cross-window instruction fetch, TLS callback execution, full x86-64 execution engine, broad import resolver/dispatcher, Windows/Xbox ABI, or D3D12-to-Metal backend. The supplied executable is not currently runnable by the iPad app.

## Safety and distribution

Do not commit the executable, proprietary assets, extracted code, or runtime data. Keep analysis metadata and synthetic test fixtures only. Do not attempt to bypass DRM, encryption, licensing, or platform security.
