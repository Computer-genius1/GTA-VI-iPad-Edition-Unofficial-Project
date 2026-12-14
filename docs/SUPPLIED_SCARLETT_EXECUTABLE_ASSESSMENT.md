# Supplied Scarlett Executable: Static Assessment

## Scope and handling

This report records a read-only static inspection of the user-supplied `game_scarlett_master.exe` file. The executable was inspected locally; its bytes are not stored in this repository. No code was launched, patched, unpacked, decrypted, or executed. The hash comparison establishes byte-for-byte identity with the reference hash already recorded by this project, not provenance, authorship, licensing, or authenticity.

## File identity and PE headers

| Field | Observed value |
|---|---:|
| File size | 120,181,760 bytes (about 114.6 MiB) |
| SHA-256 | `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993` |
| DOS signature | `MZ` |
| PE signature | `PE\0\0` |
| COFF machine | `0x8664` (AMD64 / x86-64) |
| Optional-header format | PE32+ (`0x020B`) |
| Subsystem | Windows GUI (`2`) |
| Preferred image base | `0x0000000140000000` |
| Entry-point RVA | `0x056A1EC8` |
| SizeOfImage | `0x0B06D000` (184,995,840 bytes; about 176.4 MiB) |
| SizeOfHeaders | `0x400` |
| Section alignment | `0x1000` |
| File alignment | `0x200` |
| Section count | 10 |
| COFF characteristics | `0x0022` (executable, large-address-aware) |
| DLL characteristics | `0x8160` (high-entropy VA, dynamic base, NX-compatible, terminal-server-aware) |

The entry-point RVA falls inside the executable `.text` section. Its corresponding file offset is `0x056A12C8`; the first 16 bytes are `48 83 EC 28 E8 0B 00 00 00 48 83 C4 28 E9 7A FE`. This is a static hexadecimal preview only, not a disassembly or execution trace. A separate local disassembly of the entry-point stub shows a small stack-frame setup followed by a relative call and jump. The called helper uses RIP-relative memory, conditional branches, a conditional move, and indirect calls through memory. It reads and updates the load-config security-cookie location, consistent with compiler security-cookie initialization. This is static analysis only; the helper has not been run. The helper's RIP-relative IAT slots resolve statically to `GetSystemTimeAsFileTime`, `GetCurrentThreadId`, `GetCurrentProcessId`, `QueryPerformanceCounter`, and `InitializeSListHead`; the latter is imported from `api-ms-win-core-interlocked-l1-1-0.dll` at IAT RVA `0x067942C8`. Another indirect call slot contains a pointer into the executable's own `.text` section. These dependencies illustrate why import resolution and an ABI-compatible call bridge are required even before game-specific APIs are reached. The file is not a managed .NET executable based on the CLR directory check.

## Section layout

| Section | RVA | Virtual size | Raw size | Permissions |
|---|---:|---:|---:|---|
| `.text` | `0x00001000` | 0x05F3F966 | 0x05F3FA00 | R-X |
| `.rdata` | `0x05F41000` | 0x008A0C0C | 0x008A0E00 | R-- |
| `.data` | `0x067E2000` | 0x043EC398 | 0x00622E00 | RW- |
| `.pdata` | `0x0ABCF000` | 0x0036CBAC | 0x0036CC00 | R-- |
| `.retplne` | `0x0AF3C000` | 0x000000E4 | 0x00000200 | --- |
| `.tls` | `0x0AF3D000` | 0x00001481 | 0x00001600 | RW- |
| `.voltbl` | `0x0AF3F000` | 0x00000724 | 0x00000800 | --- |
| `.xbld` | `0x0AF40000` | 0x000006B9 | 0x00000800 | RW- |
| `.reloc` | `0x0AF41000` | 0x0012A350 | 0x0012A400 | R-- |
| `.xbld` | `0x0B06C000` | 0x000000DC | 0x00000200 | RW- |

The `.data` section has a particularly large virtual-only tail: 64,787,864 bytes (about 61.8 MiB) beyond its raw file-backed contents. A loader must create zero-initialized virtual data for that region; it must not mistake raw file length for the full in-memory section extent.

## Imports

The import directory contains **68 module descriptors and 587 imported symbols**. All 587 symbol entries have corresponding FirstThunk/IAT slot RVAs in the inspected image. These are dependency declarations, not evidence that any API is available on iPadOS or that the executable can run.

Notable Xbox / Scarlett-specific dependencies include:

- `d3d12_xs.dll`: `D3D12XboxCreateDevice`, `D3D12ConfigureVirtualMemoryX`, and versioned root-signature serialization.
- `XboxBvhBuilder.dll`: Xbox-specific ray-tracing acceleration-structure build/copy/prebuild interfaces.
- `xmem.dll`: Xbox memory allocation and physical-page APIs; `XMemGetWorkingSetStatistics`, `XMemIsToolsMemAvailable`, and `XMemTransferMemory` are imported at IAT RVAs `0x06793A30`, `0x06793A38`, and `0x06793A50`. The observed startup path checks tools-memory availability, requests a `0x2000000A` working-set snapshot, then transfers direction `1` with a size rounded to 2 MiB granularity and capped at 16 MiB. The current adapters virtualize these calls as bounded partial behavior; they do not provide real Xbox memory partitions or actual working-set statistics.
- `xg_xs.dll`: Xbox texture-computer creation and swizzle-mode selection.
- `xapu.dll` and `AcpHal.dll`: audio/APU command and heap interfaces.
- `GameInput.dll`: ordinal import 1.
- `XCRDAPI.dll`: DirectStorage factory entry point.
- `libHttpClient.GDK.dll`: Xbox GDK HTTP client APIs.
- `amd_fidelityfx_loader_xbox.dll`: FidelityFX context/dispatch interfaces.
- `Bink2Scarlett.dll`: Scarlett-specific Bink video playback APIs.
- `chad.dll`: XDsp audio/DSP interfaces.

The inspector now also records the IAT slot RVA for each imported symbol, preserving the symbol-to-slot order needed for later static call-site mapping. This does not resolve the slot to a host function or provide an ABI bridge. The file also imports Windows API-set modules, Win32 windowing, synchronization, memory, filesystem, networking, Media Foundation, WinHTTP, COM, Winsock, and Microsoft C/C++ runtime functions. Several imports use ordinals rather than names. A compatibility layer would need to account for all imports actually reached at runtime, dynamic `LoadLibrary`/`GetProcAddress` behavior, and the relevant calling conventions and data structures. Static import discovery alone is not enough to determine runtime reachability. The complete 68-module inventory and per-module symbol counts are in [SUPPLIED_SCARLETT_IMPORT_MODULES.md](SUPPLIED_SCARLETT_IMPORT_MODULES.md).

## Additional PE directories

The optional header also advertises these non-empty directories:

| Directory | RVA | Size | Notes |
|---|---:|---:|---|
| Export | `0x06791A50` | `0x63` | Export metadata is present. |
| Import | `0x06791AB4` | `0x564` | Import descriptor table used for the 68-module inventory. |
| Exception | `0x0ABCF000` | `0x36CBAC` | Contains 299,257 AMD64 runtime-function entries and 8,653 unique version-1 UNWIND_INFO records; 529 handler records and 500 chained records. |
| Base relocation | `0x0AF41000` | `0x12A350` | Detailed below. |
| Debug | `0x0678F5AC` | `0x1C` | Debug directory metadata is present. |
| TLS | `0x06771DD0` | `0x28` | TLS template size 0x1480, zero-fill size 0, and 2 callback pointers. The index address lies in the virtual-only tail of writable `.data`. |
| Load configuration | `0x06158D20` | `0x138` | Declared structure size is `0x138`; the SecurityCookie pointer is VA `0x00000001467E2038` (RVA `0x067E2038`). Load-config/CFG fields still need full parsing. |
| Import address table | `0x06793490` | `0x1478` | IAT directory lies in the read-only `.rdata` section; a loader must populate slots before final section protections. |

The inspector validates all 299,257 runtime-function ranges, the 8,653 unique version-1 UNWIND_INFO headers and their code-slot bounds. The unique records contain 529 handler-bearing entries and 500 chained records; the observed unwind operations include PUSH_NONVOL, ALLOC_LARGE, ALLOC_SMALL, SET_FPREG, SAVE_NONVOL, and SAVE_XMM128, with no unrecognized opcodes in this inventory. This is structural validation only—the project does not perform Windows stack unwinding or exception dispatch. The TLS directory points to two callback functions inside executable code; the inspector now validates the callback array terminator and that each callback lands in an executable section, but does not execute callbacks. The TLS index location is in writable virtual memory that is zero-filled at load time, not backed by raw file bytes. The resource directory (index 2), security/certificate directory (index 4), and CLR directory (index 14) are not advertised as non-empty in the inspected optional header. Directory presence alone does not establish that the data is semantically valid or fully supported.

## Base relocations

The base-relocation directory is present at RVA `0x0AF41000`, size `0x0012A350`.

- Relocation blocks: **2,763**
- Relocation entries including ABSOLUTE padding: **599,676**
- `DIR64`: **598,282**
- `ABSOLUTE`: **1,394**
- Validated non-ABSOLUTE target RVAs: **598,282** (all fall within mapped header/section ranges under the current bounds checks).

This is a large relocation workload. The current project inventories these records only; it does not apply them. A future implementation must validate each target RVA and perform overflow-safe 64-bit rebasing against a synthetic test image before considering any larger loader work.

## Sparse image-map accounting

The project now exports a metadata-only sparse mapping plan. It records the headers and each section's RVA, file-backed byte count, zero-fill byte count, alignment padding, and permissions without allocating a contiguous image buffer.

For this file, the section-aligned segment total is **184,992,768 bytes**, close to the declared `SizeOfImage` of 184,995,840 bytes. This is an accounting result, not a memory mapping or load. The plan is designed to support a future page-backed/segmented mapper rather than copying the entire image into the current 1 MiB synthetic interpreter memory. A bounded read-only view has also been added: it can fetch an individual RVA range from the file and synthesize zero-fill bytes on demand, with a 1 MiB per-read cap. It does not allocate the whole image, allow writes, apply relocations, or execute instructions.

## Entry-point code observations

The initial startup stub is short, but the helper it reaches already exercises more than the current scalar interpreter: RIP-relative data access, stack-frame memory operands, conditional flow, and indirect calls through memory. The sandbox now supports bounded indirect CALL/JMP/PUSH only when the target is inside the supplied synthetic program region; external targets are rejected. It does not resolve or invoke imported OS/Xbox functions. This is a narrow instruction-model improvement, not evidence that the executable can start.

## Engineering implications

1. **Relocation and page protections are mandatory loader concerns.** The PE advertises `DYNAMIC_BASE`, `HIGH_ENTROPY_VA`, and `NX_COMPAT`; a loader must correctly rebase the image and preserve section protections. The current project validates relocation target ranges and applies DIR64 only to synthetic fixtures; it does not rebase this executable.
2. **The current x86-64 interpreter is not close to executing this image.** It supports a bounded subset of scalar instructions and synthetic memory only; it lacks a complete x86-64 ISA, Windows/Xbox ABI, exception/unwind execution, TLS callback lifecycle, thread/process model, and system-call/runtime services.
3. **Graphics is a major platform gap.** The explicit Xbox D3D12 device and Xbox BVH/ray-tracing imports are not implemented by the Metal diagnostic probe. A D3D12-to-Metal translation/runtime layer would be a separate major project.
4. **Xbox platform services are a major gap.** XMem, GameInput, GDK HTTP, DirectStorage, APU/audio, and video imports have no tested adapters in this repository. The compatibility ledger must keep them unreviewed until each adapter has real implementation and tests.
5. **The binary's scale matters.** Its virtual image is about 176 MiB and it contains roughly 61.8 MiB of zero-fill data plus almost 600,000 relocation entries. A sparse/page-backed memory design is more appropriate than the current small interpreter memory region.
6. **No playable status is established.** This inspection does not demonstrate successful image mapping, import resolution, relocation application, entry-point execution, rendering, audio, input, or physical iPad operation.

## Next technical sequence

1. Parse AMD64 unwind records/opcodes, load-config structures, and delay-load imports; the current inspector counts exception entries and validates TLS pointers but does not implement their runtime behavior.
2. Build a tested import resolver and ABI call gate for Windows CRT/API-set and Xbox GDK dependencies. The current compatibility ledger is evidence scaffolding; all 587 imported symbols remain unreviewed.
3. Connect the sparse file-backed view, loader patch overlay, IAT slots, and relocation records into a page-backed synthetic image model. Test section protection transitions and rebasing on synthetic images before considering any authorized executable integration.
4. Expand CPU coverage based on static code analysis, including SIMD/FPU, atomics, memory ordering, exception handling, and the broader x86-64 instruction set.
5. Develop and validate the Xbox D3D12/BVH, memory, input, storage, audio, and video compatibility layers. These are independent major subsystems, not small API shims.
6. Only after all layers are independently tested should a licensed, authorized runtime prototype and physical iPad test be considered. Do not use this report as authorization to bypass platform security, DRM, or licensing restrictions.
