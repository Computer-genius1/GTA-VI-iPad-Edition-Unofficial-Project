# Scarlett Executable Assessment

**Status:** Phase 0 — prior metadata review; direct binary verification pending  
**Input:** `game_scarlett_master.exe`  
**README-published SHA-256:** `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993` (not recomputed from the executable in this session)  
**Previously reported file size:** 120,181,760 bytes (approximately 120.18 MB; not independently verified in this session)

## Findings

The existing project notes and previously supplied metadata describe the file as a Windows PE32+ executable for x86-64. The current iPad app can now display named and ordinal imported symbols when the user selects the actual file, but those results have not yet been captured from the user's copy. The actual executable bytes were not available to re-open in this session, so the following findings are **reported metadata, not a fresh independent inspection**:

- PE machine: AMD64 / x86-64 (`0x8664`)
- PE optional-header format: PE32+ (`0x20b`)
- Windows GUI subsystem
- 10 PE sections
- No CLR/.NET runtime header
- No PE resource directory
- Imported Xbox/Scarlett-oriented modules include:
  - `d3d12_xs.dll`
  - `xmem.dll`
  - `xg_xs.dll`
  - `XboxBvhBuilder.dll`
  - `GameInput.dll`
  - `xapu.dll`
  - `AcpHal.dll`
  - `Bink2Scarlett.dll`
  - `libHttpClient.GDK.dll`

If confirmed against the file, these imports would be consistent with an Xbox Series X|S / GDK-oriented executable. They do **not** establish that this particular file is a complete or authentic GTA VI build. The filename and user-provided description are not sufficient to prove its provenance or contents.

## What this means for iPad

This is not a normal Windows desktop game that can be recompiled into an iPad app. A native compatibility project would need to investigate and implement several distinct layers:

1. **Executable and CPU layer:** PE loading, relocation, imports, exception handling, TLS, threading, and an execution strategy compatible with iPadOS.
2. **Xbox platform layer:** compatible implementations for the Xbox/GDK services and system interfaces actually required by the title.
3. **Graphics layer:** mapping Xbox D3D12.X behavior and Xbox GPU resource/shader formats to APIs and formats available on iPadOS, ultimately Metal.
4. **Memory and asset streaming:** Xbox memory allocation, texture tiling/swizzling, asynchronous storage, and synchronization semantics.
5. **Audio and input:** compatible audio decoding/playback, controller input, touch controls, and lifecycle handling.
6. **Packaging and testing:** a native iPad app, device-specific performance work, and a repeatable Xcode build/test pipeline.

A Windows compatibility layer that works on Windows or macOS is not automatically portable to iPadOS. iPadOS has different executable-loading, code-signing, JIT, sandbox, and graphics constraints. The feasibility of running this x86-64 Xbox binary locally on iPad must be demonstrated experimentally; it must not be assumed.

## Inspection limits

The historical metadata summary records PE-header, section, and import-table findings, but the executable itself was not available for fresh verification in this session. The project will use the new on-device inspector to compare the selected file's actual headers and SHA-256 against these recorded values. The executable will not be launched, modified, decrypted, unpacked, or patched as part of this inspection. No conclusion is made about gameplay, rendering, assets, DRM state, or whether the file is complete.

Further analysis should use authorized, unencrypted files supplied by the user. This project will not implement DRM circumvention or redistribute proprietary game content.

## Immediate next experiments

- Use the on-device inspector to inventory imported module names and individual function/ordinal symbols from the actual file.
- Determine whether the executable is self-contained or expects additional game data and runtime libraries.
- Identify the exact Xbox graphics and memory interfaces used, using public documentation and synthetic test programs.
- Extend the inspector with delay-load imports, exports, relocations and exception metadata, then add synthetic Swift parser tests.
- Record each finding as **verified**, **inferred**, or **unknown**.
