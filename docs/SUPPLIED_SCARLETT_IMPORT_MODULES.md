# Supplied Scarlett Executable: Imported Module Inventory

This is a module-level inventory of the user-supplied `game_scarlett_master.exe` file. It is based on its PE32+ import directory and is cross-referenced by SHA-256:

`e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`

The file declares **68 imported modules and 587 imported symbols**. The counts below are imported lookup entries per module, including ordinal imports. This inventory does not mean any imported API is implemented or compatible with iPadOS.

| Imported module | Symbol entries |
|---|---:|
| `api-ms-win-core-processthreads-l1-1-2.dll` | 1 |
| `api-ms-win-core-processthreads-l1-1-0.dll` | 12 |
| `api-ms-win-core-libraryloader-l1-2-0.dll` | 8 |
| `api-ms-win-core-profile-l1-1-0.dll` | 2 |
| `MSVCP140.dll` | 113 |
| `api-ms-win-core-file-l1-1-0.dll` | 22 |
| `api-ms-win-core-localization-l1-2-3.dll` | 1 |
| `api-ms-win-core-errorhandling-l1-1-0.dll` | 3 |
| `api-ms-win-core-handle-l1-1-0.dll` | 1 |
| `api-ms-win-core-processenvironment-l1-1-0.dll` | 1 |
| `xmem.dll` | 12 |
| `api-ms-win-core-memory-l1-1-0.dll` | 3 |
| `api-ms-win-core-localization-l1-2-0.dll` | 3 |
| `api-ms-win-core-synch-l1-1-0.dll` | 17 |
| `api-ms-win-core-psm-appnotify-l1-1-0.dll` | 2 |
| `api-ms-win-core-psm-appnotify-l1-1-1.dll` | 2 |
| `api-ms-win-core-processthreads-l1-1-1.dll` | 2 |
| `api-ms-win-core-processtopology-l1-1-0.dll` | 2 |
| `api-ms-win-core-synch-l1-2-0.dll` | 1 |
| `api-ms-win-core-sysinfo-l1-1-0.dll` | 6 |
| `api-ms-win-core-debug-l1-1-0.dll` | 2 |
| `api-ms-win-core-windowserrorreporting-l1-1-0.dll` | 1 |
| `d3d12_xs.dll` | 3 |
| `ADVAPI32.dll` | 3 |
| `ext-ms-win-rtcore-ntuser-window-ansi-l1-1-0.dll` | 3 |
| `ext-ms-win-rtcore-ntuser-window-l1-1-0.dll` | 1 |
| `ext-ms-win-rtcore-ntuser-message-ansi-l1-1-0.dll` | 2 |
| `ext-ms-win-rtcore-ntuser-message-l1-1-0.dll` | 1 |
| `WS2_32.dll` | 25 |
| `api-ms-win-core-string-l1-1-0.dll` | 2 |
| `api-ms-win-core-file-l2-1-0.dll` | 1 |
| `api-ms-win-core-timezone-l1-1-0.dll` | 2 |
| `api-ms-win-core-sysinfo-l1-2-0.dll` | 1 |
| `api-ms-win-core-com-l1-1-0.dll` | 7 |
| `MFPlat.DLL` | 6 |
| `MFReadWrite.dll` | 1 |
| `WINHTTP.dll` | 15 |
| `api-ms-win-core-rtlsupport-l1-1-0.dll` | 3 |
| `api-ms-win-core-synch-l1-2-1.dll` | 2 |
| `api-ms-win-core-libraryloader-l1-2-1.dll` | 1 |
| `GameInput.dll` | 1 |
| `api-ms-win-core-string-obsolete-l1-1-0.dll` | 1 |
| `chad.dll` | 5 |
| `xg_xs.dll` | 2 |
| `XboxBvhBuilder.dll` | 7 |
| `XCRDAPI.dll` | 1 |
| `amd_fidelityfx_loader_xbox.dll` | 4 |
| `libHttpClient.GDK.dll` | 38 |
| `api-ms-win-core-namedpipe-l1-1-0.dll` | 2 |
| `xapu.dll` | 5 |
| `AcpHal.dll` | 9 |
| `Bink2Scarlett.dll` | 23 |
| `api-ms-win-core-datetime-l1-1-1.dll` | 2 |
| `bcrypt.dll` | 3 |
| `api-ms-win-core-heap-l2-1-0.dll` | 1 |
| `api-ms-win-core-interlocked-l1-1-0.dll` | 1 |
| `VCRUNTIME140.dll` | 23 |
| `VCRUNTIME140_1.dll` | 1 |
| `api-ms-win-crt-stdio-l1-1-0.dll` | 29 |
| `api-ms-win-crt-runtime-l1-1-0.dll` | 25 |
| `api-ms-win-crt-locale-l1-1-0.dll` | 2 |
| `api-ms-win-crt-time-l1-1-0.dll` | 9 |
| `api-ms-win-crt-math-l1-1-0.dll` | 41 |
| `api-ms-win-crt-convert-l1-1-0.dll` | 12 |
| `api-ms-win-crt-filesystem-l1-1-0.dll` | 4 |
| `api-ms-win-crt-string-l1-1-0.dll` | 31 |
| `api-ms-win-crt-utility-l1-1-0.dll` | 4 |
| `api-ms-win-crt-heap-l1-1-0.dll` | 5 |

## Highest-impact groups to investigate

1. **Xbox graphics / ray tracing:** `d3d12_xs.dll`, `XboxBvhBuilder.dll`, `xg_xs.dll`, and the Xbox FidelityFX loader. These indicate platform-specific D3D12 device and acceleration-structure integration.
2. **Memory / platform services:** `xmem.dll`, `GameInput.dll`, `libHttpClient.GDK.dll`, and `XCRDAPI.dll`. These need explicit runtime contracts and adapter evidence.
3. **Audio / video:** `xapu.dll`, `AcpHal.dll`, `chad.dll`, and `Bink2Scarlett.dll`. They are not replaced by the current Metal graphics probe.
4. **Windows / C++ runtime:** API-set imports, Win32, Winsock, Media Foundation, WinHTTP, COM, `MSVCP140.dll`, and `VCRUNTIME140*.dll`. These represent additional OS and runtime dependencies.

## Next use

Use this inventory to prioritize import-resolution research and adapter tests. Do not mark a module as supported merely because its name is familiar or because a similarly named Apple API exists. Each symbol needs a documented behavioral contract, ABI-compatible implementation, and tests before the compatibility ledger can move from `unreviewed`.
