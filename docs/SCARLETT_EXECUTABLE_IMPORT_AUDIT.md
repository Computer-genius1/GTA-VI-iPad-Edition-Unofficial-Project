# Scarlett executable import and relocation audit

This audit was performed against the user-supplied `game_scarlett_master.exe` in the development session. The executable itself is not copied into this repository.

## Input identity

- File: `game_scarlett_master.exe`
- Size: 120,181,760 bytes
- SHA-256: `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`
- Format: PE32+ / AMD64
- Preferred image base: `0x140000000`
- Entry-point RVA: `0x056A1EC8`
- Declared image size: `0x0B06D000`
- Sections: 10

## Static import inventory

- Imported DLL modules: **68**
- Imported symbols: **587**
- Exact imported module/symbol pairs matched by the current `X64GuestImportStub.resolve` resolver: **33**
- Imported symbols without an exact resolver match: **554**
- Entries in `PEImportCompatibilityCatalog` marked implemented with test evidence: **27**
- Of the 33 resolver matches, **6 are not yet marked implemented** in the compatibility ledger.
- Two additional condition-variable guest adapters are available for dynamic lookup; they are not additional entries in the executable's static import table.

The 33 resolver matches are not equivalent to full module support. An exact stub only redirects a guest import to a bounded guest-side adapter. It does not implement the complete Windows or Xbox service, and it does not prove that the game can initialize successfully.

### Imported-symbol totals by existing platform category

| Category | DLL modules | Imported symbols |
|---|---:|---:|
| C / C++ runtime | 13 | 299 |
| Networking | 4 | 79 |
| Windows runtime | 17 | 44 |
| Threading / synchronization | 8 | 38 |
| Video / media | 4 | 35 |
| File / storage / IPC | 3 | 25 |
| Graphics / ray tracing | 4 | 16 |
| Memory / allocation | 3 | 16 |
| Audio | 2 | 14 |
| Platform UI / notifications | 6 | 11 |
| Security / cryptography | 3 | 9 |
| Controller / input | 1 | 1 |
| **Total** | **68** | **587** |

## Static relocation validation

- Relocation directory RVA: `0x0AF41000`
- Relocation directory size: **1,221,456 bytes**
- Relocation blocks: **2,763**
- Relocation entries: **599,676**
- DIR64 entries: **598,282**
- ABSOLUTE padding entries: **1,394**
- Unique DIR64 target RVAs: **598,282**
- Targets outside the declared image: **0**
- Malformed or truncated relocation blocks found by this independent parser: **0**

The static TLS directory contains two callback RVAs, `0x055DD4F4` and `0x055E2EBC`. Both resolve into the executable `.text` section. The PE entry point also resolves into `.text`.

## Engineering implications and next priorities

1. **C/C++ runtime:** 299 imports make the CRT and C++ ABI the largest compatibility surface. The current small startup adapters are not a substitute for exception handling, allocation, standard-library, and runtime support.
2. **Networking and platform services:** 79 networking imports include WinHTTP, Winsock, and Xbox GDK HTTP-client functions. These need a deliberate service boundary rather than success-shaped no-op stubs.
3. **Windows runtime and threading:** 82 imports across Windows runtime and synchronization categories require process, thread, wait, locale, file, and error semantics that the current single-guest-thread environment does not provide.
4. **Graphics and media:** D3D12 Xbox, Xbox BVH/ray tracing, texture layout, FidelityFX, Media Foundation, and Bink imports require substantial translation or compatible implementations. These are not covered by the current Metal diagnostic renderer.
5. **Memory and audio:** XMem physical-memory semantics and Xbox audio APIs need dedicated guest models and host-side mappings.

## Validation boundary

This audit verifies the supplied file's static PE metadata and cross-checks its imports against the current source-level resolver and compatibility catalog. It does **not** execute the Swift relocation loader, initialize TLS callbacks in the app, execute the PE entry point, create an Xbox runtime, or boot gameplay. Those remain separate milestones requiring an actual run of the experimental iPad startup probe and inspection of its first stop reason.
