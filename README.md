# GTA VI iPad Edition — Unofficial Compatibility Research

An independent research project investigating the feasibility of running an authorized Xbox Scarlett-targeted x86-64 executable locally on Apple Silicon iPad hardware.

**This is not an official Rockstar Games product, not affiliated with Rockstar Games or Take-Two Interactive, and not currently a working GTA VI port.** The repository does not distribute Rockstar source code, game binaries, map data, models, textures, audio, or other proprietary content.

## Fresh development direction

Development is restarting around `game_scarlett_master.exe` as the named static-analysis input. The actual executable bytes are not stored in this repository and were not available to re-open in this session. Existing project notes report an x86-64 PE32+ file with Xbox Scarlett / GDK-oriented imports such as `d3d12_xs.dll`, `xmem.dll`, `xg_xs.dll`, `XboxBvhBuilder.dll`, and Xbox audio/input components; those details still need to be verified against the actual file with the new local inspector. This does not establish the file's provenance or prove that it is a complete GTA VI build.

## Technical status

- [x] Inspect executable format, architecture, sections and imported modules.
- [x] Record the input file's SHA-256 in the assessment.
- [x] Document the proposed compatibility architecture.
- [x] Add a dependency-free, read-only PE32+ inspector with synthetic unit tests and GitHub Actions CI.
- [x] Build a native iPad Metal capability prototype (SwiftUI + MetalKit); simulator and unsigned device-target builds pass in CI.
- [x] Add an on-device, read-only PE32+ inspector that imports a user-selected executable, reports its headers/imported modules, and computes SHA-256 locally.
- [x] Add a bounded interpreter-only x86-64 instruction prototype with synthetic self-tests (initial subset only; not a general emulator).
- [ ] Prove a viable x86-64 execution strategy for real workloads under iPadOS.
- [ ] Research Xbox runtime, graphics, memory, storage and audio interfaces.
- [ ] Demonstrate any game execution on physical iPad hardware.

**No GTA VI gameplay is currently running on iPad.** An Xbox executable cannot simply be renamed, wrapped, or exported as an IPA. iPadOS has different executable-loading, code-signing, JIT, sandbox, and graphics constraints. The feasibility of local execution remains unproven.

## PE inspector

A standard-library-only, read-only PE32+ metadata inspector is available at [`tools/inspect_pe.py`](tools/inspect_pe.py). It reports architecture, sections, data directories, imported module names, file size, and SHA-256. It does not execute or modify the input. See [tools/README.md](tools/README.md). Synthetic unit tests run through the **PE inspector tests** GitHub Actions workflow.

## Native iPad probe and executable inspection

A SwiftUI/MetalKit iPad app lives in [`ios/VictoriaProbe`](ios/VictoriaProbe). It discovers the Metal device, reports supported GPU families and memory limits, compiles a small Metal shader at runtime, and draws a live full-screen triangle. It also lets the user select an authorized executable through the iPad document picker and inspect PE32+ headers, sections, imported module names, and SHA-256 locally. The selected file is not uploaded, launched, modified, or decrypted. The app does not load or execute Xbox code. An additional interpreter-only sandbox runs a few original synthetic x86-64 instruction sequences; it is not a PE loader or general-purpose emulator. See [the probe guide](ios/VictoriaProbe/README.md).

## Architecture and research notes

- [Scarlett executable assessment](docs/SCARLETT_EXECUTABLE_ASSESSMENT.md)
- [iPad compatibility architecture and milestones](docs/IPAD_COMPATIBILITY_ARCHITECTURE.md)

## Existing prototype

The earlier Godot/GDScript procedural city prototype remains in the repository as historical material. It is not the Xbox compatibility runtime and is not the basis for claims of GTA VI compatibility. It will be archived or removed only as a deliberate repository change.

## Development rules

- Use authorized, unencrypted inputs and public technical documentation.
- Do not implement DRM circumvention or redistribute proprietary game files.
- Start with synthetic test binaries and isolated compatibility tests.
- Label findings as verified, inferred, or unknown.
- Do not claim success until reproducible tests run on actual iPad hardware.

## License and trademarks

The project's original code and documentation are licensed under the terms in [LICENSE](LICENSE). All Grand Theft Auto and related trademarks and proprietary game content remain the property of their respective owners. This unofficial project is not endorsed by or associated with Rockstar Games or Take-Two Interactive.
