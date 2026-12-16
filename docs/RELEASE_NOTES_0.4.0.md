# GTA VI iPad Edition — Unofficial Project 0.4.0

**Release type:** Experimental engineering preview  
**Status:** Not playable. This release does not boot or run GTA VI.

This release packages the latest verified compatibility-research work and the native iPad diagnostic app. It is intended for developers and testers interested in the project's PE inspection, synthetic runtime tests, and early x86-64-to-ARM64 translation experiments.

## Highlights

- Added bounded AMD64 function extraction using the PE exception directory's `.pdata` / `RUNTIME_FUNCTION` table.
- Added a one-command PE-to-AOT pipeline that extracts a selected function by RVA, passes it through the experimental x86-64-to-AArch64 translator, and emits a source-offset mapping.
- Added validation for PE32+ AMD64 headers, exception-table bounds and record layout, sorted function starts, executable-section permissions, raw-file backing, and aligned `UNWIND_INFO` metadata.
- Added synthetic tests for successful extraction, invalid/out-of-range RVAs, non-executable regions, extraction limits, end-to-end extraction and translation, and source-offset mapping.
- Extended CI to run the new PE extraction and AOT pipeline tests.
- Rebuilt the SwiftUI/MetalKit iPad diagnostic app and generated simulator, unsigned device-app, and unsigned IPA artifacts.

## Verified build

The full iPad workflow completed successfully:

- [GitHub Actions run 49688556211](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49688556211)
- Commit: `092daeefa82b59fa0eb4b98577bf343bda82cc9e`
- PE inspector and AOT pipeline tests: passed
- iPad Simulator build: passed
- Unsigned physical-device target compile: passed
- Unsigned IPA packaging: passed

The workflow also uploaded these temporary artifacts:

- `victoria-probe-ios-unsigned-ipa`
- `victoria-probe-ios-device-unsigned`
- `victoria-probe-ios-simulator`

The unsigned IPA is **not ready for direct installation**. It must be signed with an appropriate Apple development/distribution identity and provisioning profile. Workflow artifacts are temporary and expire; they are not permanent release assets.

## Experimental PE-to-AOT pipeline

Example:

```bash
python tools/pe_aot_pipeline.py game_scarlett_master.exe \
  --function-rva 0x056A1EC8 \
  --output entry-function.arm64.bin
```

The current translator supports only a tiny straight-line instruction subset: `MOV EAX,imm32`, `ADD EAX,imm32`, `XOR EAX,EAX`, `NOP`, and terminal `RET`. Unsupported instructions are rejected. The generated ARM64 bytes are not executed by the app or by this pipeline.

## Important limitations

- No GTA VI game startup, boot screen, or gameplay has been demonstrated on iPad.
- The AOT translator is a narrow proof of concept, not a general x86-64 translator or emulator.
- The translator does not implement the general Win64 ABI, full register/flag semantics, exceptions, SIMD, indirect control flow, or Xbox APIs.
- The PE-to-AOT path has been tested with synthetic PE fixtures. The supplied executable still needs to be available locally for a real function-extraction attempt.
- Xbox memory, graphics, storage, input, audio, and other platform services remain incomplete.
- There is no D3D12.X-to-Metal translation layer.
- The project does not include or redistribute game binaries, source code, or proprietary assets.

## Testing

Run the local Python test suite:

```bash
python -m unittest discover -s tests -v
```

See [AOT translator spike](docs/AOT_TRANSLATOR_SPIKE.md), [iPadOS gameplay execution strategy](docs/IPADOS_GAMEPLAY_EXECUTION_STRATEGY.md), and the [project README](README.md) for the current engineering status and roadmap.

---

This is an unofficial, independent research project. It is not affiliated with, endorsed by, or sponsored by Rockstar Games or Take-Two Interactive. Grand Theft Auto and related marks and game content remain the property of their respective owners.
