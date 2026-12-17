# Victoria Metal Probe

A small native iPadOS app that verifies the first platform layer of the project: SwiftUI hosting, Metal device discovery, runtime shader compilation, and a live Metal render pass.

## Open in Xcode

Open `VictoriaProbe.xcodeproj` in Xcode and select the `VictoriaProbe` scheme. Choose an iPad simulator or a connected iPad, then build and run.

The app targets iPadOS 17.0 or later. The Metal 4 diagnostic is checked only when running on iPadOS 26 or later; older devices report it as unavailable rather than assuming support.

## What it tests

- Finds the default `MTLDevice`.
- Reports the GPU name, Metal 3/4 family support, Apple GPU family 9 support, maximum buffer length, and recommended working-set size.
- Compiles a tiny Metal shader at runtime.
- Creates a render pipeline and draws a full-screen triangle through `MTKView`.
- Uses no external assets, game code, or proprietary runtime components.

## What it does not test

This is not an Xbox executable loader, x86-64 emulator, Xbox API implementation, D3D12-to-Metal translator, or game port. A successful render only validates that the native iPad graphics foundation works.

## Build in CI

The `iPad Metal probe build` GitHub Actions workflow builds the app for the generic iOS Simulator destination without code signing. A simulator build does not produce an installable device IPA and does not replace testing on physical iPad hardware.


## Local Scarlett executable inspection

The app accepts an authorized `game_scarlett_master.exe` through the iPad Files picker. It reads the selected file locally, computes SHA-256, and reports PE32+ headers, sections, imports/IAT slots, relocations, exception/unwind metadata, TLS and load-configuration metadata. JSON export contains metadata and import names only; executable bytes are never uploaded. The source file is not modified, launched as native code, unpacked, or decrypted.

## Experimental guest runtime

The current prototype is a bounded interpreter and partial guest image loader—not a full Windows or Xbox runtime.

- A sparse guest address space maps file-backed PE sections and zero-fill without allocating the entire declared image.
- A separate 4 KiB-page overlay applies validated DIR64 relocations and guest IAT patches without changing the source executable.
- The entry-point probe can fetch up to a 16 MiB executable window (4,096 pages), clipped to the containing executable section. The interpreter begins at the correct entry-point offset and has a 256-instruction budget. Relative control flow may cross page boundaries inside the window, and direct/indirect guest CALLs can fetch a separate bounded window for executable targets outside the current one.
- The guest process model includes a 64 KiB stack, TLS template and zero-fill, a TLS index and vector, rebased callback addresses, minimal TEB/PEB memory, GS-relative addressing, and bounded command-line/argv storage.
- The guest import dispatcher has regression coverage across Windows bootstrap, CRT, synchronization/library-loader, app-notification, and XMem memory APIs across Windows bootstrap, CRT, synchronization/library-loader, app-notification, and XMem services. `XMemAlloc` returns bounded guest-heap addresses backed by guest-only memory regions; allocations are limited to 1 MiB each and 64 MiB total. `XMemFree` releases only an exact guest allocation when its attributes match. Both accept only the observed size/attribute shapes and do not emulate Xbox physical memory. `XMemVirtualAlloc` remains unimplemented. The supplied executable has 39 exact import resolver matches and 548 imported symbols without an exact resolver match.
- `_initterm` and `_initterm_e` invoke guest initializer functions recursively from the bounded code window. The initializer table is capped at 4,096 entries, aggregate initializer execution at 65,536 instructions, and nested depth at eight. Out-of-window targets and unsupported imports fail closed.

The interpreter supports only a subset of x86-64 instructions, including startup-oriented CPUID, BT, SBB, and RDTSC operations. A bounded TLS callback runner now executes callbacks before the entry point using on-demand code windows. The synthetic callback test passes; the supplied executable's two callbacks have not yet been run through the probe. Exception/unwind execution, full Windows x64 ABI behavior, most Windows imports, Xbox services, and D3D12-to-Metal translation are not implemented.

Synthetic CI tests cover the PE loader foundation, relocated entry-point fetch, IAT installation and guest CALL dispatch, nested CRT initializer behavior, guest TLS setup, TEB/PEB and GS access, command-line/argv storage, and cross-page control flow. These tests do not establish that the supplied game executable starts. The Swift probe has not yet been demonstrated booting the actual game, and there is no playable build.

The app targets iPadOS 17.0 or later. The latest complete GitHub Actions run passed interpreter/PE tests, the Simulator build, and the unsigned device-target compile, and uploaded both artifacts ([workflow run](https://github.com/Computer-genius1/GTA-VI-iPad-Edition-Unofficial-Project/actions/runs/49056870807)). A signing identity and physical-device testing are still required for installation on an iPad.
