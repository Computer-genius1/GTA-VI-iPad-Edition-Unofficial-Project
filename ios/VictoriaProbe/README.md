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

The probe includes a read-only PE32+ inspector. On iPad, choose **Select executable** and select your authorized `game_scarlett_master.exe` copy in Files. The app computes the SHA-256 and displays the PE machine/architecture, subsystem, section names, import-module names, imported function/ordinal symbols, corresponding IAT slot RVAs, and selected directory flags. The user can also share a JSON import inventory containing the file hash and symbol list (not the executable contents). It processes the file locally using the document picker's security-scoped access; it does not upload, launch natively, patch the source file, unpack, or decrypt it. The app also builds an ordered import-to-IAT binding plan for every imported symbol. Each entry retains its compatibility evidence status; there are currently no registered Windows/Xbox host API adapters.

The imported-symbol inventory reads PE32+ import lookup tables and shows up to 24 entries per module in the UI. The **Share API inventory (JSON)** action exports module names and imported symbols alongside the file hash and basic PE metadata; it does not include executable bytes. This is an initial API dependency inventory; it does not resolve functions or implement Xbox services. The app also includes an evidence-based compatibility ledger: imports remain unreviewed unless a corresponding tested adapter is explicitly registered. The JSON export includes each symbol's current status and evidence note; discovery alone never marks an API compatible. The read-only inspector caps selected files at 512 MiB, declared PE image size at 512 MiB, and imported symbols at 200,000 to bound resource use. It also reports the PE32+ image base, entry-point RVA, image/alignment sizes, section virtual/raw layouts and R/W/X flags, plus base-relocation blocks/types/sample target RVAs, with each non-ABSOLUTE relocation target checked against a mapped header or section range. Before translating RVAs, the inspector now validates PE section/file alignment, image/header sizing, section virtual and raw file bounds, overlapping section ranges, and that a non-zero entry point lies inside an executable section. Malformed layouts are rejected rather than passed to a future loader. This remains validation only: it does not allocate an image, copy sections into memory, resolve imports, apply relocations, or execute code.

The app currently targets iPadOS 17 or later. The repository's GitHub Actions workflow builds both the iOS Simulator app and an unsigned iOS device app bundle. A signing identity is still required to install it on a physical iPad.


## Experimental x86-64 instruction sandbox

The app now contains an interpreter-only CPU feasibility prototype in `App/X64Sandbox.swift`. It executes short, original synthetic byte sequences against an isolated 16-register state. The current subset includes 16/32/64-bit B8 immediate MOV, sign-extended C7 immediate MOV, 8/16/32/64-bit register and memory MOV, register and immediate 32/64-bit ADD/OR/AND/SUB/XOR/CMP plus 8/32/64-bit TEST/NOT/NEG, two-operand signed IMUL with register sources, and three-operand signed IMUL with register or bounded-memory sources, and register SHL/SHR/SAR, 32/64-bit INC/DEC and XCHG register/memory operations, short and near JMP/Jcc branches (including rel32 conditional branches) and selected SETcc byte/CMOVcc forms, PUSH/POP register and sign-extended immediate PUSH, NOP, relative CALL, and RET. It models carry, zero, sign, and signed-overflow flags for the implemented arithmetic operations. It enforces a 4 KiB program limit, a 256-instruction limit, and a 256-entry isolated stack. Carry, zero, sign, and overflow flags are modeled for the supported arithmetic subset; branch targets are bounds-checked. MOV supports the documented 8/16/32/64-bit transfers, while LEA computes effective addresses without dereferencing them; both use the explicitly supplied bounded synthetic region where memory is involved, including base-register and SIB base/index/scale addressing with signed 8-bit/32-bit displacements. C7 /0 immediate MOV supports 16/32-bit values and 64-bit sign-extension; MOVSXD sign-extends 32-bit register or memory values into 64-bit registers; 8/16-bit MOV supports register, immediate, and mapped-memory transfers (including 0x66 operand-size override for word transfers), including legacy high-byte register behavior; MOVZX/MOVSX load unsigned/signed byte and word values from supported register or mapped-memory sources. RIP-relative disp32 addressing is supported using a caller-specified synthetic code base address; all calculated addresses are still checked against the explicitly mapped memory region. Other unimplemented addressing forms remain rejected. Reads and writes are checked against the mapped region and its read-only/read-write mode. Immediate arithmetic supports register and mapped-memory Group-1 ADD/OR/AND/SUB/XOR/CMP operations at 32- and 64-bit widths. Two-operand IMUL supports register sources; three-operand immediate IMUL supports register or mapped-memory sources at 32- and 64-bit widths. Other IMUL encodings remain unsupported. Shift support is limited to register operands and the documented SHL/SHR/SAR forms; this remains a deliberately incomplete ISA subset.

The app runs built-in synthetic self-tests and displays their results. This is **not** a general x86-64 emulator: there is no PE loader, complete x86-64 ISA support, exceptions, system-call interface, threading, or Xbox API support. Relative CALL/RET now supports bounded nested function flow with a separate 64-entry return-address stack; this is not a Windows or Xbox ABI implementation. Group-5 `FF /2`, `FF /4`, and `FF /6` add indirect CALL, JMP, and PUSH using register or mapped-memory operands. Indirect control-flow targets must resolve inside the supplied synthetic program region; external function pointers and imports are rejected. The stack is interpreter-owned storage. The fixed-size virtual-memory region is synthetic and explicitly supplied to the interpreter. Only the documented MOV, arithmetic, IMUL-immediate, INC/DEC, and XCHG memory forms can access it; it is not a process address space or PE image mapper. The selected executable is never launched as native code. A small page of its machine-code bytes may be interpreted by the bounded sandbox described above; this does not provide a PE loader or full process execution. It uses no JIT, writable-executable memory, or dynamically generated native code. Passing these tests demonstrates only that this small interpreter subset behaves as expected in the app build; physical iPad execution and performance remain unverified.


The interpreter also supports a limited set of 32-bit and 64-bit arithmetic/logical operations directly on mapped memory (`ADD`, `OR`, `AND`, `SUB`, `XOR`, `CMP`, `TEST`, Group-1 immediate operations, byte and 32/64-bit `TEST`/`NOT`/`NEG`, 8/32/64-bit `INC`/`DEC`, and selected `XCHG`/three-operand `IMUL` forms). Memory writeback is bounds-checked; compare/test forms update modeled flags without writing data. Sixteen-bit arithmetic memory operands and all unlisted opcodes remain unsupported.


The inspector's JSON manifest is schema version 9 and includes a metadata-only sparse image mapping plan: headers and sections are represented as separate segments with file-backed bytes, zero-fill, alignment padding, and permissions. This plan does not allocate image memory or apply relocations. A bounded read-only sparse image view can read a requested RVA range directly from the selected file and synthesize zero-fill bytes on demand (maximum 1 MiB per read). A four-page-bounded executable-page cache now fetches code only from sections marked executable. The app displays a 16-byte entry-point byte preview and provides a separate bounded interpreter probe: it fetches the 4 KiB page containing the entry point, begins interpretation at the correct offset, and enforces a 256-instruction limit. This is PE-backed instruction interpretation, not native execution or a complete image mapping. The interpreter still lacks a Windows/Xbox ABI, full process memory, import dispatch, and most of the x86-64 ISA; unsupported operations and external control-flow targets are rejected. No game startup or gameplay has been demonstrated. See [the supplied executable assessment](../../docs/SUPPLIED_SCARLETT_EXECUTABLE_ASSESSMENT.md) for the static findings from the attached file.


A transactional synthetic PE32+ relocation helper now applies only DIR64 fixups to test images up to 16 MiB. It validates all blocks, targets, supported types, and arithmetic before changing any bytes. This is not wired to the selected executable and does not apply relocations to the supplied file.


A bounded PE patch overlay now stores byte changes separately from the source file. Runtime writes must respect section write permissions; a separate loader-only mode can patch non-header sections such as read-only relocation targets. The overlay has a configurable byte cap, and tests verify denied writes are transactional and the original file remains unchanged. It is currently a synthetic/test foundation, not a live process image or executable loader.


The inspector also inventories all non-empty standard PE data directories (including export, import, exception, security, relocation, debug, TLS, load configuration, IAT, delay import and CLR slots where present). The security directory is labeled as a file offset rather than an RVA. The inspector additionally validates AMD64 runtime-function ranges and unique UNWIND_INFO headers/code-slot bounds, and reports unwind versions, flags, handler/chained-record counts and unknown opcodes. It validates the TLS directory, template range, writable index location, and callback array targets; it reports TLS template size, zero-fill size and callback count. It does not implement stack unwinding or execute TLS callbacks. Load-config structures and delay-load imports remain unparsed.


The inspector also exports the PE `DllCharacteristics` word and decodes common loader/security flags such as high-entropy VA, dynamic base, NX compatibility and Guard CF. These flags are metadata; they do not imply the corresponding loader protections or platform services are implemented.
