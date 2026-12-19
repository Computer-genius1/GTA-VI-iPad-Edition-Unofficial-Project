import Foundation

enum PEInspectorTests {
    static func runAll() throws {
        let callbackFailure = PEEntryPointExecutionProbeError.tlsCallbackFailed(
            index: 1, address: 0x1455E2EBC, reason: "Unsupported x86-64 instruction: 0x0F at byte 12"
        )
        require(callbackFailure.localizedDescription.contains("TLS callback 2") &&
                callbackFailure.localizedDescription.contains("1455E2EBC") &&
                callbackFailure.localizedDescription.contains("0x0F at byte 12"),
                "TLS callback failures did not preserve the callback index, guest address and underlying instruction error")
        let importFailure = PEEntryPointExecutionProbeError.importBindingFailed("Malformed IAT slot")
        require(importFailure.localizedDescription.contains("import-binding stage") &&
                importFailure.localizedDescription.contains("Malformed IAT slot"),
                "Import-binding failures did not identify their startup stage")
        let entryFailure = PEEntryPointExecutionProbeError.entryPointFailed("Unsupported x86-64 instruction: 0xC4")
        require(entryFailure.localizedDescription.contains("PE entry-point execution stopped") &&
                entryFailure.localizedDescription.contains("0xC4"),
                "PE entry-point failures did not identify the failing startup stage")
        var bytes = Array(repeating: UInt8.zero, count: 0x600)
        func put16(_ value: UInt16, at offset: Int) {
            bytes[offset] = UInt8(truncatingIfNeeded: value)
            bytes[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
        }
        func put32(_ value: UInt32, at offset: Int) {
            for index in 0..<4 {
                bytes[offset + index] = UInt8(truncatingIfNeeded: value >> (index * 8))
            }
        }
        func put64(_ value: UInt64, at offset: Int) {
            for index in 0..<8 {
                bytes[offset + index] = UInt8(truncatingIfNeeded: value >> (index * 8))
            }
        }

        // DOS + PE32+ headers.
        bytes[0] = 0x4D
        bytes[1] = 0x5A
        put32(0x80, at: 0x3C)
        bytes[0x80] = 0x50
        bytes[0x81] = 0x45
        put16(0x8664, at: 0x84)
        put16(1, at: 0x86)
        put16(240, at: 0x94)

        let optional = 0x98
        put16(0x20B, at: optional)
        put32(0x1010, at: optional + 16)
        put64(0x140000000, at: optional + 24)
        put32(0x1000, at: optional + 32)
        put32(0x200, at: optional + 36)
        put32(0x2000, at: optional + 56)
        put32(0x200, at: optional + 60) // SizeOfHeaders
        put16(3, at: optional + 68) // Windows console
        put16(0x8160, at: optional + 70) // High entropy VA, dynamic base, NX, terminal server.
        put32(16, at: optional + 108) // NumberOfRvaAndSizes
        put32(0x1000, at: optional + 112 + 5 * 8)
        put32(12, at: optional + 112 + 5 * 8 + 4)

        // One .reloc section at RVA 0x1000 / raw offset 0x200.
        let section = optional + 240
        for (index, byte) in Array(".reloc".utf8).enumerated() {
            bytes[section + index] = byte
        }
        put32(0x280, at: section + 8)
        put32(0x1000, at: section + 12)
        put32(0x400, at: section + 16)
        put32(0x200, at: section + 20)
        put32(0xE0000020, at: section + 36)

        // One relocation block: DIR64 at RVA 0x10F0 plus ABSOLUTE padding.
        put32(0x1000, at: 0x200)
        put32(12, at: 0x204)
        put16(0xA0F0, at: 0x208)
        put16(0x0000, at: 0x20A)

        // Synthetic entry-point code calls GetSystemTimeAsFileTime through its patched IAT,
        // then reads the written FILETIME back from guest image memory.
        bytes.replaceSubrange(0x210..<0x225, with: [
            0x48, 0x8D, 0x0D, 0xD9, 0, 0, 0,       // LEA RCX, [RIP + 0xD9] -> RVA 0x10F0
            0xFF, 0x15, 0xA3, 0, 0, 0,             // CALL QWORD PTR [RIP + 0xA3] -> IAT RVA 0x10C0
            0x48, 0x8B, 0x05, 0xCC, 0, 0, 0,       // MOV RAX, [RIP + 0xCC] -> RVA 0x10F0
            0xC3
        ])
        put64(0x1122334455667788, at: 0x2F0) // IAT adapter overwrites this guest output slot.

        // Import directory with one named function and one ordinal import.
        put32(0x1040, at: optional + 120)
        put32(40, at: optional + 124)
        put32(0x10A0, at: 0x240) // OriginalFirstThunk
        put32(0, at: 0x244) // TimeDateStamp
        put32(0, at: 0x248) // ForwarderChain
        put32(0x1200, at: 0x24C) // Name RVA
        put32(0x10C0, at: 0x250) // FirstThunk
        (Array("api-ms-win-core-sysinfo-l1-1-0.dll".utf8) + [0]).enumerated().forEach {
            bytes[0x400 + $0.offset] = $0.element
        }
        put64(0x1230, at: 0x2A0) // Import-by-name record RVA.
        put64(0x8000_0000_0000_0007, at: 0x2A8) // Retain one unresolved ordinal import.
        put64(0, at: 0x2B0)
        put16(0, at: 0x430) // Hint
        (Array("GetSystemTimeAsFileTime".utf8) + [0]).enumerated().forEach {
            bytes[0x432 + $0.offset] = $0.element
        }

        // Three AMD64 runtime-function entries exercise plain, handler, and chained unwind records.
        put32(0x11A0, at: optional + 112 + 3 * 8)
        put32(36, at: optional + 112 + 3 * 8 + 4)
        put32(0x1010, at: 0x3A0)
        put32(0x1020, at: 0x3A4)
        put32(0x11C8, at: 0x3A8)
        put32(0x1020, at: 0x3AC)
        put32(0x1030, at: 0x3B0)
        put32(0x11D0, at: 0x3B4)
        put32(0x1030, at: 0x3B8)
        put32(0x1040, at: 0x3BC)
        put32(0x11D8, at: 0x3C0)
        bytes[0x3C8] = 1 // UNWIND_INFO v1, no flags.
        bytes[0x3D0] = 0x09 // UNWIND_INFO v1 with EHANDLER.
        put32(0x1010, at: 0x3D4) // Handler RVA.
        bytes[0x3D8] = 0x21 // UNWIND_INFO v1 with CHAININFO.
        put32(0x1010, at: 0x3DC) // Chained RUNTIME_FUNCTION.
        put32(0x1020, at: 0x3E0)
        put32(0x11C8, at: 0x3E4)

        // TLS directory with a four-byte template and one executable callback.
        put32(0x1140, at: optional + 112 + 9 * 8)
        put32(40, at: optional + 112 + 9 * 8 + 4)
        put64(0x140001180, at: 0x340)
        put64(0x140001184, at: 0x348)
        put64(0x140001250, at: 0x350) // Index lives in the section zero-fill tail.
        put64(0x140001170, at: 0x358)
        put32(8, at: 0x360)
        put32(0, at: 0x364)
        put64(0x140001030, at: 0x370)
        put64(0, at: 0x378)
        put32(0x12345678, at: 0x380)
        // TLS callback at RVA 0x1030 writes a marker into the writable zero-fill tail.
        bytes.replaceSubrange(0x230..<0x23E, with: [
            0x48,0xB8,0x80,0x03,0x00,0x10,0xFE,0x7F,0x00,0x00,
            0xC6,0x00,0x01,0xC3
        ])

        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathExtension("exe")
        defer { try? FileManager.default.removeItem(at: url) }
        try Data(bytes).write(to: url)

        let report = try PEInspector.inspect(url: url)

        // X64ProcessMemory must route guest-heap allocations through its own address space.
        var processMemory = try X64ProcessMemory(url: url, report: report)
        let initialGuestUsage = processMemory.guestWorkingSetUsedBytes
        require(initialGuestUsage >= UInt64(report.sizeOfImage),
                "Guest working-set accounting omitted the mapped executable image")
        let processHeapPointer = try processMemory.allocateGuestMemory(size: 0x180, alignment: 64, attributes: 0x1234)
        require(processMemory.guestWorkingSetUsedBytes == initialGuestUsage + 0x180,
                "Guest working-set accounting did not include a new heap allocation")
        require(processHeapPointer != nil && (processHeapPointer! & 0x3F) == 0,
                "PE process memory did not return an aligned guest-heap allocation")
        try processMemory.writeUInt64(0xA1B2C3D4E5F60718, at: processHeapPointer!)
        let processHeapRoundTrip = try processMemory.readUInt64(at: processHeapPointer!)
        require(processHeapRoundTrip == 0xA1B2C3D4E5F60718,
                "PE process memory did not retain guest-heap data")
        let processHeapReleased = try processMemory.freeGuestMemory(address: processHeapPointer!, attributes: 0x1234)
        require(processHeapReleased,
                "PE process memory did not release the exact guest-heap allocation")
        require(processMemory.guestWorkingSetUsedBytes == initialGuestUsage,
                "Guest working-set accounting did not decrease after freeing a heap allocation")
        do {
            _ = try processMemory.readUInt64(at: processHeapPointer!)
            fatalError("Freed guest-heap memory remained readable")
        } catch {
            // Expected: the released address is no longer mapped.
        }

        require(report.importLibraries.count == 1 &&
                report.importLibraries[0].module == "api-ms-win-core-sysinfo-l1-1-0.dll" &&
                report.importLibraries[0].symbols.first == "GetSystemTimeAsFileTime",
                "Synthetic PE import parser did not recover the bootstrap module and function")

        let serviceCoverage = PEGuestPlatformModuleCatalog.assessments(for: [
            PEImportLibrary(module: "d3d12_xs.dll", symbols: ["D3D12CreateDevice"], iatSlotRVAs: [0x10C0]),
            PEImportLibrary(module: "xapu.dll", symbols: ["XAudioCreateVoice"], iatSlotRVAs: [0x10C8]),
            PEImportLibrary(
                module: "api-ms-win-core-sysinfo-l1-1-0.dll",
                symbols: ["GetSystemTimeAsFileTime"],
                iatSlotRVAs: [0x10D0]
            )
        ])
        let graphicsCoverage = serviceCoverage.first { $0.module == "d3d12_xs.dll" }
        let audioCoverage = serviceCoverage.first { $0.module == "xapu.dll" }
        let windowsCoverage = serviceCoverage.first { $0.module == "api-ms-win-core-sysinfo-l1-1-0.dll" }
        require(graphicsCoverage?.category == .graphics &&
                graphicsCoverage?.coverage == .unimplemented &&
                audioCoverage?.category == .audio &&
                audioCoverage?.coverage == .unimplemented,
                "Xbox graphics/audio modules were not correctly identified as unimplemented")
        require(windowsCoverage?.category == .windowsRuntime &&
                windowsCoverage?.coverage == .partial &&
                windowsCoverage?.supportedSymbolCount == 1,
                "Platform catalog did not identify the exact Windows bootstrap stub as partial coverage")
        let serviceSummaries = PEGuestPlatformModuleCatalog.summaries(for: [
            PEImportLibrary(module: "d3d12_xs.dll", symbols: ["D3D12CreateDevice"], iatSlotRVAs: [0x10C0]),
            PEImportLibrary(module: "xapu.dll", symbols: ["XAudioCreateVoice"], iatSlotRVAs: [0x10C8]),
            PEImportLibrary(
                module: "api-ms-win-core-sysinfo-l1-1-0.dll",
                symbols: ["GetSystemTimeAsFileTime"],
                iatSlotRVAs: [0x10D0]
            )
        ])
        require(serviceSummaries.count == 3 &&
                serviceSummaries.first(where: { $0.category == .graphics })?.partiallyCoveredModuleCount == 0,
                "Platform category summaries did not preserve unimplemented Xbox service counts")
        var parsedImportImage = PEGuestAddressSpace(url: url, report: report)
        var parsedImportDispatcher = X64GuestImportDispatcher()
        let parsedImportBinding = try PEGuestImportBinder.bind(
            report: report, image: &parsedImportImage, dispatcher: &parsedImportDispatcher
        )
        require(parsedImportBinding.boundCount == 1 &&
                parsedImportBinding.unresolvedCount == 1 &&
                parsedImportBinding.missingIATSlotCount == 0,
                "Parsed PE imports did not bind the known API while preserving the unknown ordinal")
        let parsedIATValue = try parsedImportImage.readUInt64(at: report.imageBase + 0x10C0)
        require(parsedIATValue == X64GuestImportStub.getSystemTimeAsFileTime.guestAddress,
                "Parsed PE IAT did not receive the deterministic guest bootstrap thunk")
        let entryCodeWindow = try PEExecutableCodeWindow.make(report: report)
        require(entryCodeWindow.startRVA == 0x1000 && entryCodeWindow.byteCount == 0x1000 &&
                entryCodeWindow.entryOffset == 0x10 && entryCodeWindow.cachedPageCount == 1,
                "PE entry-point code-window planner did not respect executable-section bounds")

        // A larger virtual executable section should produce a centered, 64 KiB window
        // spanning sixteen 4 KiB pages while preserving the original entry-point offset.
        var largeWindowBytes = bytes
        func setLargeWindow32(_ value: UInt32, at offset: Int) {
            for index in 0..<4 {
                largeWindowBytes[offset + index] = UInt8(truncatingIfNeeded: value >> (index * 8))
            }
        }
        setLargeWindow32(0x1200000, at: section + 8)
        setLargeWindow32(0x1201000, at: optional + 56)
        let largeWindowURL = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathExtension("exe")
        defer { try? FileManager.default.removeItem(at: largeWindowURL) }
        try Data(largeWindowBytes).write(to: largeWindowURL)
        let largeWindowReport = try PEInspector.inspect(url: largeWindowURL)
        let largeCodeWindow = try PEExecutableCodeWindow.make(report: largeWindowReport)
        require(largeCodeWindow.byteCount == 16_777_216 &&
                largeCodeWindow.cachedPageCount == 4_096 &&
                largeCodeWindow.entryOffset == 0x10,
                "PE entry-point code-window planner did not enforce the bounded 16 MiB / 4,096-page cap")
        var largeExecutableCache = PEImagePageCache(
            base: PEImageReadOnlyView(url: largeWindowURL, report: largeWindowReport),
            maximumCachedPages: largeCodeWindow.cachedPageCount
        )
        let largeExecutableWindow = try largeExecutableCache.readExecutable(
            rva: largeCodeWindow.startRVA,
            count: largeCodeWindow.byteCount
        )
        require(largeExecutableWindow.count == 16_777_216 &&
                largeExecutableCache.cachedPageCount == 4_096,
                "Executable page cache did not fetch and retain the bounded 16 MiB code window")

        let bootstrapLibraries = [
            PEImportLibrary(module: "api-ms-win-core-sysinfo-l1-1-0.dll",
                            symbols: ["GetSystemTimeAsFileTime"], iatSlotRVAs: [0x10C0]),
            PEImportLibrary(module: "api-ms-win-core-processthreads-l1-1-0.dll",
                            symbols: ["GetCurrentThreadId", "GetCurrentProcessId"], iatSlotRVAs: [0x10C8, 0x10D0]),
            PEImportLibrary(module: "api-ms-win-core-profile-l1-1-0.dll",
                            symbols: ["QueryPerformanceCounter"], iatSlotRVAs: [0x10D8]),
            PEImportLibrary(module: "api-ms-win-core-interlocked-l1-1-0.dll",
                            symbols: ["InitializeSListHead"], iatSlotRVAs: [0x10E0]),
            PEImportLibrary(module: "api-ms-win-crt-runtime-l1-1-0.dll",
                            symbols: ["_initterm", "_initterm_e"], iatSlotRVAs: [0x10E8, 0x10F0]),
            PEImportLibrary(module: "api-ms-win-crt-runtime-l1-1-0.dll",
                            symbols: ["_register_thread_local_exe_atexit_callback", "_get_narrow_winmain_command_line"],
                            iatSlotRVAs: [0x1110, 0x1118]),
            PEImportLibrary(module: "api-ms-win-crt-runtime-l1-1-0.dll",
                            symbols: ["__p___argv", "__p___argc"], iatSlotRVAs: [0x1120, 0x1128]),
            PEImportLibrary(module: "api-ms-win-crt-runtime-l1-1-0.dll",
                            symbols: ["_set_app_type", "_configure_narrow_argv", "_initialize_narrow_environment",
                                      "_initialize_onexit_table", "_register_onexit_function", "_crt_atexit",
                                      "_errno", "_get_errno", "_set_errno"],
                            iatSlotRVAs: [0x1800,0x1808,0x1810,0x1818,0x1820,0x1828,0x1830,0x1838,0x1840]),
            PEImportLibrary(module: "api-ms-win-crt-stdio-l1-1-0.dll",
                            symbols: ["_set_fmode", "__p__commode"], iatSlotRVAs: [0x1848,0x1850]),
            PEImportLibrary(module: "api-ms-win-crt-math-l1-1-0.dll",
                            symbols: ["__setusermatherr"], iatSlotRVAs: [0x1858]),
            PEImportLibrary(module: "api-ms-win-crt-locale-l1-1-0.dll",
                            symbols: ["_configthreadlocale"], iatSlotRVAs: [0x1860]),
            PEImportLibrary(module: "api-ms-win-core-synch-l1-1-0.dll",
                            symbols: ["InitializeCriticalSectionAndSpinCount", "CreateEventW"],
                            iatSlotRVAs: [0x1868, 0x1870]),
            PEImportLibrary(module: "api-ms-win-core-libraryloader-l1-2-0.dll",
                            symbols: ["GetModuleHandleW", "GetProcAddress"],
                            iatSlotRVAs: [0x1878, 0x1880]),
            PEImportLibrary(module: "xmem.dll",
                            symbols: ["XMemTransferMemory", "XMemGetWorkingSetStatistics", "XMemIsToolsMemAvailable"],
                            iatSlotRVAs: [0x1888, 0x1890, 0x1898]),
            PEImportLibrary(module: "unknown.dll", symbols: ["UnknownBootstrap"], iatSlotRVAs: [0x18A0])
        ]
        var importBindingImage = PEGuestAddressSpace(url: url, report: report, maximumCachedPages: 2)
        var importDispatcher = X64GuestImportDispatcher()
        let importBinding = try PEGuestImportBinder.bind(
            libraries: bootstrapLibraries,
            image: &importBindingImage,
            dispatcher: &importDispatcher
        )
        require(PEImportBindingPlan(libraries: bootstrapLibraries).resolvableStubCount == 31 &&
                PEImportBindingPlan(libraries: bootstrapLibraries).unresolvedResolverCount == 1,
                "Import plan did not distinguish exact resolver matches from unmatched imports")
        require(importBinding.boundCount == 31 && importBinding.unresolvedCount == 1 &&
                importBinding.missingIATSlotCount == 0,
                "Guest import binder did not bind all thirty-one tested bootstrap/CRT/synchronization/XMem adapters")
        let boundIATBytes = try importBindingImage.read(at: report.imageBase + 0x10D8, count: 8)
        let boundIATAddress = boundIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(boundIATAddress == X64GuestImportStub.queryPerformanceCounter.guestAddress,
                "Guest import binder did not write the registered stub address to the IAT")
        let slistIATBytes = try importBindingImage.read(at: report.imageBase + 0x10E0, count: 8)
        let slistIATAddress = slistIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(slistIATAddress == X64GuestImportStub.initializeSListHead.guestAddress,
                "Guest import binder did not install InitializeSListHead in the IAT")
        let xmemIATBytes = try importBindingImage.read(at: report.imageBase + 0x1888, count: 8)
        let xmemIATAddress = xmemIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(xmemIATAddress == X64GuestImportStub.xmemTransferMemory.guestAddress,
                "Guest import binder did not install XMemTransferMemory in the IAT")
        let workingSetIATBytes = try importBindingImage.read(at: report.imageBase + 0x1890, count: 8)
        let workingSetIATAddress = workingSetIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(workingSetIATAddress == X64GuestImportStub.xmemGetWorkingSetStatistics.guestAddress,
                "Guest import binder did not install XMemGetWorkingSetStatistics in the IAT")
        let toolsAvailableIATBytes = try importBindingImage.read(at: report.imageBase + 0x1898, count: 8)
        let toolsAvailableIATAddress = toolsAvailableIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(toolsAvailableIATAddress == X64GuestImportStub.xmemIsToolsMemAvailable.guestAddress,
                "Guest import binder did not install XMemIsToolsMemAvailable in the IAT")
        let initterEIATBytes = try importBindingImage.read(at: report.imageBase + 0x10F0, count: 8)
        let initterEIATAddress = initterEIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(initterEIATAddress == X64GuestImportStub.inittermE.guestAddress,
                "Guest import binder did not install the _initterm_e stub in the IAT")
        let commandLineIATBytes = try importBindingImage.read(at: report.imageBase + 0x1118, count: 8)
        let commandLineIATAddress = commandLineIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(commandLineIATAddress == X64GuestImportStub.getNarrowWinMainCommandLine.guestAddress,
                "Guest import binder did not install the command-line stub in the IAT")
        let argvIATBytes = try importBindingImage.read(at: report.imageBase + 0x1120, count: 8)
        let argvIATAddress = argvIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(argvIATAddress == X64GuestImportStub.getPArgv.guestAddress,
                "Guest import binder did not install the __p___argv stub in the IAT")
        let appTypeIATBytes = try importBindingImage.read(at: report.imageBase + 0x1800, count: 8)
        let appTypeIATAddress = appTypeIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(appTypeIATAddress == X64GuestImportStub.setAppType.guestAddress,
                "Guest import binder did not install the _set_app_type stub in the IAT")
        let localeIATBytes = try importBindingImage.read(at: report.imageBase + 0x1860, count: 8)
        let localeIATAddress = localeIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(localeIATAddress == X64GuestImportStub.configThreadLocale.guestAddress,
                "Guest import binder did not install the _configthreadlocale stub in the IAT")
        let syncIATBytes = try importBindingImage.read(at: report.imageBase + 0x1870, count: 8)
        let syncIATAddress = syncIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(syncIATAddress == X64GuestImportStub.createEventW.guestAddress,
                "Guest import binder did not install the CreateEventW stub in the IAT")
        let moduleHandleIATBytes = try importBindingImage.read(at: report.imageBase + 0x1878, count: 8)
        let moduleHandleIATAddress = moduleHandleIATBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(moduleHandleIATAddress == X64GuestImportStub.getModuleHandleW.guestAddress,
                "Guest import binder did not install the GetModuleHandleW stub in the IAT")

        // CALL [RIP+disp32] resolves the patched IAT entry and dispatches the guest API.
        let qpcTarget = report.imageBase + 0x10F8
        let qpcCallProgram: [UInt8] = [
            0x48,0xB9,
            UInt8(truncatingIfNeeded: qpcTarget),
            UInt8(truncatingIfNeeded: qpcTarget >> 8),
            UInt8(truncatingIfNeeded: qpcTarget >> 16),
            UInt8(truncatingIfNeeded: qpcTarget >> 24),
            UInt8(truncatingIfNeeded: qpcTarget >> 32),
            UInt8(truncatingIfNeeded: qpcTarget >> 40),
            UInt8(truncatingIfNeeded: qpcTarget >> 48),
            UInt8(truncatingIfNeeded: qpcTarget >> 56),
            0xFF,0x15,0xC8,0,0,0,0xC3
        ]
        let qpcResult = try X64Sandbox.execute(
            qpcCallProgram,
            memory: importBindingImage,
            programBaseAddress: report.imageBase + 0x1000,
            importDispatcher: importDispatcher
        )
        let qpcValue = try qpcResult.memory?.readUInt64(at: qpcTarget)
        require(qpcResult[.rax] == 1 && (qpcValue ?? 0) > 0,
                "IAT-dispatched QueryPerformanceCounter did not write guest memory and return TRUE")

        func callStubProgram(_ target: UInt64, rcx: UInt64? = nil) -> [UInt8] {
            var program: [UInt8] = []
            func appendImmediate(_ value: UInt64, to bytes: inout [UInt8]) {
                bytes += (0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
            }
            if let rcx {
                program += [0x48, 0xB9] // MOV RCX, imm64
                appendImmediate(rcx, to: &program)
            }
            program += [0x48, 0xB8] // MOV RAX, imm64
            appendImmediate(target, to: &program)
            program += [0xFF, 0xD0, 0xC3] // CALL RAX; RET
            return program
        }

        let bootstrapEnvironment = PEGuestBootstrapEnvironment.testEnvironment
        var importTestMemory: any X64MemoryAccess = try X64VirtualMemory(
            baseAddress: 0x7000, size: 256, access: .readWrite
        )
        let fileTimeCall = try X64Sandbox.execute(
            callStubProgram(X64GuestImportStub.getSystemTimeAsFileTime.guestAddress, rcx: 0x7010),
            memory: importTestMemory,
            importDispatcher: importDispatcher
        )
        require(fileTimeCall.stoppedByReturn && fileTimeCall[.rax] == 0,
                "Guest CALL did not dispatch GetSystemTimeAsFileTime")
        let returnedFileTime = try fileTimeCall.memory?.readUInt64(at: 0x7010)
        require(returnedFileTime == bootstrapEnvironment.fileTime,
                "GetSystemTimeAsFileTime guest CALL wrote the wrong FILETIME")

        let threadCall = try X64Sandbox.execute(
            callStubProgram(X64GuestImportStub.getCurrentThreadId.guestAddress),
            memory: importTestMemory, importDispatcher: importDispatcher
        )
        require(threadCall.stoppedByReturn && threadCall[.rax] == UInt64(bootstrapEnvironment.threadID),
                "Guest CALL did not return the configured thread ID")

        let processCall = try X64Sandbox.execute(
            callStubProgram(X64GuestImportStub.getCurrentProcessId.guestAddress),
            memory: importTestMemory, importDispatcher: importDispatcher
        )
        require(processCall.stoppedByReturn && processCall[.rax] == UInt64(bootstrapEnvironment.processID),
                "Guest CALL did not return the configured process ID")

        let counterCall = try X64Sandbox.execute(
            callStubProgram(X64GuestImportStub.queryPerformanceCounter.guestAddress, rcx: 0x7018),
            memory: importTestMemory, importDispatcher: importDispatcher
        )
        require(counterCall.stoppedByReturn && counterCall[.rax] == 1,
                "Guest CALL did not dispatch QueryPerformanceCounter")
        let returnedCounter = try counterCall.memory?.readUInt64(at: 0x7018)
        require(returnedCounter == bootstrapEnvironment.performanceCounter,
                "QueryPerformanceCounter guest CALL wrote the wrong counter value")

        var unresolvedImage = PEGuestAddressSpace(url: url, report: report)
        var unresolvedDispatcher = X64GuestImportDispatcher()
        let unresolvedInstall = try PEGuestImportBinder.bind(
            libraries: [PEImportLibrary(module: "unknown.dll", symbols: ["CreateFileW"],
                                        iatSlotRVAs: [0x10C0])],
            image: &unresolvedImage,
            dispatcher: &unresolvedDispatcher
        )
        require(unresolvedInstall.boundCount == 0 && unresolvedInstall.unresolvedCount == 1,
                "Unknown guest imports must remain unresolved rather than receive guessed stubs")

        // Duplicate IAT locations are rejected before any import thunk is written.
        var duplicateIATImage = PEGuestAddressSpace(url: url, report: report)
        var duplicateIATDispatcher = X64GuestImportDispatcher()
        do {
            _ = try PEGuestImportBinder.bind(
                libraries: [
                    PEImportLibrary(module: "api-ms-win-core-sysinfo-l1-1-0.dll",
                                    symbols: ["GetSystemTimeAsFileTime"], iatSlotRVAs: [0x10C0]),
                    PEImportLibrary(module: "unknown.dll", symbols: ["UnknownExport"],
                                    iatSlotRVAs: [0x10C0])
                ],
                image: &duplicateIATImage,
                dispatcher: &duplicateIATDispatcher
            )
            fatalError("Guest import binder accepted duplicate IAT slot ownership")
        } catch PEGuestImportBindingError.duplicateIATSlot(let rva) {
            require(rva == 0x10C0, "Duplicate IAT diagnostic reported the wrong RVA")
        } catch {
            fatalError("Duplicate IAT validation returned an unexpected error: \(error)")
        }

        let interpretedEntryPoint = try PEEntryPointExecutionProbe.run(url: url, report: report)
        require(interpretedEntryPoint.stoppedByReturn &&
                interpretedEntryPoint[.rax] == PEGuestBootstrapEnvironment.testEnvironment.fileTime,
                "Synthetic PE entry point did not call its patched GetSystemTimeAsFileTime IAT thunk")

        // MOV [RIP+disp32], RAX writes through the same guest-memory bridge.
        let storeValue: UInt64 = 0x8877665544332211
        let storeProgram: [UInt8] = [
            0x48,0xB8,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
            0x48,0x89,0x05,0xDF,0,0,0,0xC3
        ]
        let storeMemory = PEGuestAddressSpace(url: url, report: report, maximumCachedPages: 2)
        let storeResult: X64Sandbox.Result
        do {
            storeResult = try X64Sandbox.execute(
                storeProgram,
                memory: storeMemory,
                programBaseAddress: report.imageBase + 0x1000
            )
        } catch {
            fatalError("PE guest-memory write probe failed: \(error)")
        }
        let storedValue = try storeResult.memory?.readUInt64(at: report.imageBase + 0x10F0)
        require(storedValue == storeValue,
                "x86-64 interpreter did not write through the sparse PE guest address space")
        let rebasedImageBase = report.imageBase + 0x10_0000
        var rebasedGuestImage = PEGuestAddressSpace(
            url: url, report: report, guestImageBase: rebasedImageBase, maximumCachedPages: 2
        )
        let guestRelocations = try PEGuestRelocationLoader.apply(report: report, to: &rebasedGuestImage)
        let relocatedPointerBytes = try rebasedGuestImage.read(
            at: rebasedImageBase + 0x10F0, count: 8
        )
        let relocatedPointer = relocatedPointerBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        require(guestRelocations.blockCount == 1 && guestRelocations.entryCount == 2 &&
                guestRelocations.dir64Applied == 1 && guestRelocations.absolutePaddingEntries == 1,
                "Guest relocation loader accounting was incorrect")
        require(relocatedPointer == 0x1122334455767788,
                "Guest relocation loader did not apply the DIR64 image-base delta in its overlay")
        let rebasedEntryPointRun = try PEEntryPointExecutionProbe.run(
            url: url, report: report, guestImageBase: rebasedImageBase
        )
        require(rebasedEntryPointRun.stoppedByReturn &&
                rebasedEntryPointRun[.rax] == PEGuestBootstrapEnvironment.testEnvironment.fileTime,
                "Rebased PE entry point did not dispatch its relocated guest IAT thunk")
        var executableOverlayImage = PEGuestAddressSpace(url: url, report: report)
        try executableOverlayImage.loaderWrite(Data([0x90]), at: report.imageBase + 0x1010)
        let patchedInstruction = try executableOverlayImage.fetchInstructions(
            at: report.imageBase + 0x1010, count: 1
        )
        require(patchedInstruction == Data([0x90]),
                "Executable instruction fetch did not apply guest loader overlay bytes")
                let originalPreferredImage = try Data(contentsOf: url)
        require(originalPreferredImage == Data(bytes),
                "Guest relocation loader modified the source executable")

        // Independent two-section PE fixture for PE32+ load-configuration pointers.
        var loadConfigBytes = Array(repeating: UInt8.zero, count: 0x600)
        func lcPut16(_ value: UInt16, at offset: Int) {
            loadConfigBytes[offset] = UInt8(truncatingIfNeeded: value)
            loadConfigBytes[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
        }
        func lcPut32(_ value: UInt32, at offset: Int) {
            for index in 0..<4 {
                loadConfigBytes[offset + index] = UInt8(truncatingIfNeeded: value >> (index * 8))
            }
        }
        func lcPut64(_ value: UInt64, at offset: Int) {
            for index in 0..<8 {
                loadConfigBytes[offset + index] = UInt8(truncatingIfNeeded: value >> (index * 8))
            }
        }
        loadConfigBytes[0] = 0x4D
        loadConfigBytes[1] = 0x5A
        lcPut32(0x80, at: 0x3C)
        loadConfigBytes[0x80] = 0x50
        loadConfigBytes[0x81] = 0x45
        lcPut16(0x8664, at: 0x84)
        lcPut16(2, at: 0x86)
        lcPut16(240, at: 0x94)
        let lcOptional = 0x98
        lcPut16(0x20B, at: lcOptional)
        lcPut32(0x1010, at: lcOptional + 16)
        lcPut64(0x140000000, at: lcOptional + 24)
        lcPut32(0x1000, at: lcOptional + 32)
        lcPut32(0x200, at: lcOptional + 36)
        lcPut32(0x3000, at: lcOptional + 56)
        lcPut32(0x200, at: lcOptional + 60)
        lcPut16(2, at: lcOptional + 68)
        lcPut16(0x8160, at: lcOptional + 70)
        lcPut32(16, at: lcOptional + 108)
        lcPut32(0x2000, at: lcOptional + 112 + 10 * 8)
        lcPut32(148, at: lcOptional + 112 + 10 * 8 + 4)

        let lcText = lcOptional + 240
        for (index, byte) in Array(".text".utf8).enumerated() {
            loadConfigBytes[lcText + index] = byte
        }
        lcPut32(0x200, at: lcText + 8)
        lcPut32(0x1000, at: lcText + 12)
        lcPut32(0x200, at: lcText + 16)
        lcPut32(0x200, at: lcText + 20)
        lcPut32(0x60000020, at: lcText + 36)
        let lcData = lcText + 40
        for (index, byte) in Array(".data".utf8).enumerated() {
            loadConfigBytes[lcData + index] = byte
        }
        lcPut32(0x200, at: lcData + 8)
        lcPut32(0x2000, at: lcData + 12)
        lcPut32(0x200, at: lcData + 16)
        lcPut32(0x400, at: lcData + 20)
        lcPut32(0xC0000040, at: lcData + 36)
        lcPut32(148, at: 0x400)
        lcPut64(0x140002080, at: 0x400 + 88)
        lcPut64(0x140002088, at: 0x400 + 112)
        lcPut64(0x140002090, at: 0x400 + 120)

        let loadConfigURL = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathExtension("exe")
        defer { try? FileManager.default.removeItem(at: loadConfigURL) }
        try Data(loadConfigBytes).write(to: loadConfigURL)
        let loadConfigReport = try PEInspector.inspect(url: loadConfigURL)
        require(loadConfigReport.loadConfigInfo?.declaredSize == 148,
                "PE load-configuration declared size was not parsed")
        require(loadConfigReport.loadConfigInfo?.securityCookieRVA == 0x2080,
                "PE load-configuration security-cookie VA was not converted to an RVA")
        require(loadConfigReport.loadConfigInfo?.guardCFCheckPointerRVA == 0x2088 &&
                loadConfigReport.loadConfigInfo?.guardCFDispatchPointerRVA == 0x2090,
                "PE load-configuration CFG pointer RVAs were not parsed")
        require(loadConfigReport.loadConfigInfo?.guardCFFunctionTableRVA == nil &&
                loadConfigReport.loadConfigInfo?.guardCFFunctionCount == 0,
                "PE load-configuration empty CFG table was decoded incorrectly")
        require(report.architecture == "x86-64", "PE inspector architecture identification failed")
        require(report.imageBase == 0x140000000 && report.entryPointRVA == 0x1010,
                "PE image base or entry point inventory failed")
        require(report.sizeOfImage == 0x2000 && report.sectionAlignment == 0x1000 &&
                report.fileAlignment == 0x200, "PE image sizing/alignment inventory failed")
        require(report.dllCharacteristics == 0x8160 &&
                report.dllCharacteristicFlags == ["HIGH_ENTROPY_VA", "DYNAMIC_BASE", "NX_COMPAT", "TERMINAL_SERVER_AWARE"],
                "PE DLL characteristics flags were decoded incorrectly")

        // Sparse mapping plans describe headers, file-backed sections and zero-fill
        // without allocating a contiguous SizeOfImage buffer.
        let mapping = report.imageMappingPlan
        require(mapping.count == 2, "Sparse mapping plan must include headers and the section")
        require(mapping[0].name == "headers" && mapping[0].fileBackedSize == 0x200,
                "Header mapping segment was incorrect")
        require(mapping[1].name == ".reloc" && mapping[1].virtualAddress == 0x1000,
                "Section mapping segment was incorrect")
        require(mapping[1].fileBackedSize == 0x400 && mapping[1].zeroFillSize == 0,
                "File-backed and zero-fill section sizes were incorrect")
        require(mapping[1].mappedSize == 0x1000 && mapping[1].alignmentPadding == 0xC00,
                "Section alignment padding was incorrect")
        require(report.sparseMappedByteCount == 0x1200 && report.sparseMappedByteCount < UInt64(report.sizeOfImage),
                "Sparse mapping byte accounting was incorrect")

        let sparseView = PEImageReadOnlyView(url: url, report: report)
        var guestSpace = PEGuestAddressSpace(url: url, report: report, maximumCachedPages: 2)
        let guestEntryAddress = report.imageBase + 0x1010
        let guestEntryBytes = try guestSpace.read(at: guestEntryAddress, count: 6)
        require(Array(guestEntryBytes) == [0x48, 0x8D, 0x0D, 0xD9, 0, 0x00],
                "Sparse guest address space did not translate image VA to the correct PE bytes")
        let guestFetchedCode = try guestSpace.fetchInstructions(at: guestEntryAddress, count: 8)
        require(guestFetchedCode.prefix(6) == guestEntryBytes,
                "Sparse guest address space did not fetch executable bytes through its page cache")
        try guestSpace.write(Data([0xAA, 0xBB]), at: guestEntryAddress)
        let guestOverlayRead = try guestSpace.read(at: guestEntryAddress, count: 2)
        require(guestOverlayRead == Data([0xAA, 0xBB]),
                "Sparse guest address space did not read its runtime overlay")
        require((try? guestSpace.read(at: report.imageBase - 1, count: 1)) == nil,
                "Sparse guest address space accepted an address below the image base")
        require((try? guestSpace.fetchInstructions(at: report.imageBase, count: 1)) == nil,
                "Sparse guest address space allowed instruction fetch from PE headers")

        var guestProcessMemory = try X64ProcessMemory(url: url, report: report, stackSize: 4_096)
        try guestProcessMemory.writeUInt64(0xAABBCCDDEEFF0011, at: 2_040)
        let processStackValue = try guestProcessMemory.readUInt64(at: 2_040)
        require(processStackValue == 0xAABBCCDDEEFF0011,
                "Guest process memory did not round-trip a stack value")

        try guestProcessMemory.initializeTLS(report: report)
        require(guestProcessMemory.tlsInitialized && guestProcessMemory.tlsBlock?.size == 12,
                "Guest TLS initializer did not allocate the template plus zero-fill region")
        let tlsBase = X64ProcessMemory.tlsBaseAddress
        let tlsTemplateValue = try guestProcessMemory.readUInt32(at: tlsBase)
        require(tlsTemplateValue == 0x12345678,
                "Guest TLS initializer did not copy the PE TLS template bytes")
        let tlsZeroFillValue = try guestProcessMemory.readUInt64(at: tlsBase + 4)
        require(tlsZeroFillValue == 0,
                "Guest TLS initializer did not zero-fill the declared TLS tail")
        require(guestProcessMemory.tlsIndexValue == 0 &&
                guestProcessMemory.tlsIndexAddress == report.imageBase + 0x1250,
                "Guest TLS initializer did not initialize the image TLS index")
        let tlsImageIndex = try guestProcessMemory.image.readUInt32(at: report.imageBase + 0x1250)
        require(tlsImageIndex == 0,
                "Guest TLS index slot was not written through the guest image overlay")
        require(guestProcessMemory.tlsCallbackAddresses == [report.imageBase + 0x1030],
                "Guest TLS callback addresses were not retained as rebased guest pointers")
        let tlsBootResult = try PEEntryPointExecutionProbe.run(url: url, report: report)
        guard let tlsBootMemory = tlsBootResult.memory as? X64ProcessMemory else {
            fatalError("TLS entry-point probe did not return guest process memory")
        }
        let tlsCallbackMarker = try tlsBootMemory.readUInt8(at: X64ProcessMemory.environmentBaseAddress + 0x380)
        require(tlsBootResult.stoppedByReturn && tlsCallbackMarker == 1,
                "PE entry-point probe did not execute the TLS callback before entering the image entry point")

        require(guestProcessMemory.gsBaseAddress == X64ProcessMemory.tebBaseAddress,
                "Guest process memory did not expose the TEB as its GS base")
        let tebSelf = try guestProcessMemory.readUInt64(at: X64ProcessMemory.tebBaseAddress + 0x30)
        let tebPEB = try guestProcessMemory.readUInt64(at: X64ProcessMemory.tebBaseAddress + 0x60)
        let tebProcessID = try guestProcessMemory.readUInt64(at: X64ProcessMemory.tebBaseAddress + 0x40)
        let tebThreadID = try guestProcessMemory.readUInt64(at: X64ProcessMemory.tebBaseAddress + 0x48)
        let tebTLSVector = try guestProcessMemory.readUInt64(at: X64ProcessMemory.tebBaseAddress + 0x58)
        require(tebSelf == X64ProcessMemory.tebBaseAddress &&
                tebPEB == X64ProcessMemory.pebBaseAddress &&
                tebProcessID == UInt64(guestProcessMemory.guestEnvironment.processID) &&
                tebThreadID == UInt64(guestProcessMemory.guestEnvironment.threadID) &&
                tebTLSVector == X64ProcessMemory.tlsVectorBaseAddress,
                "Minimal guest TEB fields were not initialized correctly")
        let pebImageBase = try guestProcessMemory.readUInt64(at: X64ProcessMemory.pebBaseAddress + 0x10)
        let tlsVectorEntry = try guestProcessMemory.readUInt64(at: X64ProcessMemory.tlsVectorBaseAddress)
        require(pebImageBase == report.imageBase &&
                tlsVectorEntry == X64ProcessMemory.tlsBaseAddress,
                "Guest PEB image base or TLS vector entry was not initialized")


        require((try? guestProcessMemory.initializeTLS(report: report)) == nil,
                "Guest TLS initializer allowed duplicate initialization")
        let stackProgram: [UInt8] = [
            0x48, 0xC7, 0x44, 0x24, 0xF8, 0x78, 0x56, 0x34, 0x12,
            0x48, 0x8B, 0x44, 0x24, 0xF8,
            0xC3
        ]
        let stackExecution = try X64Sandbox.execute(
            stackProgram,
            memory: guestProcessMemory,
            initialStackPointer: guestProcessMemory.initialStackPointer
        )
        require(stackExecution.stoppedByReturn && stackExecution[.rax] == 0x12345678,
                "x86-64 interpreter could not write and read its guest stack through process memory")
                let processImageData = try guestProcessMemory.read(at: guestEntryAddress, count: 6)
        require(processImageData == Array(guestEntryBytes),
                "Guest process memory did not route image reads to the sparse PE address space")
        let gsSelfResult = try X64Sandbox.execute(
            [0x65,0x48,0x8B,0x04,0x25,0x30,0,0,0,0xC3],
            memory: guestProcessMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: guestProcessMemory.initialStackPointer
        )
        require(gsSelfResult[.rax] == X64ProcessMemory.tebBaseAddress,
                "GS:[0x30] did not resolve to the synthetic guest TEB self pointer")
        let gsPEBResult = try X64Sandbox.execute(
            [0x65,0x48,0x8B,0x04,0x25,0x60,0,0,0,0x48,0x8B,0x40,0x10,0xC3],
            memory: guestProcessMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: guestProcessMemory.initialStackPointer
        )
        require(gsPEBResult[.rax] == report.imageBase,
                "GS:[0x60] PEB access did not expose the guest image base")
        let gsTLSResult = try X64Sandbox.execute(
            [0x65,0x48,0x8B,0x04,0x25,0x58,0,0,0,0xC3],
            memory: guestProcessMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: guestProcessMemory.initialStackPointer
        )
        require(gsTLSResult[.rax] == X64ProcessMemory.tlsVectorBaseAddress,
                "GS:[0x58] did not resolve to the guest TLS vector")

        let commandLineProcess = try X64ProcessMemory(
            url: url, report: report, commandLine: "--safe-mode", executableName: "scarlett.exe"
        )
        let commandLineBytes = try commandLineProcess.read(
            at: X64ProcessMemory.commandLineAddress, count: 12
        )
        require(commandLineBytes == Array("--safe-mode".utf8) + [0],
                "Guest process memory did not expose its bounded NUL-terminated command line")
        let argvPointerBytes = try commandLineProcess.read(
            at: X64ProcessMemory.argvPointerVariableAddress, count: 8
        )
        let argvArrayPointer = argvPointerBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        let argcBytes = try commandLineProcess.read(
            at: X64ProcessMemory.argcVariableAddress, count: 4
        )
        let argcValue = argcBytes.enumerated().reduce(UInt32.zero) {
            $0 | (UInt32($1.element) << ($1.offset * 8))
        }
        require(argvArrayPointer == X64ProcessMemory.argvArrayAddress && argcValue == 1,
                "Guest process environment did not initialize argv and argc variables")
        let argv0PointerBytes = try commandLineProcess.read(at: X64ProcessMemory.argvArrayAddress, count: 8)
        let argv0Pointer = argv0PointerBytes.enumerated().reduce(UInt64.zero) {
            $0 | (UInt64($1.element) << ($1.offset * 8))
        }
        let argv0Bytes = try commandLineProcess.read(at: argv0Pointer, count: 13)
        require(argv0Pointer == X64ProcessMemory.argv0Address &&
                argv0Bytes == Array("scarlett.exe".utf8) + [0],
                "Guest process environment did not initialize argv[0]")
        require((try? X64ProcessMemory(
            url: url, report: report, commandLine: String(repeating: "A", count: 4_096)
        )) == nil, "Guest process memory accepted an oversized command line")
        require((try? guestProcessMemory.readUInt64(at: 4_090)) == nil,
                "Guest process memory accepted a stack read outside its bounded stack")

        var executablePages = PEImagePageCache(base: sparseView, maximumCachedPages: 2)
        let entryPageBytes = try executablePages.readExecutable(rva: 0x1000, count: 16)
        require(Array(entryPageBytes) == Array(bytes[0x200..<0x210]),
                "Executable page cache did not fetch the correct file-backed bytes")
        require(executablePages.cachedPageCount == 1,
                "Executable page cache did not retain exactly one fetched page")
        let entryPointWindow = try PEEntryPointFetch.read(url: url, report: report, count: 16)
        require(Array(entryPointWindow) == Array(bytes[0x210..<0x220]),
                "PE entry-point fetch did not return the executable bytes at AddressOfEntryPoint")
        require((try? PEEntryPointFetch.read(url: url, report: report, count: 257)) == nil,
                "PE entry-point fetch exceeded its bounded instruction window")
        require((try? PEEntryPointFetch.read(url: url, report: report, count: 0)) == nil,
                "PE entry-point fetch accepted an empty instruction window")

        let executableZeroFill = try executablePages.readExecutable(rva: 0x1400, count: 16)
        require(executableZeroFill == Data(repeating: 0, count: 16),
                "Executable page cache did not synthesize zero-fill bytes")
        require((try? executablePages.readExecutable(rva: 0x1000, count: PEImageReadOnlyView.defaultMaximumReadSize + 1)) == nil,
                "Executable page cache exceeded its bounded read size")

        require((try? executablePages.readExecutable(rva: 0, count: 1)) == nil,
                "Executable page cache allowed instruction fetch from read-only PE headers")
        let fileBackedRead = try sparseView.read(rva: 0x1000, count: 12)
        require(Array(fileBackedRead) == Array(bytes[0x200..<0x20C]),
                "Sparse view did not return the correct file-backed bytes")
        let zeroFillRead = try sparseView.read(rva: 0x1400, count: 16)
        require(zeroFillRead == Data(repeating: 0, count: 16),
                "Sparse view did not synthesize zero-fill bytes")
        let crossingRead = try sparseView.read(rva: 0x13F8, count: 16)
        require(Array(crossingRead.prefix(8)) == Array(bytes[0x5F8..<0x600]) &&
                crossingRead.suffix(8) == Data(repeating: 0, count: 8),
                "Sparse view did not combine file-backed and zero-fill bytes")
        require((try? sparseView.read(rva: 0x3000, count: 1)) == nil,
                "Sparse view accepted an unmapped RVA")
        require((try? sparseView.read(rva: 0x1000, count: PEImageReadOnlyView.defaultMaximumReadSize + 1)) == nil,
                "Sparse view exceeded its bounded read limit")

        var runtimeOverlay = PEImagePatchOverlay(base: sparseView)
        try runtimeOverlay.write(rva: 0x1010, bytes: Data([0xAA, 0xBB, 0xCC, 0xDD]), mode: .runtime)
        let runtimeOverlayRead = try runtimeOverlay.read(rva: 0x1010, count: 4)
        require(runtimeOverlayRead == Data([0xAA, 0xBB, 0xCC, 0xDD]),
                "Runtime patch overlay did not return patched bytes")
        try runtimeOverlay.write(rva: 0x1010, bytes: Data([0xEE]), mode: .runtime)
        let overwrittenOverlayRead = try runtimeOverlay.read(rva: 0x1010, count: 4)
        require(overwrittenOverlayRead == Data([0xEE, 0xBB, 0xCC, 0xDD]) &&
                runtimeOverlay.patchByteCount == 4 && runtimeOverlay.cachedPatchPageCount == 1,
                "Page-based patch overlay miscounted overwritten bytes or allocated duplicate pages")
        let sourceFileAfterOverlay = try Data(contentsOf: url)
        require(runtimeOverlay.patchByteCount == 4 && sourceFileAfterOverlay == Data(bytes),
                "Patch overlay changed the source file or miscounted patch bytes")
        require((try? runtimeOverlay.write(rva: 0x3000, bytes: Data([1]), mode: .runtime)) == nil,
                "Patch overlay accepted an unmapped write")

        var readOnlySection = bytes
        readOnlySection[section + 36] = 0x20
        readOnlySection[section + 37] = 0
        readOnlySection[section + 38] = 0
        readOnlySection[section + 39] = 0x60 // R-X, no runtime write permission.
        for index in 0..<8 { readOnlySection[optional + 112 + 9 * 8 + index] = 0 }
        try Data(readOnlySection).write(to: url)
        let readOnlyReport = try PEInspector.inspect(url: url)
        let readOnlyView = PEImageReadOnlyView(url: url, report: readOnlyReport)
        var readOnlyOverlay = PEImagePatchOverlay(base: readOnlyView)
        require((try? readOnlyOverlay.write(rva: 0x1010, bytes: Data([0x44]), mode: .runtime)) == nil,
                "Runtime write was allowed on a read-only executable section")
        require(readOnlyOverlay.patchByteCount == 0,
                "Denied runtime write changed the patch overlay")
        try readOnlyOverlay.write(rva: 0x1010, bytes: Data([0x44]), mode: .loader)
        let loaderOverlayRead = try readOnlyOverlay.read(rva: 0x1010, count: 1)
        require(loaderOverlayRead == Data([0x44]),
                "Loader-only patch did not overlay a read-only section")
        require((try? readOnlyOverlay.write(rva: 0, bytes: Data([1]), mode: .loader)) == nil,
                "Loader overlay allowed writes to PE headers")
        var tinyOverlay = PEImagePatchOverlay(base: readOnlyView, maximumPatchBytes: 2)
        require((try? tinyOverlay.write(rva: 0x1010, bytes: Data([1, 2, 3]), mode: .loader)) == nil,
                "Patch overlay exceeded its configured byte limit")

        var unreadableSection = bytes
        unreadableSection[section + 36] = 0x20 // Keep IMAGE_SCN_MEM_EXECUTE for the entry point.
        unreadableSection[section + 37] = 0
        unreadableSection[section + 38] = 0
        unreadableSection[section + 39] = 0x20
        for index in 0..<8 { unreadableSection[optional + 112 + 9 * 8 + index] = 0 }
        try Data(unreadableSection).write(to: url)
        let unreadableReport = try PEInspector.inspect(url: url)
        let unreadableView = PEImageReadOnlyView(url: url, report: unreadableReport)
        require((try? unreadableView.read(rva: 0x1000, count: 1)) == nil,
                "Sparse view allowed reads from a non-readable section")

        // DIR64 rebasing is exercised only against small synthetic images.
        var relocationImage = Data(repeating: 0, count: 0x3000)
        func putImage16(_ value: UInt16, at offset: Int) {
            relocationImage[offset] = UInt8(truncatingIfNeeded: value)
            relocationImage[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
        }
        func putImage32(_ value: UInt32, at offset: Int) {
            for index in 0..<4 {
                relocationImage[offset + index] = UInt8(truncatingIfNeeded: value >> (index * 8))
            }
        }
        func putImage64(_ value: UInt64, at offset: Int) {
            for index in 0..<8 {
                relocationImage[offset + index] = UInt8(truncatingIfNeeded: value >> (index * 8))
            }
        }
        func imageUInt64(_ image: Data, at offset: Int) -> UInt64 {
            var value: UInt64 = 0
            for index in 0..<8 {
                value |= UInt64(image[offset + index]) << (index * 8)
            }
            return value
        }

        putImage64(0x140001234, at: 0x1010)
        putImage32(0x1000, at: 0x2000)
        putImage32(12, at: 0x2004)
        putImage16(0xA010, at: 0x2008) // DIR64 target at RVA 0x1010
        putImage16(0x0000, at: 0x200A) // ABSOLUTE padding
        let relocationResult = try PESyntheticRelocationApplier.applyDIR64(
            image: &relocationImage, directoryRVA: 0x2000, directorySize: 12,
            delta: 0x10000000
        )
        require(imageUInt64(relocationImage, at: 0x1010) == 0x150001234,
                "Synthetic DIR64 relocation produced the wrong address")
        require(relocationResult.blockCount == 1 && relocationResult.entryCount == 2 &&
                relocationResult.dir64Applied == 1 && relocationResult.absolutePaddingEntries == 1,
                "Synthetic DIR64 relocation accounting was incorrect")
        let reverseResult = try PESyntheticRelocationApplier.applyDIR64(
            image: &relocationImage, directoryRVA: 0x2000, directorySize: 12,
            delta: -0x10000000
        )
        require(imageUInt64(relocationImage, at: 0x1010) == 0x140001234 && reverseResult.dir64Applied == 1,
                "Negative synthetic DIR64 rebasing failed")

        // Start from the valid fixture, then place an unsupported HIGH relocation
        // after the valid DIR64 entry to verify transactional failure behavior.
        var unsupportedRelocation = relocationImage
        unsupportedRelocation[0x200A] = 0x20
        unsupportedRelocation[0x200B] = 0x20
        let unsupportedBefore = unsupportedRelocation
        require((try? PESyntheticRelocationApplier.applyDIR64(
            image: &unsupportedRelocation, directoryRVA: 0x2000, directorySize: 12,
            delta: 0x10000000
        )) == nil, "Synthetic relocation applier accepted an unsupported relocation type")
        require(unsupportedRelocation == unsupportedBefore,
                "Unsupported relocation partially mutated the synthetic image")

        var overflowingRelocation = Data(repeating: 0, count: 0x3000)
        for index in 0..<8 {
            overflowingRelocation[0x1010 + index] = UInt8(truncatingIfNeeded: (UInt64.max - 5) >> (index * 8))
        }
        overflowingRelocation[0x2000] = 0x00
        overflowingRelocation[0x2001] = 0x10
        overflowingRelocation[0x2004] = 12
        overflowingRelocation[0x2008] = 0x10
        overflowingRelocation[0x2009] = 0xA0
        let overflowBefore = overflowingRelocation
        require((try? PESyntheticRelocationApplier.applyDIR64(
            image: &overflowingRelocation, directoryRVA: 0x2000, directorySize: 12,
            delta: 10
        )) == nil, "Synthetic relocation overflow was not rejected")
        require(overflowingRelocation == overflowBefore,
                "Overflowing relocation partially mutated the synthetic image")
        require(report.sectionDetails.first?.permissions == "RWX",
                "PE section permission decoding failed")
        require(report.importLibraries.count == 1 && report.importedSymbolCount == 2,
                "PE import descriptor/symbol parsing failed")
        require(report.dataDirectories.count == 4 &&
                report.dataDirectories.contains(where: { $0.name == "Import" && $0.address == 0x1040 }) &&
                report.dataDirectories.contains(where: { $0.name == "Exception" && $0.address == 0x11A0 }) &&
                report.dataDirectories.contains(where: { $0.name == "Base Relocation" && $0.address == 0x1000 }) &&
                report.dataDirectories.contains(where: { $0.name == "TLS" && $0.address == 0x1140 }),
                "PE data-directory inventory failed")
        require(report.exceptionFunctionEntryCount == 3,
                "PE exception directory entry count was incorrect")
        require(report.exceptionSummary?.runtimeFunctionCount == 3 &&
                report.exceptionSummary?.uniqueUnwindInfoCount == 3 &&
                report.exceptionSummary?.unwindVersionCounts["1"] == 3 &&
                report.exceptionSummary?.handlerCount == 1 &&
                report.exceptionSummary?.chainedRecordCount == 1 &&
                report.exceptionSummary?.unknownOpcodeCount == 0,
                "PE UNWIND_INFO validation summary was incorrect")
        require(report.tlsInfo?.templateSize == 4 && report.tlsInfo?.zeroFillSize == 8 &&
                report.tlsInfo?.callbackCount == 1,
                "PE TLS template or callback inventory failed")
        require(report.importLibraries.first?.module == "api-ms-win-core-sysinfo-l1-1-0.dll" &&
                report.importLibraries.first?.symbols == ["GetSystemTimeAsFileTime", "Ordinal 7"],
                "Named and ordinal import decoding failed")
        require(report.importLibraries.first?.iatSlotRVAs == [0x10C0, 0x10C8],
                "IAT slot RVA mapping did not align with imported symbol order")
        let importPlan = report.importBindingPlan
        require(importPlan.slotCount == 2 && importPlan.mappedSlotCount == 2 &&
                importPlan.missingSlotCount == 0 && importPlan.unresolvedAdapterCount == 1,
                "Import binding plan counts were incorrect")
        require(importPlan.slots[0].module == "api-ms-win-core-sysinfo-l1-1-0.dll" &&
                importPlan.slots[0].symbol == "GetSystemTimeAsFileTime" &&
                importPlan.slots[0].iatSlotRVA == 0x10C0 &&
                importPlan.slots[0].assessment.status == .implemented,
                "Import binding plan did not preserve module, symbol, slot, and evidence status")
        let incompletePlan = PEImportBindingPlan(libraries: [
            PEImportLibrary(module: "partial.dll", symbols: ["First", "Second"], iatSlotRVAs: [0x3000])
        ])
        require(incompletePlan.slotCount == 2 && incompletePlan.mappedSlotCount == 1 &&
                incompletePlan.missingSlotCount == 1,
                "Import binding plan did not detect a missing IAT slot")
        require(report.implementedImportCount == 1 && report.unreviewedImportCount == 1,
                "Only the exact tested bootstrap import should be marked implemented")
        require(report.relocationSummary.directoryPresent, "Relocation directory was not detected")
        require(report.relocationSummary.blockCount == 1, "Relocation block count was incorrect")
        require(report.relocationSummary.entryCount == 2, "Relocation entry count was incorrect")
        require(report.relocationSummary.validatedTargetCount == 1,
                "Relocation target validation count was incorrect")
        require(report.relocationSummary.typeCounts["DIR64"] == 1, "DIR64 relocation count was incorrect")
        require(report.relocationSummary.typeCounts["ABSOLUTE"] == 1, "ABSOLUTE relocation count was incorrect")
        require(report.relocationSummary.sampleTargetRVAs == ["0x000010F0"], "Relocation target RVA was incorrect")

        let unknown = PEImportCompatibilityCatalog.assessment(module: "example.dll", symbol: "ExampleCall")
        require(unknown.status == .unreviewed, "Unknown imports must remain unreviewed")
        require(!unknown.evidence.isEmpty, "Unreviewed imports must include an evidence note")

        let json = try JSONSerialization.jsonObject(with: Data(report.manifestJSON.utf8)) as? [String: Any]
        require(json?["schemaVersion"] as? Int == 9, "PE manifest schema version was incorrect")
        require(json?["dllCharacteristics"] as? String == "0x8160" &&
                (json?["dllCharacteristicFlags"] as? [String])?.contains("DYNAMIC_BASE") == true,
                "DLL characteristics flags were missing from JSON export")
        let layoutJSON = json?["imageLayout"] as? [String: Any]
        require(layoutJSON?["imageBase"] as? String == "0x0000000140000000",
                "PE image layout was missing from JSON export")
        let directoriesJSON = json?["dataDirectories"] as? [[String: Any]]
        require(directoriesJSON?.count == 4,
                "PE data-directory inventory was missing from JSON export")
        let tlsJSON = json?["tls"] as? [String: Any]
        require(tlsJSON?["callbackCount"] as? Int == 1,
                "TLS summary was missing from JSON export")
        require(json?["exceptionFunctionEntryCount"] as? Int == 3,
                "Exception directory count was missing from JSON export")
        let exceptionJSON = json?["exceptionSummary"] as? [String: Any]
        require(exceptionJSON?["uniqueUnwindInfoCount"] as? Int == 3,
                "Unwind summary was missing from JSON export")
        require(exceptionJSON?["handlerCount"] as? Int == 1 &&
                exceptionJSON?["chainedRecordCount"] as? Int == 1,
                "Unwind handler/chained counts were missing from JSON export")
        let importsJSON = json?["imports"] as? [[String: Any]]
        require(importsJSON?.first?["module"] as? String == "api-ms-win-core-sysinfo-l1-1-0.dll",
                "Import module inventory was missing from JSON export")
        require(importsJSON?.first?["iatSlotRVAs"] as? [String] == ["0x000010C0", "0x000010C8"],
                "IAT slot RVAs were missing from JSON export")
        let sectionJSON = (json?["sections"] as? [[String: Any]])?.first
        require(sectionJSON?["permissions"] as? String == "RWX",
                "PE section details were missing from JSON export")
        let relocationJSON = json?["baseRelocations"] as? [String: Any]
        let mappingJSON = json?["sparseImageMappingPlan"] as? [[String: Any]]
        require(mappingJSON?.count == 2, "Sparse mapping plan was missing from JSON export")
        require(json?["sparseMappedByteCount"] as? UInt64 == 0x1200,
                "Sparse mapped byte count was missing from JSON export")
        require(relocationJSON?["blockCount"] as? Int == 1, "Relocation summary was missing from JSON export")

        // Sparse oversized files are rejected from file metadata before content is mapped.
        let oversizedURL = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathExtension("exe")
        FileManager.default.createFile(atPath: oversizedURL.path, contents: Data())
        defer { try? FileManager.default.removeItem(at: oversizedURL) }
        let oversizedHandle = try FileHandle(forWritingTo: oversizedURL)
        try oversizedHandle.truncate(atOffset: UInt64(PEInspector.maximumFileSize) + 1)
        try oversizedHandle.close()
        do {
            _ = try PEInspector.inspect(url: oversizedURL)
            fatalError("Oversized PE file was accepted")
        } catch {
            // File-size limit must reject before parsing or hashing the file.
        }

        // A non-zero entry point must land inside an executable section.
        var invalidEntryPoint = bytes
        invalidEntryPoint[optional + 16] = 0x00
        invalidEntryPoint[optional + 17] = 0x30
        invalidEntryPoint[optional + 18] = 0x00
        invalidEntryPoint[optional + 19] = 0x00
        try Data(invalidEntryPoint).write(to: url)
        do {
            _ = try PEInspector.inspect(url: url)
            fatalError("PE with an entry point outside executable sections was accepted")
        } catch {
            // Invalid entry-point placement must be rejected by layout validation.
        }

        // Duplicate virtual section ranges must be rejected before RVA lookup.
        var overlappingSections = bytes
        overlappingSections[0x86] = 2
        overlappingSections[0x87] = 0
        for index in 0..<40 {
            overlappingSections[section + 40 + index] = bytes[section + index]
        }
        try Data(overlappingSections).write(to: url)
        do {
            _ = try PEInspector.inspect(url: url)
            fatalError("Overlapping PE virtual sections were accepted")
        } catch {
            // Overlapping virtual ranges are ambiguous and must be rejected.
        }

        // Declared image sizes are capped before any future mapping allocation.
        var oversizedImage = bytes
        oversizedImage[optional + 56] = 0x00
        oversizedImage[optional + 57] = 0x00
        oversizedImage[optional + 58] = 0x00
        oversizedImage[optional + 59] = 0x30 // 0x30000000 bytes
        try Data(oversizedImage).write(to: url)
        do {
            _ = try PEInspector.inspect(url: url)
            fatalError("PE with an oversized declared image was accepted")
        } catch {
            // The declared image-size cap must be enforced before mapping.
        }

        var missingUnwindPointer = bytes
        for index in 0..<4 { missingUnwindPointer[0x3A8 + index] = 0 }
        try Data(missingUnwindPointer).write(to: url)
        require((try? PEInspector.inspect(url: url)) == nil,
                "PE inspector accepted a null unwind-info pointer")

        var malformedUnwind = bytes
        malformedUnwind[0x3C8] = 3 // Unsupported UNWIND_INFO version.
        try Data(malformedUnwind).write(to: url)
        require((try? PEInspector.inspect(url: url)) == nil,
                "PE inspector accepted an unsupported UNWIND_INFO version")

        // A DIR64 target must stay inside a mapped image range.
        var outOfRangeRelocation = bytes
        outOfRangeRelocation[0x208] = 0xFF
        outOfRangeRelocation[0x209] = 0xAF
        try Data(outOfRangeRelocation).write(to: url)
        require((try? PEInspector.inspect(url: url)) == nil,
                "PE inspector accepted an out-of-range relocation target")

        // A malformed block size must be rejected rather than trusted.
        var malformed = bytes
        malformed[0x204] = 4
        malformed[0x205] = 0
        try Data(malformed).write(to: url)
        do {
            _ = try PEInspector.inspect(url: url)
            fatalError("Malformed relocation block was accepted")
        } catch {
            // The inspector must reject the malformed relocation directory.
        }
    }

    private static func require(_ condition: @autoclosure () -> Bool, _ message: String) {
        if !condition() { fatalError(message) }
    }
}

@main
struct PEInspectorTestRunner {
    /// Runs a real, self-built Win64 console program (tests/fixtures/win64/hello_console.c,
    /// compiled with MinGW-w64) from its PE entry point through ExitProcess.
    static func runSelfBuiltConsoleProgram() throws {
        let fixtureURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("fixtures/win64/hello_console.exe")
        let report = try PEInspector.inspect(url: fixtureURL)
        let run = try PEEntryPointExecutionProbe.runDetailed(url: fixtureURL, report: report)
        let expected = "Hello from a real Win64 PE running in the guest engine!\n"
        guard run.importBinding?.boundCount == 3,
              run.importBinding?.unresolvedCount == 0,
              run.importInvocationCounts[.getStdHandle] == 1,
              run.importInvocationCounts[.writeFile] == 1,
              run.importInvocationCounts[.exitProcess] == 1,
              !run.execution.stoppedByReturn,
              run.exitCode == 0,
              run.consoleOutputText == expected else {
            fatalError("""
            Self-built console program did not run to a clean exit. \
            exit=\(String(describing: run.exitCode)) output=\(run.consoleOutputText.debugDescription) \
            imports=\(run.importInvocationCounts)
            """)
        }
        print("Self-built Win64 console program ran: \(run.execution.instructionsExecuted) instructions, exit code 0")
        print("Guest console output: \(run.consoleOutputText)", terminator: "")
    }

    /// Runs a MinGW-w64 program with the normal msvcrt C runtime startup
    /// (tests/fixtures/win64/crt_hello.c) through main() and exit().
    static func runSelfBuiltCRuntimeProgram() throws {
        let fixtureURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("fixtures/win64/crt_hello.exe")
        let report = try PEInspector.inspect(url: fixtureURL)
        let run = try PEEntryPointExecutionProbe.runDetailed(url: fixtureURL, report: report)
        let expected = "Hello from the C runtime: argc=1 heap 42\n"
        guard run.tlsCallbackCount > 0,
              run.importInvocationCounts[.getMainArgs] == 1,
              run.importInvocationCounts[.malloc] ?? 0 >= 1,
              run.importInvocationCounts[.free] ?? 0 >= 1,
              run.importInvocationCounts[.exitCRT] == 1,
              run.exitCode == 0,
              run.consoleOutputText == expected else {
            fatalError("""
            Self-built C runtime program did not run to a clean exit. \
            exit=\(String(describing: run.exitCode)) output=\(run.consoleOutputText.debugDescription) \
            imports=\(run.importInvocationCounts)
            """)
        }
        print("Self-built C runtime program ran: \(run.execution.instructionsExecuted) instructions, exit code 0")
        print("Guest console output: \(run.consoleOutputText)", terminator: "")
    }

    static func main() throws {
        try PEInspectorTests.runAll()
        print("PE inspector tests passed")
        try runSelfBuiltConsoleProgram()
        do {
            try runSelfBuiltCRuntimeProgram()
        } catch {
            fatalError("Self-built C runtime program failed: \(error.localizedDescription)")
        }

        // Optional real-binary integration path. CI remains fixture-only unless an
        // authorized local executable path is explicitly supplied by the caller.
        if let executablePath = ProcessInfo.processInfo.environment["SCARLETT_EXECUTABLE_PATH"],
           !executablePath.isEmpty {
            let executableURL = URL(fileURLWithPath: executablePath)
            let report = try PEInspector.inspect(url: executableURL)
            let suppliedBuildSHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
            let isSuppliedScarlettBuild = report.sha256 == suppliedBuildSHA256
            if isSuppliedScarlettBuild {
                guard report.imageBase == 0x140000000,
                      report.entryPointRVA == 0x056A1EC8,
                      report.importBindingPlan.resolvableStubCount == 37,
                      report.importBindingPlan.unresolvedResolverCount == 550,
                      report.importBindingPlan.implementedAdapterCount == 28,
                      report.importBindingPlan.missingSlotCount == 0,
                      let interlocked = report.importLibraries.first(where: {
                          $0.module.lowercased() == "api-ms-win-core-interlocked-l1-1-0.dll"
                      }),
                      let slistIndex = interlocked.symbols.firstIndex(of: "InitializeSListHead"),
                      interlocked.iatSlotRVAs.indices.contains(slistIndex),
                      interlocked.iatSlotRVAs[slistIndex] == 0x067942C8,
                      let xmem = report.importLibraries.first(where: { $0.module.lowercased() == "xmem.dll" }),
                      let transferIndex = xmem.symbols.firstIndex(of: "XMemTransferMemory"),
                      xmem.iatSlotRVAs.indices.contains(transferIndex),
                      xmem.iatSlotRVAs[transferIndex] == 0x06793A50,
                      let workingSetIndex = xmem.symbols.firstIndex(of: "XMemGetWorkingSetStatistics"),
                      xmem.iatSlotRVAs.indices.contains(workingSetIndex),
                      xmem.iatSlotRVAs[workingSetIndex] == 0x06793A30,
                      let toolsAvailableIndex = xmem.symbols.firstIndex(of: "XMemIsToolsMemAvailable"),
                      xmem.iatSlotRVAs.indices.contains(toolsAvailableIndex),
                      xmem.iatSlotRVAs[toolsAvailableIndex] == 0x06793A38 else {
                    fatalError("The supplied Scarlett build's verified SList/XMem imports or PE fingerprint changed")
                }
                print("Verified supplied-build InitializeSListHead IAT RVA: 0x067942C8")
                print("Verified supplied-build XMemTransferMemory IAT RVA: 0x06793A50")
            } else {
                print("Known Scarlett-build fingerprint assertions skipped for this different executable.")
            }
            print("SCARLETT REAL-IMAGE PREFLIGHT")
            print("SHA-256: \(report.sha256)")
            print("Image base: 0x\(String(report.imageBase, radix: 16, uppercase: true))")
            print("Entry point RVA: 0x\(String(report.entryPointRVA, radix: 16, uppercase: true))")
            print("Relocation blocks: \(report.relocationSummary.blockCount)")
            print("Relocation entries: \(report.relocationSummary.entryCount)")
            print("Validated relocation targets: \(report.relocationSummary.validatedTargetCount)")
            print("TLS callbacks: \(report.tlsInfo?.callbackCount ?? 0)")

            // Exercise the complete relocation directory at a deliberately different
            // guest base, then verify a real DIR64 target received the exact base delta.
            let guestImageBase = report.imageBase + 0x0100_0000
            var preferredImage = PEGuestAddressSpace(
                url: executableURL, report: report, maximumCachedPages: 4_096
            )
            if isSuppliedScarlettBuild {
                let sListCallsite = try preferredImage.read(
                    at: report.imageBase + 0x056A1F90, count: 14
                )
                let expectedSListCallsite: [UInt8] = [
                    0x48,0x8D,0x0D,0xD9,0x53,0xA8,0x01,
                    0x48,0xFF,0x25,0x2A,0x23,0x0F,0x01
                ]
                guard sListCallsite == Data(expectedSListCallsite),
                      ((report.imageBase + 0x07127370) & 0x0F) == 0 else {
                    fatalError("The supplied startup helper's InitializeSListHead tail-jump or header alignment changed")
                }
                print("Verified startup helper tail-jump to InitializeSListHead at RVA 0x056A1F90")
                let xmemTransferCallsite = try preferredImage.read(
                    at: report.imageBase + 0x0221606E, count: 37
                )
                let expectedXMemTransferCallsite: [UInt8] = [
                    0xBA,0x00,0x00,0x00,0x01,
                    0xB9,0x01,0x00,0x00,0x00,
                    0x48,0x05,0xFF,0xFF,0x1F,0x00,
                    0x48,0x25,0x00,0x00,0xE0,0xFF,
                    0x48,0x3D,0x00,0x00,0x00,0x01,
                    0x48,0x0F,0x42,0xD0,
                    0xE8,0xDD,0x9C,0xD2,0x03
                ]
                guard xmemTransferCallsite == Data(expectedXMemTransferCallsite) else {
                    fatalError("The supplied executable's observed XMemTransferMemory argument calculation changed")
                }
                print("Verified XMemTransferMemory direction/size calculation at RVA 0x0221606E")
                let toolsAvailableCall = try preferredImage.read(
                    at: report.imageBase + 0x02215FD7, count: 5
                )
                guard toolsAvailableCall == Data([0xE8,0x24,0x9D,0xD2,0x03]) else {
                    fatalError("The supplied XMemIsToolsMemAvailable callsite changed")
                }
                let workingSetFlags = try preferredImage.read(
                    at: report.imageBase + 0x02215FED, count: 5
                )
                let workingSetCall = try preferredImage.read(
                    at: report.imageBase + 0x02216008, count: 5
                )
                guard workingSetFlags == Data([0xB9,0x0A,0x00,0x00,0x20]),
                      workingSetCall == Data([0xE8,0xE3,0x9C,0xD2,0x03]) else {
                    fatalError("The supplied XMemGetWorkingSetStatistics flags or callsite changed")
                }
                print("Verified XMem tools-memory and working-set startup callsites")
            }
            var rebasedImage = PEGuestAddressSpace(
                url: executableURL, report: report,
                guestImageBase: guestImageBase, maximumCachedPages: 4_096
            )
            guard let firstTargetText = report.relocationSummary.sampleTargetRVAs.first,
                  let firstTargetRVA = UInt32(firstTargetText.replacingOccurrences(of: "0x", with: ""), radix: 16) else {
                fatalError("The supplied executable did not expose a validated DIR64 sample target")
            }
            let originalPointer = try preferredImage.readUInt64(
                at: report.imageBase + UInt64(firstTargetRVA)
            )
            let relocation = try PEGuestRelocationLoader.apply(report: report, to: &rebasedImage)
            let relocatedPointer = try rebasedImage.readUInt64(
                at: guestImageBase + UInt64(firstTargetRVA)
            )
            let expectedPointer = originalPointer.addingReportingOverflow(guestImageBase - report.imageBase)
            guard !expectedPointer.overflow,
                  relocatedPointer == expectedPointer.partialValue,
                  relocation.blockCount == report.relocationSummary.blockCount,
                  relocation.entryCount == report.relocationSummary.entryCount,
                  relocation.dir64Applied == report.relocationSummary.validatedTargetCount else {
                fatalError("The real executable relocation pass did not match the validated PE relocation inventory")
            }
            print("Swift relocation pass: \(relocation.blockCount) blocks, \(relocation.dir64Applied) DIR64 patches, \(relocation.absolutePaddingEntries) ABSOLUTE entries.")
            print("Rebased sample pointer: 0x\(String(relocatedPointer, radix: 16, uppercase: true))")

            var realImportDispatcher = X64GuestImportDispatcher()
            let realImportBinding = try PEGuestImportBinder.bind(
                report: report, image: &rebasedImage, dispatcher: &realImportDispatcher
            )
            let expectedResolvedImports = report.importBindingPlan.resolvableStubCount
            let expectedUnresolvedImports = report.importBindingPlan.unresolvedResolverCount
            let expectedMissingSlots = report.importBindingPlan.missingSlotCount
            guard realImportBinding.boundCount == expectedResolvedImports &&
                  realImportBinding.unresolvedCount == expectedUnresolvedImports &&
                  realImportBinding.missingIATSlotCount == expectedMissingSlots &&
                  expectedMissingSlots == 0 else {
                fatalError(
                    "The real import table binding counts did not match the resolver plan " +
                    "(expected \(expectedResolvedImports) resolved / \(expectedUnresolvedImports) unresolved, " +
                    "got \(realImportBinding.boundCount) resolved / \(realImportBinding.unresolvedCount) unresolved)"
                )
            }
            print("Real import table: \(realImportBinding.boundCount) bound, \(realImportBinding.unresolvedCount) unresolved, \(realImportBinding.missingIATSlotCount) missing IAT slots.")
            if isSuppliedScarlettBuild {
                let slistThunk = try rebasedImage.readUInt64(at: guestImageBase + 0x067942C8)
                guard slistThunk == X64GuestImportStub.initializeSListHead.guestAddress else {
                    fatalError("The real Scarlett InitializeSListHead IAT slot did not receive its guest adapter thunk")
                }
                print("InitializeSListHead real IAT binding: 0x\(String(slistThunk, radix: 16, uppercase: true))")
                let xmemTransferThunk = try rebasedImage.readUInt64(at: guestImageBase + 0x06793A50)
                guard xmemTransferThunk == X64GuestImportStub.xmemTransferMemory.guestAddress else {
                    fatalError("The real Scarlett XMemTransferMemory IAT slot did not receive its guest adapter thunk")
                }
                print("XMemTransferMemory real IAT binding: 0x\(String(xmemTransferThunk, radix: 16, uppercase: true))")
                let workingSetThunk = try rebasedImage.readUInt64(at: guestImageBase + 0x06793A30)
                let toolsAvailableThunk = try rebasedImage.readUInt64(at: guestImageBase + 0x06793A38)
                guard workingSetThunk == X64GuestImportStub.xmemGetWorkingSetStatistics.guestAddress,
                      toolsAvailableThunk == X64GuestImportStub.xmemIsToolsMemAvailable.guestAddress else {
                    fatalError("The real Scarlett XMem working-set/tool-memory IAT slots were not bound")
                }
                print("XMemGetWorkingSetStatistics and XMemIsToolsMemAvailable real IAT bindings verified")
            }

            // Run the full loader once and retain each startup-stage result so a real
            // executable failure can be attributed to relocation, TLS, imports, or entry execution.
            let startupReport = try PEEntryPointExecutionProbe.runDetailed(
                url: executableURL, report: report, guestImageBase: guestImageBase
            )
            let startup = startupReport.execution
            guard let startupRelocation = startupReport.relocation,
                  startupRelocation.blockCount == report.relocationSummary.blockCount,
                  startupRelocation.dir64Applied == report.relocationSummary.validatedTargetCount,
                  startupReport.tlsCallbackCount == (report.tlsInfo?.callbackCount ?? 0),
                  startupReport.importBinding?.boundCount == realImportBinding.boundCount,
                  startupReport.importBinding?.unresolvedCount == realImportBinding.unresolvedCount,
                  startupReport.importBinding?.missingIATSlotCount == realImportBinding.missingIATSlotCount,
                  startupReport.importBinding?.missingIATSlotCount == 0,
                  !isSuppliedScarlettBuild ||
                    (startupReport.importInvocationCounts[.initializeSListHead] ?? 0) >= 1 else {
                fatalError("The real-image startup report did not preserve the validated relocation, TLS, and import stages")
            }
            print("Full startup relocation patches: \(startupRelocation.dir64Applied)")
            print("Full startup TLS callbacks: \(startupReport.tlsCallbackCount), instructions: \(startupReport.tlsCallbackInstructions)")
            print("Full startup imports: \(startupReport.importBinding?.boundCount ?? 0) bound, \(startupReport.importBinding?.unresolvedCount ?? 0) unresolved")
            let executedSListCalls = startupReport.importInvocationCounts[.initializeSListHead] ?? 0
            print("InitializeSListHead calls reached by startup: \(executedSListCalls)")
            let executedXMemTransferCalls = startupReport.importInvocationCounts[.xmemTransferMemory] ?? 0
            print("XMemTransferMemory calls reached by startup: \(executedXMemTransferCalls)")
            print("Real-image entry-point probe returned: \(startup.stoppedByReturn)")
            print("Guest instructions executed: \(startup.instructionsExecuted)")
            print("Guest RAX: 0x\(String(startup[.rax], radix: 16, uppercase: true))")
            print("Note: an entry-point return is not proof of game initialization or playable gameplay.")

            let after = try PEInspector.inspect(url: executableURL)
            guard after.sha256 == report.sha256 else {
                fatalError("Real-image guest startup modified the source executable")
            }
            print("Source executable remained byte-for-byte unchanged.")
        } else {
            print("Real-image integration skipped: set SCARLETT_EXECUTABLE_PATH to an authorized executable file.")
        }
    }
}
