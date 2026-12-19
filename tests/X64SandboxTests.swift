import Foundation

private struct X64TestAllocatingMemory: X64MemoryAccess {
    var backing: X64VirtualMemory
    var heap = X64GuestHeap()
    var guestWorkingSetUsedBytes: UInt64 = 0

    init() throws {
        backing = try X64VirtualMemory(baseAddress: 0x90000, size: 0x1000)
    }

    func readUInt8(at address: UInt64) throws -> UInt8 {
        heap.contains(address: address, count: 1)
            ? try heap.read(at: address, count: 1)[0]
            : try backing.readUInt8(at: address)
    }
    func readUInt16(at address: UInt64) throws -> UInt16 {
        if heap.contains(address: address, count: 2) {
            let bytes = try heap.read(at: address, count: 2)
            return bytes.enumerated().reduce(UInt16.zero) { $0 | (UInt16($1.element) << ($1.offset * 8)) }
        }
        return try backing.readUInt16(at: address)
    }
    func readUInt32(at address: UInt64) throws -> UInt32 {
        if heap.contains(address: address, count: 4) {
            let bytes = try heap.read(at: address, count: 4)
            return bytes.enumerated().reduce(UInt32.zero) { $0 | (UInt32($1.element) << ($1.offset * 8)) }
        }
        return try backing.readUInt32(at: address)
    }
    func readUInt64(at address: UInt64) throws -> UInt64 {
        if heap.contains(address: address, count: 8) {
            let bytes = try heap.read(at: address, count: 8)
            return bytes.enumerated().reduce(UInt64.zero) { $0 | (UInt64($1.element) << ($1.offset * 8)) }
        }
        return try backing.readUInt64(at: address)
    }
    mutating func writeUInt8(_ value: UInt8, at address: UInt64) throws {
        if heap.contains(address: address, count: 1) { try heap.write([value], at: address) }
        else { try backing.writeUInt8(value, at: address) }
    }
    mutating func writeUInt16(_ value: UInt16, at address: UInt64) throws {
        if heap.contains(address: address, count: 2) { try heap.write((0..<2).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }, at: address) }
        else { try backing.writeUInt16(value, at: address) }
    }
    mutating func writeUInt32(_ value: UInt32, at address: UInt64) throws {
        if heap.contains(address: address, count: 4) { try heap.write((0..<4).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }, at: address) }
        else { try backing.writeUInt32(value, at: address) }
    }
    mutating func writeUInt64(_ value: UInt64, at address: UInt64) throws {
        if heap.contains(address: address, count: 8) { try heap.write((0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }, at: address) }
        else { try backing.writeUInt64(value, at: address) }
    }
    mutating func allocateGuestMemory(size: Int, alignment: Int, attributes: UInt64) throws -> UInt64? {
        try heap.allocate(size: size, alignment: alignment, attributes: attributes)
    }
    mutating func freeGuestMemory(address: UInt64, attributes: UInt64) throws -> Bool {
        heap.deallocate(address: address, attributes: attributes)
    }
}

@main
enum X64SandboxTests {
    static func main() {
        let selfTests = X64Sandbox.runSelfTests()
        for test in selfTests {
            print("\(test.passed ? "PASS" : "FAIL"): \(test.name) — \(test.detail)")
        }
        require(selfTests.allSatisfy(\.passed), "Built-in arithmetic/register self-tests failed")

        // Every import stub must own a distinct guest thunk address; a shared address
        // would make one adapter silently answer calls meant for another.
        let thunkAddresses = X64GuestImportStub.allCases.map(\.guestAddress)
        require(Set(thunkAddresses).count == thunkAddresses.count,
                "Two import stubs share a guest thunk address")

        // Console and process-exit adapters used by self-built Win64 programs.
        require(X64GuestImportStub.resolve(module: "KERNEL32.dll", symbol: "GetStdHandle") == .getStdHandle &&
                X64GuestImportStub.resolve(module: "KERNEL32.dll", symbol: "WriteFile") == .writeFile &&
                X64GuestImportStub.resolve(module: "KERNEL32.dll", symbol: "ExitProcess") == .exitProcess,
                "kernel32 console/exit imports did not resolve")

        runCRuntimeInstructionTests()
        runCRuntimeAdapterTests()

        let importResolutionCases: [(String, String, X64GuestImportStub)] = [
            ("api-ms-win-core-sysinfo-l1-1-0.dll", "GetSystemTimeAsFileTime", .getSystemTimeAsFileTime),
            ("api-ms-win-core-processthreads-l1-1-0.dll", "GetCurrentThreadId", .getCurrentThreadId),
            ("api-ms-win-core-processthreads-l1-1-0.dll", "GetCurrentProcessId", .getCurrentProcessId),
            ("api-ms-win-core-errorhandling-l1-1-0.dll", "SetUnhandledExceptionFilter", .setUnhandledExceptionFilter),
            ("api-ms-win-core-profile-l1-1-0.dll", "QueryPerformanceCounter", .queryPerformanceCounter),
            ("api-ms-win-core-interlocked-l1-1-0.dll", "InitializeSListHead", .initializeSListHead),
            ("xmem.dll", "XMemAlloc", .xmemAlloc),
            ("xmem.dll", "XMemFree", .xmemFree),
            ("xmem.dll", "XMemTransferMemory", .xmemTransferMemory),
            ("xmem.dll", "XMemGetWorkingSetStatistics", .xmemGetWorkingSetStatistics),
            ("xmem.dll", "XMemIsToolsMemAvailable", .xmemIsToolsMemAvailable),
            ("api-ms-win-core-synch-l1-1-0.dll", "InitializeCriticalSectionAndSpinCount", .initializeCriticalSectionAndSpinCount),
            ("api-ms-win-core-libraryloader-l1-2-0.dll", "GetModuleHandleW", .getModuleHandleW),
            ("api-ms-win-core-libraryloader-l1-2-0.dll", "GetProcAddress", .getProcAddress),
            ("api-ms-win-core-synch-l1-1-0.dll", "CreateEventW", .createEventW),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_initterm", .initterm),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_initterm_e", .inittermE),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_register_thread_local_exe_atexit_callback", .registerThreadLocalAtexitCallback),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_get_narrow_winmain_command_line", .getNarrowWinMainCommandLine),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "__p___argv", .getPArgv),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "__p___argc", .getPArgc),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_set_app_type", .setAppType),
            ("api-ms-win-crt-stdio-l1-1-0.dll", "_set_fmode", .setFmode),
            ("api-ms-win-crt-stdio-l1-1-0.dll", "__p__commode", .getPCommode),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_configure_narrow_argv", .configureNarrowArgv),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_initialize_narrow_environment", .initializeNarrowEnvironment),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_initialize_onexit_table", .initializeOnExitTable),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_register_onexit_function", .registerOnExitFunction),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_crt_atexit", .crtAtexit),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_errno", .errno),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_get_errno", .getErrno),
            ("api-ms-win-crt-runtime-l1-1-0.dll", "_set_errno", .setErrno),
            ("api-ms-win-crt-math-l1-1-0.dll", "__setusermatherr", .setUserMathErrorHandler),
            ("api-ms-win-crt-locale-l1-1-0.dll", "_configthreadlocale", .configThreadLocale),
            ("api-ms-win-core-psm-appnotify-l1-1-0.dll", "RegisterAppStateChangeNotification", .registerAppStateChangeNotification),
            ("api-ms-win-core-psm-appnotify-l1-1-0.dll", "UnregisterAppStateChangeNotification", .unregisterAppStateChangeNotification),
            ("api-ms-win-core-psm-appnotify-l1-1-1.dll", "RegisterAppConstrainedChangeNotification", .registerAppConstrainedChangeNotification),
            ("api-ms-win-core-psm-appnotify-l1-1-1.dll", "UnregisterAppConstrainedChangeNotification", .unregisterAppConstrainedChangeNotification)
        ]
        for (module, symbol, expectedStub) in importResolutionCases {
            require(
                X64GuestImportStub.resolve(module: module, symbol: symbol) == expectedStub,
                "Guest import resolver did not map \\(module)!\\(symbol) to \\(expectedStub)"
            )
        }
        require(
            X64GuestImportStub.resolve(
                module: "API-MS-WIN-CORE-SYSINFO-L1-1-0.DLL",
                symbol: "GetSystemTimeAsFileTime"
            ) == .getSystemTimeAsFileTime,
            "Guest import resolver did not treat Windows module names case-insensitively"
        )
        require(
            X64GuestImportStub.resolve(
                module: "api-ms-win-core-sysinfo-l1-1-0.dll",
                symbol: "DefinitelyNotAnExport"
            ) == nil &&
            X64GuestImportStub.resolve(
                module: "unknown.dll",
                symbol: "GetSystemTimeAsFileTime"
            ) == nil,
            "Guest import resolver did not fail closed for unknown module/symbol pairs"
        )
        let offsetEntry = try! X64Sandbox.execute([
            0xCC, 0xB8, 0x2A, 0, 0, 0, 0xC3
        ], entryOffset: 1)
        require(offsetEntry[.rax] == 42, "Interpreter did not start at the requested code-window offset")
        var initialRegisterFile = Array(repeating: UInt64.zero, count: 16)
        initialRegisterFile[X64Sandbox.Register.rcx.rawValue] = 0x1234
        let seededRegisters = try! X64Sandbox.execute([0xC3], initialRegisters: initialRegisterFile)
        require(seededRegisters[.rcx] == 0x1234,
                "Interpreter did not preserve a supplied initial guest register file")

        // Multi-byte NOPs must consume ModRM/SIB/displacement bytes without touching memory.
        let multiByteNops = try! X64Sandbox.execute([
            0x48,0xB8,42,0,0,0,0,0,0,0,
            0x0F,0x1F,0xC0,                         // NOP rax
            0x0F,0x1F,0x40,0x00,                    // NOP [rax+0] (disp8)
            0x0F,0x1F,0x04,0x00,                    // NOP [rax+rax] (SIB)
            0x0F,0x1F,0x84,0x00,0,0,0,0,           // NOP [rax+rax+disp32]
            0x66,0x0F,0x1F,0x44,0x00,0x00,        // 66-prefixed NOP [rax+0]
            0xC3
        ])
        require(multiByteNops.stoppedByReturn && multiByteNops[.rax] == 42 &&
                multiByteNops.instructionsExecuted == 7,
                "Multi-byte NOP decoding consumed the wrong bytes or changed guest state")
        let nopsPreserveFlags = try! X64Sandbox.execute([
            0xB8,5,0,0,0,                 // EAX = 5
            0xBB,5,0,0,0,                 // EBX = 5
            0x39,0xD8,                    // CMP EAX, EBX -> ZF = 1
            0x0F,0x1F,0xC0,               // Multi-byte NOP
            0x74,0x06,                    // JZ over the failure path
            0xB8,1,0,0,0,0xC3,           // Failure path
            0xB8,42,0,0,0,0xC3           // Success path
        ])
        require(nopsPreserveFlags.stoppedByReturn && nopsPreserveFlags[.rax] == 42,
                "Multi-byte NOP modified condition flags")

        var avxZeroMemory = try! X64VirtualMemory(baseAddress: 0x50000, size: 0x1000)
        for wordIndex in 0..<15 {
            try! avxZeroMemory.writeUInt64(0xA5A5A5A5A5A5A5A5, at: 0x50100 + UInt64(wordIndex * 8))
        }
        var avxRegisters = Array(repeating: UInt64.zero, count: 16)
        avxRegisters[X64Sandbox.Register.rdx.rawValue] = 0x50100
        let avxZeroStores = try! X64Sandbox.execute(
            [
                0xC5,0xF8,0x57,0xC0,             // VXORPS XMM0,XMM0,XMM0
                0xC5,0xF8,0x77,                 // VZEROUPPER
                0xC5,0xFC,0x11,0x42,0x58,       // VMOVUPS [RDX+0x58],YMM0
                0xC5,0xFC,0x11,0x42,0x40,       // VMOVUPS [RDX+0x40],YMM0
                0xC5,0xFC,0x11,0x42,0x20,       // VMOVUPS [RDX+0x20],YMM0
                0xC5,0xFC,0x11,0x02,            // VMOVUPS [RDX],YMM0
                0xC3
            ],
            memory: avxZeroMemory,
            initialRegisters: avxRegisters
        )
        guard let avxResultMemory = avxZeroStores.memory as? X64VirtualMemory else {
            fatalError("AVX zero-store memory was not returned")
        }
        require(avxZeroStores.stoppedByReturn && avxZeroStores.instructionsExecuted == 7 &&
                (0..<15).allSatisfy { (try! avxResultMemory.readUInt64(at: 0x50100 + UInt64($0 * 8))) == 0 },
                "Bounded VXORPS/VZEROUPPER/VMOVUPS sequence did not zero the observed 0x78-byte structure")
        do {
            _ = try X64Sandbox.execute(
                [0xC5,0xFC,0x11,0x42,0x58,0xC3],
                memory: avxZeroMemory,
                initialRegisters: avxRegisters
            )
            fatalError("VMOVUPS store accepted a vector register not proven to be zero")
        } catch X64Sandbox.SandboxError.unsupportedInstruction {
            print("PASS: nonzero/unknown AVX vector stores fail closed")
        } catch {
            fatalError("Unknown AVX store returned an unexpected error: \(error)")
        }

        // The supplied security-cookie helper reaches InitializeSListHead through
        // an indirect JMP in a thunk; the adapter must tail-return to the caller.
        var tailJumpMemory = try! X64VirtualMemory(baseAddress: 0x41000, size: 0x3000)
        try! tailJumpMemory.writeUInt64(X64GuestImportStub.initializeSListHead.guestAddress,
                                        at: 0x41000)
        try! tailJumpMemory.writeUInt64(0x1122334455667788, at: 0x41100)
        try! tailJumpMemory.writeUInt64(0x8877665544332211, at: 0x41108)
        var tailJumpDispatcher = X64GuestImportDispatcher()
        tailJumpDispatcher.register(.initializeSListHead)
        let importedTailJump = try! X64Sandbox.execute(
            [
                0xE8,0x01,0,0,0,             // CALL wrapper at offset 6
                0xC3,                         // caller continuation
                0x48,0x8D,0x0D,0xF3,0x10,0,0, // LEA RCX,[RIP+0x10F3] -> SLIST at 0x41100
                0x48,0xFF,0x25,0xEC,0x0F,0,0, // JMP [RIP+0xFEC] -> IAT slot 0x41000
                0xC3                          // must not be executed after tail dispatch
            ],
            memory: tailJumpMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x43000,
            importDispatcher: tailJumpDispatcher
        )
        guard let returnedTailJumpMemory = importedTailJump.memory as? X64VirtualMemory else {
            fatalError("Imported tail-jump memory was not returned")
        }
        require(importedTailJump.stoppedByReturn && importedTailJump[.rsp] == 0x43000 &&
                tailJumpDispatcher.state.invocationCounts[.initializeSListHead] == 1 &&
                (try! returnedTailJumpMemory.readUInt64(at: 0x41100)) == 0 &&
                (try! returnedTailJumpMemory.readUInt64(at: 0x41108)) == 0,
                "Indirect JMP through an imported IAT thunk did not execute once, restore guest RSP, and return")

        var unknownTailJumpMemory = tailJumpMemory
        try! unknownTailJumpMemory.writeUInt64(0x0000_7FFF_FF00_FF00, at: 0x41000)
        do {
            _ = try X64Sandbox.execute(
                [
                    0xE8,0x01,0,0,0,0xC3,
                    0x48,0x8D,0x0D,0xF3,0x10,0,0,
                    0x48,0xFF,0x25,0xEC,0x0F,0,0,0xC3
                ],
                memory: unknownTailJumpMemory,
                programBaseAddress: 0x40000,
                importDispatcher: X64GuestImportDispatcher()
            )
            fatalError("Indirect JMP accepted an unknown external guest target")
        } catch X64Sandbox.SandboxError.invalidBranchTarget {
            print("PASS: unknown indirect tail-jump targets fail closed")
        } catch {
            fatalError("Unknown tail-jump target returned an unexpected error: \(error)")
        }

        // Synthetic version of the supplied entry stub's SUB/CALL/ADD/JMP startup shape.
        let entryStubShape = try! X64Sandbox.execute([
            0x48,0x83,0xEC,0x28,             // SUB RSP, 0x28
            0xE8,0x0B,0,0,0,                // CALL helper at offset 20
            0x48,0x83,0xC4,0x28,             // ADD RSP, 0x28
            0xE9,0x08,0,0,0,                // JMP to continuation at offset 26
            0x90,0x90,                       // alignment padding
            0xB8,42,0,0,0,0xC3,             // Synthetic helper: return 42
            0xC3                             // Startup continuation returns
        ])
        require(entryStubShape.stoppedByReturn && entryStubShape[.rax] == 42 &&
                entryStubShape[.rsp] == 0,
                "Entry-stub stack reservation, helper call, restoration, or continuation jump failed")

        // Exercise the real supplied executable's two TLS callback process-attach
        // paths using their exact entry bytes and branch/cleanup sequences.
        let tlsAttachStack = try! X64VirtualMemory(baseAddress: 0x60000, size: 0x10000)
        let tlsAttachSP: UInt64 = 0x6FFD8
        var tlsAttachRegisters = Array(repeating: UInt64.zero, count: 16)
        tlsAttachRegisters[X64Sandbox.Register.rcx.rawValue] = 0x140000000
        tlsAttachRegisters[X64Sandbox.Register.rdx.rawValue] = 1 // DLL_PROCESS_ATTACH
        let firstTLSCallback = [UInt8]([0x83,0xFA,0x02,0x75,0x60] +
            Array(repeating: UInt8(0x90), count: 0x60) + [0xC3])
        let firstTLSAttach = try! X64Sandbox.execute(
            firstTLSCallback,
            memory: tlsAttachStack,
            programBaseAddress: 0x400000,
            initialStackPointer: tlsAttachSP,
            initialRegisters: tlsAttachRegisters
        )
        require(firstTLSAttach.stoppedByReturn &&
                firstTLSAttach.registers[X64Sandbox.Register.rsp.rawValue] == tlsAttachSP,
                "Supplied executable TLS callback 1 did not take its process-attach return path")

        var secondTLSCallback = Array(repeating: UInt8(0x90), count: 0xA4)
        let secondTLSPrologue: [UInt8] = [
            0x48,0x8B,0xC4,
            0x48,0x89,0x58,0x08,
            0x48,0x89,0x68,0x10,
            0x48,0x89,0x70,0x18,
            0x48,0x89,0x78,0x20,
            0x41,0x56,
            0x48,0x83,0xEC,0x20,
            0x83,0xFA,0x03,
            0x74,0x04,
            0x85,0xD2,
            0x75,0x67
        ]
        let secondTLSCleanup: [UInt8] = [
            0x48,0x8B,0x5C,0x24,0x30,
            0x48,0x8B,0x6C,0x24,0x38,
            0x48,0x8B,0x74,0x24,0x40,
            0x48,0x8B,0x7C,0x24,0x48,
            0x48,0x83,0xC4,0x20,
            0x41,0x5E,
            0xC3
        ]
        secondTLSCallback.replaceSubrange(0..<secondTLSPrologue.count, with: secondTLSPrologue)
        secondTLSCallback.replaceSubrange(0x89..<(0x89 + secondTLSCleanup.count), with: secondTLSCleanup)
        let secondTLSAttach = try! X64Sandbox.execute(
            secondTLSCallback,
            memory: tlsAttachStack,
            programBaseAddress: 0x500000,
            initialStackPointer: tlsAttachSP,
            initialRegisters: tlsAttachRegisters
        )
        require(secondTLSAttach.stoppedByReturn &&
                secondTLSAttach.registers[X64Sandbox.Register.rsp.rawValue] == tlsAttachSP,
                "Supplied executable TLS callback 2 did not restore its stack on process attach")
        let absoluteReturnMemory = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x20000)
        let absoluteReturn = try! X64Sandbox.execute(
            [0xE8,0x01,0,0,0,0xC3,0x48,0x8B,0x04,0x24,0xC3],
            memory: absoluteReturnMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x5FFF8
        )
        require(absoluteReturn[.rax] == 0x40005,
                "Guest CALL did not push its absolute virtual return address onto the stack")
        expectFailure("entry offset outside code window", bytes: [0xC3], programBaseAddress: 0x40000, entryOffset: 1) { error in
            if case X64Sandbox.SandboxError.invalidEntryOffset = error { return true }
            return false
        }

        let bootstrapMemory = try! X64VirtualMemory(baseAddress: 0x50000, size: 64)
        var bootstrapDispatcher = X64GuestImportDispatcher()
        bootstrapDispatcher.register(.getCurrentProcessId)
        let bootstrapStubAddress = X64GuestImportStub.getCurrentProcessId.guestAddress
        let bootstrapCall = try! X64Sandbox.execute([
            0x48,0xB8,
            UInt8(truncatingIfNeeded: bootstrapStubAddress),
            UInt8(truncatingIfNeeded: bootstrapStubAddress >> 8),
            UInt8(truncatingIfNeeded: bootstrapStubAddress >> 16),
            UInt8(truncatingIfNeeded: bootstrapStubAddress >> 24),
            UInt8(truncatingIfNeeded: bootstrapStubAddress >> 32),
            UInt8(truncatingIfNeeded: bootstrapStubAddress >> 40),
            UInt8(truncatingIfNeeded: bootstrapStubAddress >> 48),
            UInt8(truncatingIfNeeded: bootstrapStubAddress >> 56),
            0xFF,0xD0,0xC3
        ], memory: bootstrapMemory, importDispatcher: bootstrapDispatcher)
        require(bootstrapCall[.rax] == UInt64(PEGuestBootstrapEnvironment.testEnvironment.processID),
                "Guest import dispatcher did not handle an external indirect CALL")
        var initializerCode = Array(repeating: UInt8(0x90), count: 0x60)
        let initializerMain: [UInt8] = [
            0x48,0xB9,0x00,0x00,0x05,0x00,0,0,0,0,
            0x48,0xBA,0x18,0x00,0x05,0x00,0,0,0,0,
            0xFF,0x15,0xE6,0,0,0,
            0xC3
        ]
        initializerCode.replaceSubrange(0..<initializerMain.count, with: initializerMain)
        initializerCode.replaceSubrange(0x20..<0x26, with: [0xB8,0,0,0,0,0xC3])
        initializerCode.replaceSubrange(0x30..<0x36, with: [0xB8,1,0,0,0,0xC3])
        initializerCode.replaceSubrange(
            0x40..<0x51,
            with: [0x48,0xB8,0x20,0x00,0x05,0,0,0,0,0, 0xC7,0x00,1,0,0,0, 0xC3]
        )

        var initterMemory = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x20000)
        try! initterMemory.writeUInt64(0x40020, at: 0x50000)
        try! initterMemory.writeUInt64(0x40030, at: 0x50008)
        try! initterMemory.writeUInt64(0x40040, at: 0x50010)
        try! initterMemory.writeUInt64(X64GuestImportStub.inittermE.guestAddress, at: 0x40100)
        var initterEDispatcher = X64GuestImportDispatcher()
        initterEDispatcher.register(.inittermE)
        initterEDispatcher.configure(codeWindow: initializerCode, codeBaseAddress: 0x40000)
        let initterEResult = try! X64Sandbox.execute(
            initializerCode,
            memory: initterMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x5FFF8,
            importDispatcher: initterEDispatcher
        )
        let initterEMemory = initterEResult.memory as! X64VirtualMemory
        require(initterEResult[.rax] == 1 &&
                (try! initterEMemory.readUInt32(at: 0x50020)) == 0,
                "Guest _initterm_e did not stop at the first failing initializer")

        var initterMemoryAll = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x20000)
        try! initterMemoryAll.writeUInt64(0x40020, at: 0x50000)
        try! initterMemoryAll.writeUInt64(0x40030, at: 0x50008)
        try! initterMemoryAll.writeUInt64(0x40040, at: 0x50010)
        try! initterMemoryAll.writeUInt64(X64GuestImportStub.initterm.guestAddress, at: 0x40100)
        var inittermDispatcher = X64GuestImportDispatcher()
        inittermDispatcher.register(.initterm)
        inittermDispatcher.configure(codeWindow: initializerCode, codeBaseAddress: 0x40000)
        let inittermResult = try! X64Sandbox.execute(
            initializerCode,
            memory: initterMemoryAll,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x5FFF8,
            importDispatcher: inittermDispatcher
        )
        let inittermMemory = inittermResult.memory as! X64VirtualMemory
        require((try! inittermMemory.readUInt32(at: 0x50020)) == 1,
                "Guest _initterm did not invoke all non-null initializer functions")
        var pagedInitializerMemory = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x40000)
        try! pagedInitializerMemory.writeUInt64(0x70000, at: 0x50000)
        try! pagedInitializerMemory.writeUInt64(X64GuestImportStub.initterm.guestAddress, at: 0x40100)
        let pagedInitializerCode: [UInt8] = [
            0x48,0xB9,0x00,0x00,0x05,0x00,0,0,0,0,
            0x48,0xBA,0x08,0x00,0x05,0x00,0,0,0,0,
            0xFF,0x15,0xE6,0,0,0,
            0xC3
        ]
        let distantInitializerCode: [UInt8] = [
            0x48,0xB8,0x20,0x00,0x06,0,0,0,0,0,
            0xC7,0x00,1,0,0,0,
            0xC3
        ]
        let initializerProvider: X64CodeWindowProvider = { targetAddress, _ in
            guard targetAddress == 0x70000 else {
                throw X64Sandbox.SandboxError.invalidBranchTarget
            }
            return (distantInitializerCode, 0x70000)
        }
        var pagedInitializerDispatcher = X64GuestImportDispatcher()
        pagedInitializerDispatcher.register(.initterm)
        pagedInitializerDispatcher.configure(
            codeWindow: pagedInitializerCode,
            codeBaseAddress: 0x40000,
            codeWindowProvider: initializerProvider
        )
        let pagedInitializerResult = try! X64Sandbox.execute(
            pagedInitializerCode,
            memory: pagedInitializerMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x7FFF8,
            importDispatcher: pagedInitializerDispatcher
        )
        let pagedInitializerResultMemory = pagedInitializerResult.memory as! X64VirtualMemory
        require((try! pagedInitializerResultMemory.readUInt32(at: 0x60020)) == 1,
                "CRT initializer dispatcher did not fetch and execute a callback from a second code window")
        let crossWindowMemory = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x40000)
        let crossWindowMain: [UInt8] = [0xE8,0xFB,0xFF,0,0,0xC3] // CALL 0x50000; RET
        let crossWindowMiddle: [UInt8] = [0xE8,0xFB,0xFF,0,0,0xC3] // CALL 0x60000; RET
        let crossWindowLeaf: [UInt8] = [0xB8,0x2A,0,0,0,0xC3] // MOV EAX,42; RET
        let crossWindowProvider: X64CodeWindowProvider = { targetAddress, _ in
            switch targetAddress {
            case 0x50000: return (crossWindowMiddle, 0x50000)
            case 0x60000: return (crossWindowLeaf, 0x60000)
            default: throw X64Sandbox.SandboxError.invalidBranchTarget
            }
        }
        var crossWindowDispatcher = X64GuestImportDispatcher()
        crossWindowDispatcher.configure(
            codeWindow: crossWindowMain,
            codeBaseAddress: 0x40000,
            codeWindowProvider: crossWindowProvider
        )
        let crossWindowResult = try! X64Sandbox.execute(
            crossWindowMain,
            memory: crossWindowMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x7FFF8,
            importDispatcher: crossWindowDispatcher
        )
        require(crossWindowResult.stoppedByReturn && crossWindowResult[.rax] == 42,
                "Nested direct CALLs did not fetch and execute guest functions from successive PE code windows")
        let adapterEnvironment = PEGuestBootstrapEnvironment(
            fileTime: 1, threadID: 2, processID: 3, performanceCounter: 4,
            commodeAddress: 0x51000, errnoAddress: 0x51004,
            onExitArrayAddress: 0x52000, onExitArrayCapacity: 4
        )
        var adapterMemory: (any X64MemoryAccess)? = try! X64VirtualMemory(baseAddress: 0x50000, size: 0x4000)
        var adapterDispatcher = X64GuestImportDispatcher(environment: adapterEnvironment)
        let initialFilter = try! invokeGuestStub(
            .setUnhandledExceptionFilter, rcx: 0x11110000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        let previousFilter = try! invokeGuestStub(
            .setUnhandledExceptionFilter, rcx: 0x22220000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        let restoredFilter = try! invokeGuestStub(
            .setUnhandledExceptionFilter, rcx: 0x11110000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(initialFilter[0] == 0 && previousFilter[0] == 0x11110000 &&
                restoredFilter[0] == 0x22220000 &&
                adapterDispatcher.state.unhandledExceptionFilter == 0x11110000,
                "SetUnhandledExceptionFilter did not preserve and restore the guest filter pointer")
        var slistSeedMemory = adapterMemory as! X64VirtualMemory
        try! slistSeedMemory.writeUInt64(0x1122334455667788, at: 0x53000)
        try! slistSeedMemory.writeUInt64(0x8877665544332211, at: 0x53008)
        adapterMemory = slistSeedMemory
        _ = try! invokeGuestStub(
            .initializeSListHead, rcx: 0x53000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let initializedSListMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Guest SLIST adapter memory was not retained")
        }
        require(try! initializedSListMemory.readUInt64(at: 0x53000) == 0 &&
                (try! initializedSListMemory.readUInt64(at: 0x53008)) == 0,
                "InitializeSListHead did not clear the complete 16-byte guest header")
        let minimumXMemTransfer = try! invokeGuestStub(
            .xmemTransferMemory, rcx: 1, rdx: 0x0020_0000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        let maximumXMemTransfer = try! invokeGuestStub(
            .xmemTransferMemory, rcx: 1, rdx: 0x0100_0000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(minimumXMemTransfer[0] == 1 && maximumXMemTransfer[0] == 1,
                "XMemTransferMemory did not accept the observed 2 MiB-to-16 MiB transfer range")
        let unknownXMemDirection = try! invokeGuestStub(
            .xmemTransferMemory, rcx: 2, rdx: 0x0100_0000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        let unknownXMemSize = try! invokeGuestStub(
            .xmemTransferMemory, rcx: 1, rdx: 0x0200_0000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        let misalignedXMemSize = try! invokeGuestStub(
            .xmemTransferMemory, rcx: 1, rdx: 0x0010_0000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(unknownXMemDirection[0] == 0 && unknownXMemSize[0] == 0 &&
                misalignedXMemSize[0] == 0,
                "XMemTransferMemory fabricated success for an unmeasured direction or size")
        let toolsMemoryAvailable = try! invokeGuestStub(
            .xmemIsToolsMemAvailable, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(toolsMemoryAvailable[0] == 1,
                "XMemIsToolsMemAvailable did not satisfy the observed startup capability check")
        guard var workingSetSeed = adapterMemory as? X64VirtualMemory else {
            fatalError("XMem working-set seed memory was not a virtual-memory fixture")
        }
        for wordIndex in 0..<15 {
            try! workingSetSeed.writeUInt64(0xDEADBEEFCAFEBABE,
                                            at: 0x53100 + UInt64(wordIndex * 8))
        }
        adapterMemory = workingSetSeed
        let workingSet = try! invokeGuestStub(
            .xmemGetWorkingSetStatistics, rcx: 0x2000_000A, rdx: 0x53100,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let workingSetMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("XMemGetWorkingSetStatistics memory was not retained")
        }
        require(workingSet[0] == 1 &&
                (0..<15).allSatisfy {
                    (try! workingSetMemory.readUInt64(at: 0x53100 + UInt64($0 * 8))) == 0
                },
                "XMemGetWorkingSetStatistics did not return the bounded 0x78-byte empty snapshot")
        var unsupportedStatsMemory = workingSetMemory
        try! unsupportedStatsMemory.writeUInt64(0x123456789ABCDEF0, at: 0x53100)
        adapterMemory = unsupportedStatsMemory
        let unsupportedWorkingSet = try! invokeGuestStub(
            .xmemGetWorkingSetStatistics, rcx: 0x2000_000B, rdx: 0x53100,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let preservedStatsMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Unsupported working-set request memory was not retained")
        }
        require(unsupportedWorkingSet[0] == 0 &&
                (try! preservedStatsMemory.readUInt64(at: 0x53100)) == 0x123456789ABCDEF0,
                "XMemGetWorkingSetStatistics fabricated support for an unknown flag")
        let modeledWorkingSetMode = try! invokeGuestStub(
            .xmemGetWorkingSetStatistics, rcx: 0x2000_0001, rdx: 0x53100,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let modeledStatsMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Modeled guest working-set memory was not retained")
        }
        require(modeledWorkingSetMode[0] == 1 &&
                (try! modeledStatsMemory.readUInt64(at: 0x53100)) == 512 * 1_024 * 1_024 &&
                (try! modeledStatsMemory.readUInt64(at: 0x53108)) == 0,
                "XMemGetWorkingSetStatistics did not report the bounded guest budget for the observed startup mode")
        adapterMemory = modeledStatsMemory
        do {
            _ = try invokeGuestStub(
                .initializeSListHead, rcx: 0x53008,
                dispatcher: &adapterDispatcher, memory: &adapterMemory
            )
            fatalError("InitializeSListHead accepted a misaligned x64 SLIST_HEADER")
        } catch X64Sandbox.SandboxError.memoryNotMapped {
            print("PASS: InitializeSListHead rejects a misaligned guest header")
        } catch {
            fatalError("InitializeSListHead misalignment returned an unexpected error: \(error)")
        }
        var adapterRegisters = try! invokeGuestStub(
            .setAppType, rcx: 2, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == 0 && adapterDispatcher.state.appType == 2,
                "Guest _set_app_type adapter did not retain its mode")
        adapterRegisters = try! invokeGuestStub(
            .setFmode, rcx: 1, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == 0 && adapterDispatcher.state.fileMode == 1,
                "Guest _set_fmode adapter did not retain its mode")
        adapterRegisters = try! invokeGuestStub(
            .getPCommode, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == adapterEnvironment.commodeAddress,
                "Guest __p__commode adapter returned the wrong variable address")
        adapterRegisters = try! invokeGuestStub(
            .configureNarrowArgv, rcx: 2, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == 0 && adapterDispatcher.state.argvMode == 2,
                "Guest _configure_narrow_argv adapter did not retain its mode")
        _ = try! invokeGuestStub(
            .initializeNarrowEnvironment, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterDispatcher.state.narrowEnvironmentInitialized,
                "Guest _initialize_narrow_environment adapter did not record initialization")

        _ = try! invokeGuestStub(
            .initializeOnExitTable, rcx: 0x53000, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let adapterMappedMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Guest adapter memory was not retained")
        }
        let onExitFirst = try! adapterMappedMemory.readUInt64(at: 0x53000)
        let onExitLast = try! adapterMappedMemory.readUInt64(at: 0x53008)
        let onExitEnd = try! adapterMappedMemory.readUInt64(at: 0x53010)
        require(onExitFirst == 0x52000 && onExitLast == 0x52000 && onExitEnd == 0x52020,
                "Guest _initialize_onexit_table adapter did not initialize the table bounds")
        _ = try! invokeGuestStub(
            .registerOnExitFunction, rcx: 0x53000, rdx: 0x60000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let afterOnExitMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Guest on-exit memory was not retained")
        }
        let registeredOnExit = try! afterOnExitMemory.readUInt64(at: 0x52000)
        let advancedOnExitLast = try! afterOnExitMemory.readUInt64(at: 0x53008)
        require(registeredOnExit == 0x60000 && advancedOnExitLast == 0x52008 &&
                adapterDispatcher.state.onExitCallbacks == [0x60000],
                "Guest _register_onexit_function adapter did not append its callback")

        // Malformed guest table pointers and host-supplied capacities must fail closed.
        do {
            _ = try invokeGuestStub(
                .initializeOnExitTable, rcx: UInt64.max - 7,
                dispatcher: &adapterDispatcher, memory: &adapterMemory
            )
            fatalError("FAIL: on-exit table field-address overflow unexpectedly succeeded")
        } catch X64Sandbox.SandboxError.effectiveAddressOverflow {
            print("PASS: on-exit table field-address overflow")
        } catch {
            fatalError("FAIL: on-exit table field-address overflow returned unexpected error: \(error)")
        }
        do {
            _ = try invokeGuestStub(
                .registerOnExitFunction, rcx: UInt64.max - 7, rdx: 0x60008,
                dispatcher: &adapterDispatcher, memory: &adapterMemory
            )
            fatalError("FAIL: on-exit registration field-address overflow unexpectedly succeeded")
        } catch X64Sandbox.SandboxError.effectiveAddressOverflow {
            print("PASS: on-exit registration field-address overflow")
        } catch {
            fatalError("FAIL: on-exit registration field-address overflow returned unexpected error: \(error)")
        }
        var invalidCapacityMemory: (any X64MemoryAccess)? = try! X64VirtualMemory(baseAddress: 0x50000, size: 0x4000)
        let invalidCapacityEnvironment = PEGuestBootstrapEnvironment(
            fileTime: 1, threadID: 2, processID: 3, performanceCounter: 4,
            onExitArrayAddress: 0x52000, onExitArrayCapacity: -1
        )
        var invalidCapacityDispatcher = X64GuestImportDispatcher(environment: invalidCapacityEnvironment)
        do {
            _ = try invokeGuestStub(
                .initializeOnExitTable, rcx: 0x53000,
                dispatcher: &invalidCapacityDispatcher, memory: &invalidCapacityMemory
            )
            fatalError("FAIL: negative on-exit capacity unexpectedly succeeded")
        } catch X64Sandbox.SandboxError.invalidInitializerRange {
            print("PASS: negative on-exit capacity")
        } catch {
            fatalError("FAIL: negative on-exit capacity returned unexpected error: \(error)")
        }
        _ = try! invokeGuestStub(
            .crtAtexit, rcx: 0x61000, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterDispatcher.state.onExitCallbacks == [0x60000, 0x61000],
                "Guest _crt_atexit adapter did not retain its callback")

        adapterRegisters = try! invokeGuestStub(
            .errno, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == adapterEnvironment.errnoAddress,
                "Guest _errno adapter returned the wrong variable address")
        adapterDispatcher.state.errnoValue = -17
        _ = try! invokeGuestStub(
            .getErrno, rcx: 0x51008, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let errnoMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Guest errno memory was not retained")
        }
        let errnoOutput = try! errnoMemory.readUInt32(at: 0x51008)
        require(errnoOutput == UInt32(bitPattern: -17),
                "Guest _get_errno adapter did not write the current error value")
        _ = try! invokeGuestStub(
            .setErrno, rcx: UInt64(UInt32(bitPattern: -23)),
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterDispatcher.state.errnoValue == -23,
                "Guest _set_errno adapter did not update the current error value")
        guard let updatedErrnoMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Guest errno state was not retained")
        }
        let errnoVariable = try! updatedErrnoMemory.readUInt32(at: adapterEnvironment.errnoAddress)
        require(errnoVariable == UInt32(bitPattern: -23),
                "Guest _set_errno adapter did not synchronize the guest errno variable")

        _ = try! invokeGuestStub(
            .setUserMathErrorHandler, rcx: 0x62000,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterDispatcher.state.userMathErrorHandler == 0x62000,
                "Guest __setusermatherr adapter did not retain its handler pointer")
        adapterRegisters = try! invokeGuestStub(
            .configThreadLocale, rcx: 2, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == 0 && adapterDispatcher.state.threadLocaleMode == 2,
                "Guest _configthreadlocale adapter did not return the previous mode and update state")
        adapterRegisters = try! invokeGuestStub(
            .configThreadLocale, rcx: 1, dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == 2 && adapterDispatcher.state.threadLocaleMode == 1,
                "Guest _configthreadlocale adapter did not return the prior nonzero mode")
        adapterRegisters = try! invokeGuestStub(
            .registerAppStateChangeNotification,
            rcx: 0x70000, rdx: 0x71000, r8: 0x53020,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let appStateMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Guest app-state notification memory was not retained")
        }
        let appStateHandle = try! appStateMemory.readUInt64(at: 0x53020)
        require(adapterRegisters[0] == 0 && appStateHandle != 0 &&
                adapterDispatcher.state.registeredAppStateNotifications == [
                    X64GuestAppNotification(handle: appStateHandle, callback: 0x70000, context: 0x71000)
                ],
                "Guest RegisterAppStateChangeNotification did not store callback/context and write a synthetic handle")
        adapterRegisters = try! invokeGuestStub(
            .registerAppConstrainedChangeNotification,
            rcx: 0x72000, rdx: 0x71000, r8: 0x53028,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        guard let constrainedMemory = adapterMemory as? X64VirtualMemory else {
            fatalError("Guest constrained-state notification memory was not retained")
        }
        let constrainedHandle = try! constrainedMemory.readUInt64(at: 0x53028)
        require(adapterRegisters[0] == 0 && constrainedHandle != 0 &&
                constrainedHandle != appStateHandle &&
                adapterDispatcher.state.registeredAppConstrainedNotifications == [
                    X64GuestAppNotification(handle: constrainedHandle, callback: 0x72000, context: 0x71000)
                ],
                "Guest RegisterAppConstrainedChangeNotification did not create an independent notification handle")
        _ = try! invokeGuestStub(
            .unregisterAppStateChangeNotification, rcx: appStateHandle,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        _ = try! invokeGuestStub(
            .unregisterAppConstrainedChangeNotification, rcx: constrainedHandle,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterDispatcher.state.registeredAppStateNotifications.isEmpty &&
                adapterDispatcher.state.registeredAppConstrainedNotifications.isEmpty,
                "Guest app notification unregister adapters did not remove their handles")
        adapterRegisters = try! invokeGuestStub(
            .unregisterAppStateChangeNotification, rcx: appStateHandle,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == 0x8007_0057 &&
                adapterDispatcher.state.registeredAppStateNotifications.isEmpty,
                "Guest app-state notification unregister did not reject an unknown handle")
        adapterRegisters = try! invokeGuestStub(
            .unregisterAppConstrainedChangeNotification, rcx: constrainedHandle,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == 0x8007_0057 &&
                adapterDispatcher.state.registeredAppConstrainedNotifications.isEmpty,
                "Guest constrained-state notification unregister did not reject an unknown handle")
        adapterRegisters = try! invokeGuestStub(
            .registerAppStateChangeNotification,
            rcx: 0x70000, rdx: 0x71000, r8: 0,
            dispatcher: &adapterDispatcher, memory: &adapterMemory
        )
        require(adapterRegisters[0] == 0x8000_4003,
                "Guest app notification registration did not reject a null output handle pointer")

        // The first real Scarlett CRT initializer uses these exact Windows APIs.
        var syncBacking = try! X64VirtualMemory(baseAddress: 0x80000, size: 0x4000)
        let moduleNameBytes: [UInt8] = Array("api-ms-win-core-synch-l1-2-0.dll".utf16.flatMap {
            [UInt8(truncatingIfNeeded: $0), UInt8(truncatingIfNeeded: $0 >> 8)]
        }) + [UInt8(0), UInt8(0)]
        try! syncBacking.write(moduleNameBytes, at: 0x80100)
        try! syncBacking.write(Array("SleepConditionVariableCS".utf8) + [0], at: 0x80200)
        try! syncBacking.write(Array("WakeAllConditionVariable".utf8) + [0], at: 0x80240)
        try! syncBacking.write(Array("UnknownExport".utf8) + [0], at: 0x80280)
        let missingModuleBytes: [UInt8] = Array("missing-module.dll".utf16.flatMap {
            [UInt8(truncatingIfNeeded: $0), UInt8(truncatingIfNeeded: $0 >> 8)]
        }) + [UInt8(0), UInt8(0)]
        try! syncBacking.write(missingModuleBytes, at: 0x80380)
        var syncMemory: (any X64MemoryAccess)? = syncBacking
        var syncDispatcher = X64GuestImportDispatcher()
        let moduleHandleResult = try! invokeGuestStub(
            .getModuleHandleW, rcx: 0x80100,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        let syncModuleHandle = syncDispatcher.state.synchronizationModuleHandle
        require(moduleHandleResult[0] == syncModuleHandle,
                "GetModuleHandleW did not resolve the supplied synchronization API-set contract")

        let sleepProcResult = try! invokeGuestStub(
            .getProcAddress, rcx: syncModuleHandle, rdx: 0x80200,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        require(sleepProcResult[0] == X64GuestImportStub.sleepConditionVariableCS.guestAddress &&
                syncDispatcher.registered[sleepProcResult[0]] == .sleepConditionVariableCS,
                "GetProcAddress did not return a registered guest SleepConditionVariableCS thunk")
        let wakeProcResult = try! invokeGuestStub(
            .getProcAddress, rcx: syncModuleHandle, rdx: 0x80240,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        require(wakeProcResult[0] == X64GuestImportStub.wakeAllConditionVariable.guestAddress &&
                syncDispatcher.registered[wakeProcResult[0]] == .wakeAllConditionVariable,
                "GetProcAddress did not return a registered guest WakeAllConditionVariable thunk")

        let criticalSectionAddress: UInt64 = 0x80300
        let criticalSectionResult = try! invokeGuestStub(
            .initializeCriticalSectionAndSpinCount, rcx: criticalSectionAddress, rdx: 4_000,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        guard let syncMappedMemory = syncMemory as? X64VirtualMemory else {
            fatalError("Guest synchronization memory was not retained")
        }
        require(criticalSectionResult[0] == 1 &&
                (try! syncMappedMemory.readUInt32(at: criticalSectionAddress + 8)) == UInt32.max &&
                (try! syncMappedMemory.readUInt32(at: criticalSectionAddress + 12)) == 0 &&
                (try! syncMappedMemory.readUInt64(at: criticalSectionAddress + 32)) == 4_000,
                "InitializeCriticalSectionAndSpinCount did not initialize the x64 CRITICAL_SECTION layout")

        let eventResult = try! invokeGuestStub(
            .createEventW, rdx: 1, r8: 0,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        let eventHandle = eventResult[0]
        require(eventHandle != 0 && syncDispatcher.state.events[eventHandle] ==
                X64GuestEvent(handle: eventHandle, manualReset: true, signaled: false),
                "CreateEventW did not create a deterministic guest-only manual-reset event")

        let conditionAddress: UInt64 = 0x80400
        let sleepResult = try! invokeGuestStub(
            .sleepConditionVariableCS, rcx: conditionAddress,
            rdx: criticalSectionAddress, r8: 1_000,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        require(sleepResult[0] == 0 && syncDispatcher.state.lastError == 1_460,
                "Single-threaded SleepConditionVariableCS did not report its deterministic timeout")
        _ = try! invokeGuestStub(
            .wakeAllConditionVariable, rcx: conditionAddress,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        require(syncDispatcher.state.conditionVariableWakeGenerations[conditionAddress] == 1,
                "WakeAllConditionVariable did not advance the guest wake generation")

        let unknownProc = try! invokeGuestStub(
            .getProcAddress, rcx: syncModuleHandle, rdx: 0x80280,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        require(unknownProc[0] == 0 && syncDispatcher.state.lastError == 127,
                "GetProcAddress did not fail closed for an unknown export")
        let unknownModule = try! invokeGuestStub(
            .getModuleHandleW, rcx: 0x80380,
            dispatcher: &syncDispatcher, memory: &syncMemory
        )
        require(unknownModule[0] == 0 && syncDispatcher.state.lastError == 126,
                "GetModuleHandleW did not fail closed for an unknown module")

        var atexitMemory = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x20000)
        try! atexitMemory.writeUInt64(
            X64GuestImportStub.registerThreadLocalAtexitCallback.guestAddress,
            at: 0x40100
        )
        let atexitCode: [UInt8] = [
            0x48,0xB9,0x34,0x12,0,0,0,0,0,0,
            0xFF,0x15,0xF0,0,0,0,
            0xC3
        ]
        var atexitDispatcher = X64GuestImportDispatcher()
        atexitDispatcher.register(.registerThreadLocalAtexitCallback)
        let atexitResult = try! X64Sandbox.execute(
            atexitCode,
            memory: atexitMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x5FFF8,
            importDispatcher: atexitDispatcher
        )
        require(atexitResult[.rax] == 0 &&
                atexitDispatcher.registeredThreadLocalAtexitCallbacks == [0x1234],
                "Guest CRT atexit adapter did not retain the callback pointer")

        var commandLineMemory = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x20000)
        try! commandLineMemory.writeUInt64(
            X64GuestImportStub.getNarrowWinMainCommandLine.guestAddress,
            at: 0x40100
        )
        let commandLineEnvironment = PEGuestBootstrapEnvironment(
            fileTime: PEGuestBootstrapEnvironment.testEnvironment.fileTime,
            threadID: PEGuestBootstrapEnvironment.testEnvironment.threadID,
            processID: PEGuestBootstrapEnvironment.testEnvironment.processID,
            performanceCounter: PEGuestBootstrapEnvironment.testEnvironment.performanceCounter,
            commandLineAddress: 0x50080
        )
        var commandLineDispatcher = X64GuestImportDispatcher(environment: commandLineEnvironment)
        commandLineDispatcher.register(.getNarrowWinMainCommandLine)
        let commandLineResult = try! X64Sandbox.execute(
            [0xFF,0x15,0xFA,0,0,0,0xC3],
            memory: commandLineMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x5FFF8,
            importDispatcher: commandLineDispatcher
        )
        require(commandLineResult[.rax] == 0x50080,
                "Guest CRT command-line adapter did not return the guest command-line buffer")
        var argvMemory = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x20000)
        try! argvMemory.writeUInt64(X64GuestImportStub.getPArgv.guestAddress, at: 0x40100)
        let argvEnvironment = PEGuestBootstrapEnvironment(
            fileTime: PEGuestBootstrapEnvironment.testEnvironment.fileTime,
            threadID: PEGuestBootstrapEnvironment.testEnvironment.threadID,
            processID: PEGuestBootstrapEnvironment.testEnvironment.processID,
            performanceCounter: PEGuestBootstrapEnvironment.testEnvironment.performanceCounter,
            argvPointerVariableAddress: 0x50020,
            argcVariableAddress: 0x50030
        )
        var argvDispatcher = X64GuestImportDispatcher(environment: argvEnvironment)
        argvDispatcher.register(.getPArgv)
        let argvResult = try! X64Sandbox.execute(
            [0xFF,0x15,0xFA,0,0,0,0xC3],
            memory: argvMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x5FFF8,
            importDispatcher: argvDispatcher
        )
        require(argvResult[.rax] == 0x50020,
                "Guest CRT __p___argv adapter returned the wrong pointer variable")

        var argcMemory = try! X64VirtualMemory(baseAddress: 0x40000, size: 0x20000)
        try! argcMemory.writeUInt64(X64GuestImportStub.getPArgc.guestAddress, at: 0x40100)
        var argcDispatcher = X64GuestImportDispatcher(environment: argvEnvironment)
        argcDispatcher.register(.getPArgc)
        let argcResult = try! X64Sandbox.execute(
            [0xFF,0x15,0xFA,0,0,0,0xC3],
            memory: argcMemory,
            programBaseAddress: 0x40000,
            initialStackPointer: 0x5FFF8,
            importDispatcher: argcDispatcher
        )
        require(argcResult[.rax] == 0x50030,
                "Guest CRT __p___argc adapter returned the wrong integer variable")



        let cpuidVendor = try! X64Sandbox.execute([0x31,0xC0,0x31,0xC9,0x0F,0xA2,0xC3])
        require(cpuidVendor[.rbx] == 0x68747541 &&
                cpuidVendor[.rdx] == 0x69746E65 &&
                cpuidVendor[.rcx] == 0x444D4163 &&
                cpuidVendor[.rax] == 7,
                "CPUID leaf zero did not return the deterministic AMD guest identity")
        let cpuidLeafOne = try! X64Sandbox.execute([0xB8,1,0,0,0,0x31,0xC9,0x0F,0xA2,0xC3])
        require(cpuidLeafOne[.rax] == 0x00800F12 && (cpuidLeafOne[.rdx] & (1 << 15)) != 0,
                "CPUID leaf one did not return the conservative guest feature profile")

        let guestTimestamp = try! X64Sandbox.execute([0x0F,0x31,0xC3])
        let guestTSC = (guestTimestamp[.rdx] << 32) | guestTimestamp[.rax]
        require(guestTSC > 0,
                "RDTSC did not return a deterministic guest timestamp")

        let bitTestRegister = try! X64Sandbox.execute([
            0x48,0xB8,8,0,0,0,0,0,0,0,
            0x48,0xB9,3,0,0,0,0,0,0,0,
            0x48,0x0F,0xA3,0xC8,0xC3
        ])
        require(bitTestRegister.flags.carry,
                "BT register form did not set CF from the selected bit")
        let bitTestImmediate = try! X64Sandbox.execute([0xBB,0,2,0,0,0x0F,0xBA,0xE3,9,0xC3])
        require(bitTestImmediate.flags.carry,
                "BT immediate form did not set CF from the selected bit")

        // Exact process-attach instruction paths extracted from the supplied Scarlett
        // executable (SHA-256 e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993).
        // These exercise the real callbacks' early process-attach branches, not a synthetic RET stub.
        let suppliedTLSCallbackOne: [UInt8] = [0x83,0xFA,0x02,0x75,0x60,0x48,0x89,0x5C,0x24,0x08,0x57,0x48,0x83,0xEC,0x20,0x8B,0x0D,0x23,0xB6,0x82,0x01,0x65,0x48,0x8B,0x04,0x25,0x58,0x00,0x00,0x00,0x41,0xB8,0x08,0x00,0x00,0x00,0x48,0x8B,0x14,0xC8,0x42,0x80,0x3C,0x02,0x01,0x74,0x2C,0x42,0xC6,0x04,0x02,0x01,0x48,0x8D,0x1D,0x39,0x44,0x1B,0x01,0x48,0x8D,0x3D,0xAA,0x44,0x1B,0x01,0xEB,0x12,0x48,0x8B,0x03,0x48,0x85,0xC0,0x74,0x06,0xFF,0x15,0x12,0x21,0x1B,0x01,0x48,0x83,0xC3,0x08,0x48,0x3B,0xDF,0x75,0xE9,0x48,0x8B,0x5C,0x24,0x30,0x48,0x83,0xC4,0x20,0x5F,0xC3]
        let suppliedTLSCallbackTwo: [UInt8] = [0x48,0x8B,0xC4,0x48,0x89,0x58,0x08,0x48,0x89,0x68,0x10,0x48,0x89,0x70,0x18,0x48,0x89,0x78,0x20,0x41,0x56,0x48,0x83,0xEC,0x20,0x83,0xFA,0x03,0x74,0x04,0x85,0xD2,0x75,0x67,0x8B,0x0D,0x48,0x5C,0x82,0x01,0x65,0x48,0x8B,0x04,0x25,0x58,0x00,0x00,0x00,0xBD,0x10,0x00,0x00,0x00,0x4C,0x8B,0x34,0xC8,0x49,0x8B,0x3C,0x2E,0x48,0x85,0xFF,0x74,0x46,0x8B,0x1F,0x83,0xEB,0x01,0x78,0x22,0x48,0x63,0xF3,0x48,0x83,0xC6,0x02,0x48,0x8D,0x34,0xF7,0x48,0x8B,0x06,0x48,0x85,0xC0,0x74,0x06,0xFF,0x15,0x39,0xC7,0x1A,0x01,0x48,0x83,0xEE,0x08,0x83,0xEB,0x01,0x79,0xE9,0x48,0x8B,0x5F,0x08,0x48,0x85,0xDB,0x74,0x08,0x48,0x8B,0xCF,0xE8,0xC7,0xD6,0x95,0x00,0x49,0x89,0x1C,0x2E,0x48,0x8B,0xFB,0x48,0x85,0xDB,0x75,0xBA,0x48,0x8B,0x5C,0x24,0x30,0x48,0x8B,0x6C,0x24,0x38,0x48,0x8B,0x74,0x24,0x40,0x48,0x8B,0x7C,0x24,0x48,0x48,0x83,0xC4,0x20,0x41,0x5E,0xC3]
        let tlsStackBase: UInt64 = 0x700000
        let tlsStackPointer = tlsStackBase + 4_096 - 0x28
        let tlsStackMemory = try! X64VirtualMemory(baseAddress: tlsStackBase, size: 4_096)
        var tlsOneRegisters = Array(repeating: UInt64.zero, count: 16)
        tlsOneRegisters[X64Sandbox.Register.rcx.rawValue] = 0x140000000
        tlsOneRegisters[X64Sandbox.Register.rdx.rawValue] = 1 // DLL_PROCESS_ATTACH
        let tlsOneResult = try! X64Sandbox.execute(
            suppliedTLSCallbackOne,
            memory: tlsStackMemory,
            programBaseAddress: 0x1455DD4F4,
            initialStackPointer: tlsStackPointer,
            initialRegisters: tlsOneRegisters
        )
        require(tlsOneResult.stoppedByReturn && tlsOneResult[.rsp] == tlsStackPointer &&
                tlsOneResult.instructionsExecuted == 3,
                "Supplied Scarlett TLS callback 1 did not complete its actual process-attach path")

        var tlsTwoRegisters = Array(repeating: UInt64.zero, count: 16)
        tlsTwoRegisters[X64Sandbox.Register.rcx.rawValue] = 0x140000000
        tlsTwoRegisters[X64Sandbox.Register.rdx.rawValue] = 1 // DLL_PROCESS_ATTACH
        tlsTwoRegisters[X64Sandbox.Register.rbx.rawValue] = 0x1111222233334444
        tlsTwoRegisters[X64Sandbox.Register.rbp.rawValue] = 0x2222333344445555
        tlsTwoRegisters[X64Sandbox.Register.rsi.rawValue] = 0x3333444455556666
        tlsTwoRegisters[X64Sandbox.Register.rdi.rawValue] = 0x4444555566667777
        tlsTwoRegisters[X64Sandbox.Register.r14.rawValue] = 0x5555666677778888
        let tlsTwoResult = try! X64Sandbox.execute(
            suppliedTLSCallbackTwo,
            memory: tlsStackMemory,
            programBaseAddress: 0x1455E2EBC,
            initialStackPointer: tlsStackPointer,
            initialRegisters: tlsTwoRegisters
        )
        require(tlsTwoResult.stoppedByReturn && tlsTwoResult[.rsp] == tlsStackPointer &&
                tlsTwoResult[.rbx] == tlsTwoRegisters[X64Sandbox.Register.rbx.rawValue] &&
                tlsTwoResult[.rbp] == tlsTwoRegisters[X64Sandbox.Register.rbp.rawValue] &&
                tlsTwoResult[.rsi] == tlsTwoRegisters[X64Sandbox.Register.rsi.rawValue] &&
                tlsTwoResult[.rdi] == tlsTwoRegisters[X64Sandbox.Register.rdi.rawValue] &&
                tlsTwoResult[.r14] == tlsTwoRegisters[X64Sandbox.Register.r14.rawValue],
                "Supplied Scarlett TLS callback 2 did not restore its nonvolatile registers and stack on process attach")

        let subtractWithBorrow = try! X64Sandbox.execute([
            0xB8,8,0,0,0,0xB9,3,0,0,0,
            0x48,0x0F,0xA3,0xC8,0x1B,0xC1,0xC3
        ])
        require(subtractWithBorrow[.rax] == 4,
                "SBB did not subtract the incoming carry/borrow flag")

        let guestStackMemory = try! X64VirtualMemory(baseAddress: 0x7000, size: 256)
        let guestStackTop: UInt64 = 0x70F8
        let guestStackCall = try! X64Sandbox.execute([
            0xE8,0x01,0x00,0x00,0x00,0xC3,
            0xB8,0x2A,0,0,0,0xC3
        ], memory: guestStackMemory, programBaseAddress: 0x40000, initialStackPointer: guestStackTop)
        require(guestStackCall[.rax] == 42 && guestStackCall[.rsp] == guestStackTop,
                "Guest-memory CALL/RET did not preserve the guest stack pointer")
        let guestReturnAddress = try! guestStackCall.memory?.readUInt64(at: guestStackTop - 8)
        require(guestReturnAddress == 0x40005,
                "Guest-memory CALL did not store its absolute virtual return address on the guest stack")

        let guestStackPushPop = try! X64Sandbox.execute([
            0x48,0xB8,0x2A,0,0,0,0,0,0,0,0x50,0x48,0x31,0xC0,0x58,0xC3
        ], memory: guestStackMemory, programBaseAddress: 0x40000, initialStackPointer: guestStackTop)
        require(guestStackPushPop[.rax] == 42 && guestStackPushPop[.rsp] == guestStackTop,
                "Guest-memory PUSH/POP did not preserve register and stack state")

        // A bounded 16 MiB code window can branch across PE page boundaries.
        var crossPageCall = Array(repeating: UInt8(0x90), count: 5_000)
        let crossPageTarget = 4_500
        let crossPageDisplacement = Int32(crossPageTarget - 5)
        crossPageCall[0] = 0xE8
        for index in 0..<4 {
            crossPageCall[1 + index] = UInt8(truncatingIfNeeded: UInt32(bitPattern: crossPageDisplacement) >> (index * 8))
        }
        crossPageCall[5] = 0xC3
        crossPageCall[crossPageTarget] = 0xB8
        crossPageCall[crossPageTarget + 1] = 42
        crossPageCall[crossPageTarget + 2] = 0
        crossPageCall[crossPageTarget + 3] = 0
        crossPageCall[crossPageTarget + 4] = 0
        crossPageCall[crossPageTarget + 5] = 0xC3
        let crossPageResult = try! X64Sandbox.execute(crossPageCall)
        require(crossPageResult.stoppedByReturn && crossPageResult[.rax] == 42,
                "Interpreter did not follow a CALL/RET path across a 4 KiB code-page boundary")

        // SUB RAX, imm8 sets ZF when the result is zero.
        let immediateSub = try! X64Sandbox.execute([
            0x48,0xB8,5,0,0,0,0,0,0,0,
            0x48,0x83,0xE8,0x05,0xC3
        ])
        require(immediateSub.zeroFlag, "Immediate SUB did not set ZF")
        require(!immediateSub.flags.carry, "Immediate SUB reported an incorrect borrow")

        // CALL rel32 enters a function; RET resumes after CALL.
        let callReturn = try! X64Sandbox.execute([
            0x48,0xB8,1,0,0,0,0,0,0,0,
            0xE8,0x01,0x00,0x00,0x00,0xC3,
            0x48,0x83,0xC0,0x02,0xC3
        ])
        require(callReturn[.rax] == 3, "CALL/RET did not return to the caller")

        // FF /2 indirect CALL r/m64 through a register, returning to the caller.
        let indirectCall = try! X64Sandbox.execute([
            0x48,0xB8,0x10,0x00,0x04,0,0,0,0,0, // RAX = code base + 16
            0xFF,0xD0,                         // CALL RAX
            0xC3,0x90,0x90,0x90,
            0xB8,0x2A,0,0,0,0xC3
        ], programBaseAddress: 0x40000)
        require(indirectCall[.rax] == 42, "Register-indirect CALL/RET failed")

        // FF /4 indirect JMP r/m64 through a register.
        let indirectJump = try! X64Sandbox.execute([
            0x48,0xB8,0x0C,0x00,0x04,0,0,0,0,0,
            0xFF,0xE0,
            0xB8,0x2A,0,0,0,0xC3
        ], programBaseAddress: 0x40000)
        require(indirectJump[.rax] == 42, "Register-indirect JMP failed")

        // FF /2 RIP-relative memory CALL through a synthetic import-table slot.
        var indirectCallMemory = try! X64VirtualMemory(baseAddress: 0x50000, size: 8)
        try! indirectCallMemory.writeUInt64(0x4000C, at: 0x50000)
        let indirectMemoryCall = try! X64Sandbox.execute([
            0xFF,0x15,0xFA,0xFF,0x00,0x00, // CALL qword ptr [RIP + 0xFFFA]
            0xC3,0x90,0x90,0x90,0x90,0x90,
            0xB8,0x2A,0,0,0,0xC3
        ], memory: indirectCallMemory, programBaseAddress: 0x40000)
        require(indirectMemoryCall[.rax] == 42,
                "RIP-relative memory-indirect CALL failed")

        var externalCallMemory = try! X64VirtualMemory(baseAddress: 0x50000, size: 8)
        try! externalCallMemory.writeUInt64(0x60000, at: 0x50000)
        expectFailure("indirect memory CALL target outside synthetic code", bytes: [
            0xFF,0x15,0xFA,0xFF,0x00,0x00,
            0xC3,0x90,0x90,0x90,0x90,0x90,
            0xB8,0x2A,0,0,0,0xC3
        ], memory: externalCallMemory, programBaseAddress: 0x40000) { error in
            if case X64Sandbox.SandboxError.invalidBranchTarget = error { return true }
            return false
        }

        // FF /6 PUSH r/m64 supports register operands.
        let indirectPush = try! X64Sandbox.execute([
            0x48,0xB8,0x34,0x12,0,0,0,0,0,0,
            0xFF,0xF0,0x59,0xC3
        ])
        require(indirectPush[.rcx] == 0x1234, "Group-5 PUSH r/m64 failed")

        expectFailure("indirect CALL target outside synthetic code", bytes: [
            0x48,0xB8,0x00,0x00,0x05,0,0,0,0,0,
            0xFF,0xD0,0xC3
        ]) { error in
            if case X64Sandbox.SandboxError.invalidBranchTarget = error { return true }
            return false
        }

        // Nested calls must unwind in last-in, first-out order.
        let nestedCalls = try! X64Sandbox.execute([
            0xE8,0x01,0x00,0x00,0x00,0xC3,
            0xE8,0x01,0x00,0x00,0x00,0xC3,
            0x48,0xB8,0x2A,0,0,0,0,0,0,0,0xC3
        ])
        require(nestedCalls[.rax] == 42, "Nested CALL/RET sequence failed; RAX=\(nestedCalls[.rax]), instructions=\(nestedCalls.instructionsExecuted)")

        // Signed two-operand IMUL in 64-bit and 32-bit modes.
        let imul64 = try! X64Sandbox.execute([
            0x48,0xB8,0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, // RAX = -2
            0x48,0xBB,3,0,0,0,0,0,0,0,                       // RBX = 3
            0x48,0x0F,0xAF,0xC3,0xC3                           // IMUL RAX, RBX = -6
        ])
        require(imul64[.rax] == UInt64.max - 5 && !imul64.flags.overflow && !imul64.flags.carry,
                "64-bit signed IMUL result or overflow flags were incorrect")

        let imul32Overflow = try! X64Sandbox.execute([
            0xC7,0xC0,0xFF,0xFF,0xFF,0x7F, // EAX = INT32_MAX
            0xC7,0xC3,2,0,0,0,             // EBX = 2
            0x0F,0xAF,0xC3,0xC3             // IMUL EAX, EBX (truncated result, OF=1)
        ])
        require(imul32Overflow[.rax] == 0xFFFFFFFE &&
                imul32Overflow.flags.overflow && imul32Overflow.flags.carry,
                "32-bit signed IMUL truncation or overflow flags were incorrect")

        // Three-operand IMUL with signed imm8 and imm32 values.
        let imulImmediate8 = try! X64Sandbox.execute([
            0x48,0xBB,3,0,0,0,0,0,0,0,
            0x48,0x6B,0xC3,0xFE, // IMUL RAX, RBX, -2
            0xC3
        ])
        require(imulImmediate8[.rax] == UInt64.max - 5 && !imulImmediate8.flags.overflow,
                "64-bit IMUL imm8 result or flags were incorrect")

        let imulImmediate32 = try! X64Sandbox.execute([
            0xC7,0xC0,0xFF,0xFF,0xFF,0x7F,
            0x69,0xC8,2,0,0,0, // IMUL ECX, EAX, 2
            0xC3
        ])
        require(imulImmediate32[.rcx] == 0xFFFFFFFE &&
                imulImmediate32.flags.overflow && imulImmediate32.flags.carry,
                "32-bit IMUL imm32 truncation or overflow flags were incorrect")

        var imulMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! imulMemory.writeUInt64(5, at: 0x12000)
        let imulMemoryResult = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x69,0x03,2,0,0,0, // IMUL RAX, [RBX], 2
            0xC3
        ], memory: imulMemory)
        require(imulMemoryResult[.rax] == 10,
                "64-bit three-operand IMUL with a mapped-memory source failed")

        expectFailure("memory-form IMUL is not implemented", bytes: [
            0x48,0x0F,0xAF,0x03,0xC3
        ]) { error in
            if case X64Sandbox.SandboxError.unsupportedAddressingMode = error { return true }
            return false
        }

        // Near JZ (0F 84 rel32) must select the second result.
        let nearConditional = try! X64Sandbox.execute([
            0x48,0xB8,9,0,0,0,0,0,0,0,
            0x48,0xBB,9,0,0,0,0,0,0,0,
            0x48,0x39,0xD8,
            0x0F,0x84,0x0B,0,0,0,
            0x48,0xB8,1,0,0,0,0,0,0,0,0xC3,
            0x48,0xB8,2,0,0,0,0,0,0,0,0xC3
        ])
        require(nearConditional[.rax] == 2, "Near JZ rel32 failed")

        // Near JMP rel32 skips a complete instruction and its RET.
        let nearJump = try! X64Sandbox.execute([
            0xE9,0x0B,0,0,0,
            0x48,0xB8,1,0,0,0,0,0,0,0,0xC3,
            0x48,0xB8,2,0,0,0,0,0,0,0,0xC3
        ])
        require(nearJump[.rax] == 2, "Near JMP rel32 failed")

        // 32-bit register MOV zero-extends into the modeled 64-bit register.
        let mov32Registers = try! X64Sandbox.execute([
            0x48,0xBB,0x2A,0,0,0,0xFF,0xFF,0xFF,0xFF,
            0x89,0xD8,       // MOV EAX, EBX
            0x8B,0xC8,       // MOV ECX, EAX
            0xC3
        ])
        require(mov32Registers[.rax] == 42 && mov32Registers[.rcx] == 42,
                "32-bit register MOV did not zero-extend")

        // 32-bit memory MOV transfers only four bytes.
        let mov32MemoryProgram: [UInt8] = [
            0x48,0xB8,0x01,0xEF,0xCD,0xAB,0x78,0x56,0x34,0x12,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x89,0x03,             // MOV [RBX], EAX
            0x8B,0x0B,             // MOV ECX, [RBX]
            0xC3
        ]
        let mov32Memory = try! X64VirtualMemory(baseAddress: 0x12000, size: 32)
        let mov32MemoryResult = try! X64Sandbox.execute(mov32MemoryProgram, memory: mov32Memory)
        require(mov32MemoryResult[.rcx] == 0xABCDEF01, "32-bit memory MOV loaded incorrect value")
        require(try! mov32MemoryResult.memory!.readUInt32(at: 0x12000) == 0xABCDEF01,
                "32-bit memory MOV wrote incorrect width")

        // B8+rd immediate MOV supports 16-bit, 32-bit, 64-bit and REX.B register forms.
        let mov32ImmediateB8 = try! X64Sandbox.execute([0xB8,0x78,0x56,0x34,0x12,0xC3])
        require(mov32ImmediateB8[.rax] == 0x12345678, "B8 imm32 did not zero-extend")

        let mov16ImmediateB8 = try! X64Sandbox.execute([
            0x48,0xB8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,
            0x66,0xB8,0x34,0x12,
            0xC3
        ])
        require(mov16ImmediateB8[.rax] == 0x1122334455661234,
                "66 B8 imm16 did not preserve upper register bits")

        let movR11Immediate = try! X64Sandbox.execute([
            0x41,0xBB,0x78,0x56,0x34,0x12,0xC3
        ])
        require(movR11Immediate[.r11] == 0x12345678, "REX.B B8 immediate register selection failed")

        // C7 /0 MOV r64, imm32 sign-extends; 32-bit form zero-extends.
        let movSignExtended = try! X64Sandbox.execute([
            0x48,0xC7,0xC0,0xFF,0xFF,0xFF,0xFF,0xC3
        ])
        require(movSignExtended[.rax] == UInt64.max, "C7 64-bit immediate did not sign-extend")
        let mov32Immediate = try! X64Sandbox.execute([
            0xC7,0xC0,0x78,0x56,0x34,0x12,0xC3
        ])
        require(mov32Immediate[.rax] == 0x12345678, "C7 32-bit immediate MOV failed")

        // C7 /0 stores a sign-extended immediate into a bounded memory region.
        let movImmediateMemoryProgram: [UInt8] = [
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0xC7,0x03,0xFF,0xFF,0xFF,0xFF,
            0xC3
        ]
        let movImmediateMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 32)
        let movImmediateMemoryResult = try! X64Sandbox.execute(movImmediateMemoryProgram, memory: movImmediateMemory)
        require(try! movImmediateMemoryResult.memory!.readUInt64(at: 0x12000) == UInt64.max,
                "C7 memory immediate did not write the sign-extended value")

        // OR, AND, TEST and immediate bitwise operations.
        let bitwiseProgram = try! X64Sandbox.execute([
            0x48,0xB8,0x0F,0,0,0,0,0,0,0,
            0x48,0xBB,0x03,0,0,0,0,0,0,0,
            0x48,0x09,0xD8,       // OR RAX, RBX -> 15
            0x48,0x21,0xD8,       // AND RAX, RBX -> 3
            0x48,0x85,0xD8,       // TEST RAX, RBX -> ZF clear
            0x48,0x83,0xE8,0x03,  // SUB RAX, 3 -> 0
            0x48,0x83,0xC8,0x04,  // OR RAX, 4 -> 4
            0x48,0x83,0xE0,0x06,  // AND RAX, 6 -> 4
            0xC3
        ])
        require(bitwiseProgram[.rax] == 4 && !bitwiseProgram.zeroFlag,
                "Register/immediate bitwise operations failed")

        let testZero = try! X64Sandbox.execute([
            0x48,0xB8,1,0,0,0,0,0,0,0,
            0x48,0xBB,2,0,0,0,0,0,0,0,
            0x48,0x85,0xD8,0xC3
        ])
        require(testZero.zeroFlag, "TEST did not set ZF when the bitwise result was zero")

        // 32-bit ADD and immediate SUB wrap at 32 bits and set flags.
        let arithmetic32 = try! X64Sandbox.execute([
            0xC7,0xC0,0xFF,0xFF,0xFF,0x7F, // MOV EAX, 0x7fffffff
            0xC7,0xC3,1,0,0,0,             // MOV EBX, 1
            0x01,0xD8,                     // ADD EAX, EBX -> 0x80000000
            0x83,0xE8,0x01,                // SUB EAX, 1 -> 0x7fffffff
            0xC3
        ])
        require(arithmetic32[.rax] == 0x7FFFFFFF && arithmetic32.flags.overflow && !arithmetic32.flags.sign,
                "32-bit arithmetic width or flags were incorrect: RAX=\(String(arithmetic32[.rax], radix: 16)) OF=\(arithmetic32.flags.overflow) SF=\(arithmetic32.flags.sign)")

        let arithmetic32Overflow = try! X64Sandbox.execute([
            0xC7,0xC0,0xFF,0xFF,0xFF,0x7F,
            0x83,0xC0,0x01,
            0xC3
        ])
        require(arithmetic32Overflow[.rax] == 0x80000000 &&
                arithmetic32Overflow.flags.overflow && arithmetic32Overflow.flags.sign,
                "32-bit immediate ADD did not report signed overflow")

        // SHL, SHR and arithmetic SAR are bounded to the selected operand width.
        let shiftProgram = try! X64Sandbox.execute([
            0x48,0xB8,3,0,0,0,0,0,0,0,
            0x48,0xC1,0xE0,2,       // SHL RAX, 2 -> 12
            0x48,0xC1,0xE8,1,       // SHR RAX, 1 -> 6
            0x48,0xC7,0xC3,0xF8,0xFF,0xFF,0xFF, // RBX = -8
            0x48,0xC1,0xFB,1,       // SAR RBX, 1 -> -4
            0xC3
        ])
        require(shiftProgram[.rax] == 6 && shiftProgram[.rbx] == UInt64.max - 3,
                "SHL/SHR/SAR register operations failed")

        let shift32 = try! X64Sandbox.execute([
            0xC7,0xC0,0x01,0,0,0,
            0xC1,0xE0,0x1F,
            0xC3
        ])
        require(shift32[.rax] == 0x80000000 && shift32.flags.sign,
                "32-bit SHL did not preserve operand width")

        // PUSH sign-extended imm8 and imm32 values onto the bounded interpreter stack.
        let pushImmediate8 = try! X64Sandbox.execute([0x6A,0xFF,0x58,0xC3])
        require(pushImmediate8[.rax] == UInt64.max, "PUSH imm8 did not sign-extend")
        let pushImmediate32 = try! X64Sandbox.execute([
            0x68,0x78,0x56,0x34,0x12,0x5B,0xC3
        ])
        require(pushImmediate32[.rbx] == 0x12345678, "PUSH imm32 did not preserve its value")

        // Group-1 immediate arithmetic reads/writes 32-bit and 64-bit mapped memory.
        var immediateArithmeticMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 32)
        try! immediateArithmeticMemory.writeUInt64(10, at: 0x12000)
        try! immediateArithmeticMemory.writeUInt32(0x7FFFFFFF, at: 0x12008)
        let immediateArithmeticResult = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x83,0x03,0x05,       // ADD qword [RBX], 5
            0x48,0x83,0x3B,0x0F,       // CMP qword [RBX], 15
            0x83,0x43,0x08,0x02,       // ADD dword [RBX+8], 2
            0xC3
        ], memory: immediateArithmeticMemory)
        require(try! immediateArithmeticResult.memory!.readUInt64(at: 0x12000) == 15 &&
                (try! immediateArithmeticResult.memory!.readUInt32(at: 0x12008)) == 0x80000001 &&
                immediateArithmeticResult.flags.sign && immediateArithmeticResult.flags.overflow,
                "Immediate arithmetic memory operands or flags failed")

        // INC/DEC wrap at operand width and preserve CF.
        let incDec32 = try! X64Sandbox.execute([
            0xC7,0xC0,0xFF,0xFF,0xFF,0x7F,
            0xFF,0xC0, // INC EAX -> 0x80000000, OF=1
            0xFF,0xC8, // DEC EAX -> 0x7fffffff, OF=1
            0xC3
        ])
        require(incDec32[.rax] == 0x7FFFFFFF && incDec32.flags.overflow && !incDec32.flags.sign,
                "32-bit INC/DEC width or overflow flags failed")

        var incDecMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! incDecMemory.writeUInt64(4, at: 0x12000)
        let incDecMemoryResult = try! X64Sandbox.execute([
            0x48,0xB8,0,0,0,0,0,0,0,0,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x39,0xD8, // CMP RAX,RBX sets CF
            0x48,0xFF,0x03, // INC qword [RBX]
            0x48,0xFF,0x0B, // DEC qword [RBX]
            0xC3
        ], memory: incDecMemory)
        require(try! incDecMemoryResult.memory!.readUInt64(at: 0x12000) == 4 &&
                incDecMemoryResult.flags.carry,
                "Memory INC/DEC failed or incorrectly modified CF")

        // Group-3 TEST/NOT/NEG update only their architecturally defined flags.
        let negNot64 = try! X64Sandbox.execute([
            0x48,0xC7,0xC0,1,0,0,0,
            0x48,0xF7,0xD8, // NEG RAX
            0x48,0xF7,0xD0, // NOT RAX
            0xC3
        ])
        require(negNot64[.rax] == 0 && negNot64.flags.carry && negNot64.flags.sign,
                "64-bit NEG/NOT result or flag preservation failed")

        let negOverflow32 = try! X64Sandbox.execute([
            0xC7,0xC0,0,0,0,0x80,
            0xF7,0xD8,
            0xC3
        ])
        require(negOverflow32[.rax] == 0x80000000 &&
                negOverflow32.flags.overflow && negOverflow32.flags.carry,
                "32-bit NEG minimum-value overflow failed")

        let testImmediate = try! X64Sandbox.execute([
            0xB8,0xF0,0,0,0,
            0xF7,0xC0,0x0F,0,0,0,
            0xC3
        ])
        require(testImmediate[.rax] == 0xF0 && testImmediate.flags.zero,
                "TEST immediate changed its operand or failed to set ZF")

        var negMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! negMemory.writeUInt64(1, at: 0x12000)
        let negMemoryResult = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0xF7,0x1B,
            0xC3
        ], memory: negMemory)
        require(try! negMemoryResult.memory!.readUInt64(at: 0x12000) == UInt64.max,
                "NEG mapped-memory writeback failed")

        // FE byte INC/DEC wrap at 8 bits, set OF/SF, and preserve CF.
        let incDecByte = try! X64Sandbox.execute([
            0xB8,0x7F,0,0,0,
            0xFE,0xC0, // INC AL -> 0x80
            0xFE,0xC8, // DEC AL -> 0x7F
            0xC3
        ])
        require(incDecByte[.rax] == 0x7F && incDecByte.flags.overflow && !incDecByte.flags.sign,
                "Byte INC/DEC overflow or width semantics failed")

        var incDecByteMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! incDecByteMemory.writeUInt8(0x7F, at: 0x12000)
        let incDecByteMemoryResult = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0xFE,0x03,
            0xFE,0x0B,
            0xC3
        ], memory: incDecByteMemory)
        require(try! incDecByteMemoryResult.memory!.readUInt8(at: 0x12000) == 0x7F,
                "Byte INC/DEC mapped-memory writeback failed")

        // Byte-width F6 TEST/NOT/NEG supports register and mapped-memory operands.
        let byteTest = try! X64Sandbox.execute([
            0xB8,0xF0,0,0,0,
            0xF6,0xC0,0x0F,
            0xC3
        ])
        require(byteTest[.rax] == 0xF0 && byteTest.flags.zero,
                "F6 TEST byte modified its source or missed ZF")

        let byteNeg = try! X64Sandbox.execute([
            0xB8,0x80,0,0,0,
            0xF6,0xD8,
            0xC3
        ])
        require(byteNeg[.rax] == 0x80 && byteNeg.flags.overflow && byteNeg.flags.carry,
                "F6 NEG byte overflow/borrow flags failed")

        var byteNegMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! byteNegMemory.writeUInt8(1, at: 0x12000)
        let byteNegMemoryResult = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0xF6,0x1B,
            0xC3
        ], memory: byteNegMemory)
        require(try! byteNegMemoryResult.memory!.readUInt8(at: 0x12000) == 0xFF,
                "F6 NEG byte memory writeback failed")

        // CMOVcc conditionally updates register and memory-source destinations.
        let cmovRegisters = try! X64Sandbox.execute([
            0xB8,5,0,0,0,
            0xBB,5,0,0,0,
            0x39,0xD8,
            0x0F,0x44,0xCB, // CMOVE ECX, EBX
            0x0F,0x45,0xD3, // CMOVNE EDX, EBX (not taken)
            0xC3
        ])
        require(cmovRegisters[.rcx] == 5 && cmovRegisters[.rdx] == 0,
                "CMOVcc register condition handling failed")

        var cmovMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! cmovMemory.writeUInt32(42, at: 0x12000)
        let cmovMemoryResult = try! X64Sandbox.execute([
            0xB8,1,0,0,0,
            0xBB,1,0,0,0,
            0x39,0xD8,
            0x48,0xBF,0x00,0x20,0x01,0,0,0,0,0,
            0x0F,0x44,0x17, // CMOVE EDX, dword [RDI]
            0xC3
        ], memory: cmovMemory)
        require(cmovMemoryResult[.rdx] == 42, "CMOVcc mapped-memory source failed")

        // SETcc writes a one-byte boolean from modeled condition flags.
        let setccRegisters = try! X64Sandbox.execute([
            0xB8,1,0,0,0,
            0xBB,1,0,0,0,
            0x39,0xD8,       // CMP EAX, EBX -> ZF=1
            0x0F,0x94,0xC0, // SETE AL -> 1
            0x0F,0x95,0xC3, // SETNE BL -> 0
            0xC3
        ])
        require(setccRegisters[.rax] == 1 && setccRegisters[.rbx] == 0,
                "SETcc register condition results failed")

        var setccMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        let setccMemoryResult = try! X64Sandbox.execute([
            0xB8,0,0,0,0,
            0xBB,1,0,0,0,
            0x39,0xD8,       // CMP EAX, EBX -> CF=1
            0x48,0xBA,0x00,0x20,0x01,0,0,0,0,0,
            0x0F,0x92,0x02, // SETB byte [RDX]
            0xC3
        ], memory: setccMemory)
        require(try! setccMemoryResult.memory!.readUInt8(at: 0x12000) == 1,
                "SETB mapped-memory write failed")

        // ADC consumes the incoming carry for register and mapped-memory operands.
        let adc32 = try! X64Sandbox.execute([
            0xB8,0,0,0,0,          // EAX = 0
            0xBB,1,0,0,0,          // EBX = 1
            0x39,0xD8,             // CMP EAX,EBX -> CF=1
            0x11,0xD8,             // ADC EAX,EBX -> 2
            0xC3
        ])
        require(adc32[.rax] == 2 && !adc32.flags.carry && !adc32.flags.zero,
                "32-bit register ADC did not consume carry-in")

        let adc64 = try! X64Sandbox.execute([
            0x48,0xB8,0,0,0,0,0,0,0,0,
            0x48,0xBB,1,0,0,0,0,0,0,0,
            0x48,0x39,0xD8,       // CMP RAX,RBX -> CF=1
            0x48,0x13,0xC3,       // ADC RAX,RBX -> 2
            0xC3
        ])
        require(adc64[.rax] == 2, "64-bit register-destination ADC failed")

        let adcOverflow = try! X64Sandbox.execute([
            0xB8,0xFF,0xFF,0xFF,0x7F, // EAX = INT32_MAX
            0xBB,0,0,0,0,
            0xB9,0,0,0,0,
            0xBA,1,0,0,0,
            0x39,0xD1,             // CMP ECX,EDX -> CF=1
            0x11,0xD8,             // ADC EAX,EBX -> INT32_MIN
            0xC3
        ])
        require(adcOverflow[.rax] == 0x80000000 && adcOverflow.flags.overflow &&
                adcOverflow.flags.sign && !adcOverflow.flags.carry,
                "32-bit ADC signed overflow or flags failed")

        var adcMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! adcMemory.writeUInt64(1, at: 0x12000)
        let adcMemoryResult = try! X64Sandbox.execute([
            0xB8,0,0,0,0,
            0xB9,1,0,0,0,
            0x39,0xC8,             // CMP EAX,ECX -> CF=1
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x11,0x03,        // ADC qword [RBX],RAX -> 2
            0xC3
        ], memory: adcMemory)
        require(try! adcMemoryResult.memory!.readUInt64(at: 0x12000) == 2,
                "64-bit mapped-memory ADC failed")

        var adcSourceMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! adcSourceMemory.writeUInt64(1, at: 0x12000)
        let adcSourceResult = try! X64Sandbox.execute([
            0xB8,0,0,0,0,
            0xB9,0,0,0,0,
            0xBA,1,0,0,0,
            0x39,0xD1,             // CMP ECX,EDX -> CF=1
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x13,0x03,        // ADC RAX,qword [RBX] -> 2
            0xC3
        ], memory: adcSourceMemory)
        let adcSourceMemoryAfter = try! adcSourceResult.memory!.readUInt64(at: 0x12000)
        require(adcSourceResult[.rax] == 2 && adcSourceMemoryAfter == 1,
                "64-bit register-destination ADC memory source failed")

        var sbbSourceMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! sbbSourceMemory.writeUInt64(1, at: 0x12000)
        let sbbSourceResult = try! X64Sandbox.execute([
            0x48,0xB8,3,0,0,0,0,0,0,0,
            0xB9,0,0,0,0,
            0xBA,1,0,0,0,
            0x39,0xD1,             // CMP ECX,EDX -> CF=1
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x1B,0x03,        // SBB RAX,qword [RBX] -> 1
            0xC3
        ], memory: sbbSourceMemory)
        let sbbSourceMemoryAfter = try! sbbSourceResult.memory!.readUInt64(at: 0x12000)
        require(sbbSourceResult[.rax] == 1 && sbbSourceMemoryAfter == 1,
                "64-bit register-destination SBB memory source failed")

        // LEAVE restores the saved frame pointer and discards local/pushed frame contents.
        let leaveInternal = try! X64Sandbox.execute([
            0x48,0xBD,0x77,0x07,0,0,0,0,0,0, // RBP = 0x777
            0x55,                         // PUSH RBP
            0x48,0x8B,0xEC,                // MOV RBP,RSP
            0x48,0x83,0xEC,0x20,           // SUB RSP,0x20
            0x53,                         // PUSH RBX (discarded by LEAVE)
            0xC9,                         // LEAVE
            0xC3
        ])
        require(leaveInternal[.rbp] == 0x777 && leaveInternal[.rsp] == 2048,
                "LEAVE internal-stack frame restoration failed")

        var leaveMemory = try! X64VirtualMemory(baseAddress: 0x1000, size: 0x1000)
        let leaveGuest = try! X64Sandbox.execute([
            0x48,0xBD,0x77,0x07,0,0,0,0,0,0,
            0x55,
            0x48,0x8B,0xEC,
            0x48,0x83,0xEC,0x20,
            0x53,
            0xC9,
            0xC3
        ], memory: leaveMemory, initialStackPointer: 0x1800)
        require(leaveGuest[.rbp] == 0x777 && leaveGuest[.rsp] == 0x1800,
                "LEAVE guest-memory frame restoration failed")

        // One-operand byte MUL writes the complete product to AX.
        let mul8 = try! X64Sandbox.execute([
            0xB8,0x10,0,0,0,
            0xB3,0x10,
            0xF6,0xE3,             // MUL BL
            0xC3
        ])
        require((mul8[.rax] & 0xFFFF) == 0x0100 && mul8.flags.carry && mul8.flags.overflow,
                "8-bit unsigned MUL did not write AX or report overflow")

        let imul8 = try! X64Sandbox.execute([
            0xB8,0xFE,0,0,0,
            0xB3,3,
            0xF6,0xEB,             // IMUL BL
            0xC3
        ])
        require((imul8[.rax] & 0xFFFF) == 0xFFFA &&
                !imul8.flags.carry && !imul8.flags.overflow,
                "8-bit signed IMUL result or overflow flags were incorrect")

        // 32-bit unsigned and signed products populate EDX:EAX.
        let mul32 = try! X64Sandbox.execute([
            0xB8,0xFF,0xFF,0xFF,0xFF,
            0xBB,2,0,0,0,
            0xF7,0xE3,             // MUL EBX
            0xC3
        ])
        require(mul32[.rax] == 0xFFFF_FFFE && mul32[.rdx] == 1 &&
                mul32.flags.carry && mul32.flags.overflow,
                "32-bit unsigned MUL did not populate EDX:EAX")

        let imul32 = try! X64Sandbox.execute([
            0xB8,0xFF,0xFF,0xFF,0x7F,
            0xBB,2,0,0,0,
            0xF7,0xEB,             // IMUL EBX
            0xC3
        ])
        require(imul32[.rax] == 0xFFFF_FFFE && imul32[.rdx] == 0 &&
                imul32.flags.carry && imul32.flags.overflow,
                "32-bit signed IMUL overflow or high-half result was incorrect")

        // A memory source is decoded through the same bounded guest address space.
        var mulMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! mulMemory.writeUInt32(7, at: 0x12000)
        let mulMemoryResult = try! X64Sandbox.execute([
            0xB8,3,0,0,0,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0xF7,0x23,             // MUL dword [RBX]
            0xC3
        ], memory: mulMemory)
        require(mulMemoryResult[.rax] == 21 && mulMemoryResult[.rdx] == 0,
                "32-bit MUL with mapped-memory source failed")

        // 64-bit full-width multiply supports unsigned and signed operands.
        let mul64 = try! X64Sandbox.execute([
            0x48,0xB8,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
            0xBB,2,0,0,0,
            0x48,0xF7,0xE3,        // MUL RBX
            0xC3
        ])
        require(mul64[.rax] == UInt64.max - 1 && mul64[.rdx] == 1 &&
                mul64.flags.carry && mul64.flags.overflow,
                "64-bit unsigned MUL full-width result was incorrect")

        let oneOperandIMUL64 = try! X64Sandbox.execute([
            0x48,0xC7,0xC0,0xFE,0xFF,0xFF,0xFF, // RAX = -2
            0xBB,3,0,0,0,
            0x48,0xF7,0xEB,        // IMUL RBX
            0xC3
        ])
        require(oneOperandIMUL64[.rax] == UInt64.max - 5 && oneOperandIMUL64[.rdx] == UInt64.max &&
                !oneOperandIMUL64.flags.carry && !oneOperandIMUL64.flags.overflow,
                "64-bit signed IMUL full-width result or flags were incorrect")

        // CBW, CWDE, and CDQE sign-extend AL/AX/EAX into the accumulator.
        let cbw = try! X64Sandbox.execute([
            0x48,0xB8,0x80,0x00,0x66,0x55,0x44,0x33,0x22,0x11,
            0x66,0x98,              // CBW: AX = FFFF:FF80
            0xC3
        ])
        require(cbw[.rax] == 0x112233445566FF80,
                "CBW did not sign-extend AL into AX while preserving upper bits")

        let cwde = try! X64Sandbox.execute([
            0x48,0xB8,0x01,0x80,0,0,0,0,0,0,
            0x98,                   // CWDE: EAX = FFFF8001, then zero-extend RAX
            0xC3
        ])
        require(cwde[.rax] == 0x00000000FFFF8001,
                "CWDE did not sign-extend AX into EAX")

        let cdqe = try! X64Sandbox.execute([
            0xB8,1,0,0,0x80,         // EAX = 0x80000001 (four-byte immediate)
            0x48,0x98,              // CDQE
            0xC3
        ])
        require(cdqe[.rax] == 0xFFFFFFFF80000001,
                "CDQE did not sign-extend EAX into RAX")

        // CWD, CDQ, and CQO create the high half of a signed dividend.
        let cwd = try! X64Sandbox.execute([
            0x48,0xB8,0x00,0x80,0x66,0x55,0x44,0x33,0x22,0x11,
            0x48,0xBA,0x00,0x00,0x66,0x55,0x44,0x33,0x22,0x11,
            0x66,0x99,              // CWD: replace DX with FFFF, preserve upper RDX
            0xC3
        ])
        require(cwd[.rdx] == 0x112233445566FFFF,
                "CWD did not sign-extend AX into DX")

        let cdq = try! X64Sandbox.execute([
            0xB8,0,0,0,0x80,        // EAX = 0x80000000
            0x99,                   // CDQ: EDX = FFFFFFFF
            0xC3
        ])
        require(cdq[.rdx] == 0xFFFF_FFFF,
                "CDQ did not sign-extend EAX into EDX")

        let cqo = try! X64Sandbox.execute([
            0x48,0xB8,0,0,0,0,0,0,0,0x80,
            0x48,0x99,              // CQO: RDX = FFFFFFFFFFFFFFFF
            0xC3
        ])
        require(cqo[.rdx] == UInt64.max,
                "CQO did not sign-extend RAX into RDX")

        // Signed overflow: INT64_MAX + 1 wraps to INT64_MIN.
        let signedOverflow = try! X64Sandbox.execute([
            0x48,0xB8,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x7F,
            0x48,0x83,0xC0,0x01,0xC3
        ])
        require(signedOverflow.flags.overflow && signedOverflow.flags.sign,
                "ADD did not report signed overflow/sign")

        // JB must branch when an unsigned subtraction borrows.
        let carryBranch = try! X64Sandbox.execute([
            0x48,0xB8,0,0,0,0,0,0,0,0,
            0x48,0xBB,1,0,0,0,0,0,0,0,
            0x48,0x39,0xD8,0x72,0x0B,
            0x48,0xB8,1,0,0,0,0,0,0,0,0xC3,
            0x48,0xB8,2,0,0,0,0,0,0,0,0xC3
        ])
        require(carryBranch[.rax] == 2, "JB did not take the unsigned-below branch")


        expectFailure("empty input", bytes: []) { error in
            if case X64Sandbox.SandboxError.emptyProgram = error { return true }
            return false
        }
        expectFailure("truncated MOV immediate", bytes: [0x48, 0xB8, 0x01]) { error in
            if case X64Sandbox.SandboxError.truncatedInstruction = error { return true }
            return false
        }
        expectFailure("unsupported instruction", bytes: [0xCC]) { error in
            if case X64Sandbox.SandboxError.unsupportedInstruction = error { return true }
            return false
        }

        expectFailure("unsupported 16-bit arithmetic override", bytes: [0x66,0x01,0xC0,0xC3]) { error in
            if case X64Sandbox.SandboxError.unsupportedInstruction = error { return true }
            return false
        }
        expectFailure("unsupported 16-bit IMUL override", bytes: [0x66,0x0F,0xAF,0xC0,0xC3]) { error in
            if case X64Sandbox.SandboxError.unsupportedInstruction = error { return true }
            return false
        }
        expectFailure("missing RET", bytes: [0x90]) { error in
            if case X64Sandbox.SandboxError.missingReturn = error { return true }
            return false
        }
        expectFailure("stack underflow", bytes: [0x58, 0xC3]) { error in
            if case X64Sandbox.SandboxError.stackUnderflow = error { return true }
            return false
        }
        expectFailure("truncated CALL", bytes: [0xE8,0x01,0x00]) { error in
            if case X64Sandbox.SandboxError.truncatedInstruction = error { return true }
            return false
        }
        expectFailure("out-of-range CALL", bytes: [0xE8,0x7F,0x00,0x00,0x00,0xC3]) { error in
            if case X64Sandbox.SandboxError.invalidBranchTarget = error { return true }
            return false
        }
        expectFailure("call-depth limit", bytes: [0xE8,0xFB,0xFF,0xFF,0xFF]) { error in
            if case X64Sandbox.SandboxError.callStackOverflow = error { return true }
            return false
        }
        // PF is even parity of the low result byte and drives short/near Jcc.
        let parityShortTaken = try! X64Sandbox.execute([
            0x31,0xC0,             // XOR EAX,EAX -> PF=1
            0x7A,0x05,             // JP over MOV EAX,1
            0xB8,1,0,0,0,
            0xC3
        ])
        require(parityShortTaken[.rax] == 0 && parityShortTaken.flags.parity,
                "JP did not take the even-parity short branch")

        let parityShortNotTaken = try! X64Sandbox.execute([
            0xB8,1,0,0,0,
            0x83,0xE0,0x01,        // AND EAX,1 -> PF=0
            0x7B,0x05,             // JNP over MOV EAX,2
            0xB8,2,0,0,0,
            0xC3
        ])
        require(parityShortNotTaken[.rax] == 1 && !parityShortNotTaken.flags.parity,
                "JNP did not take the odd-parity short branch")

        let parityNearTaken = try! X64Sandbox.execute([
            0x31,0xC0,
            0x0F,0x8A,0x05,0,0,0, // JP over MOV EAX,3
            0xB8,3,0,0,0,
            0xC3
        ])
        require(parityNearTaken[.rax] == 0, "JP near branch did not honor PF")

        let paritySet = try! X64Sandbox.execute([
            0x31,0xC0,
            0x0F,0x9B,0xC3,       // SETNP BL -> 0
            0xC3
        ])
        require((paritySet[.rbx] & 0xFF) == 0,
                "SETNP did not report the inverse parity condition")

        let parityConditionalMove = try! X64Sandbox.execute([
            0xB8,0,0,0,0,
            0xBB,7,0,0,0,
            0x31,0xC9,             // XOR ECX,ECX -> PF=1
            0x0F,0x4A,0xCB,       // CMOVP ECX,EBX
            0xC3
        ])
        require(parityConditionalMove[.rcx] == 7,
                "CMOVP did not move on even parity")

        expectFailure("truncated near branch", bytes: [0x0F,0x84,0x01,0x00]) { error in
            if case X64Sandbox.SandboxError.truncatedInstruction = error { return true }
            return false
        }
        expectFailure("RIP-relative address underflow", bytes: [0x48,0x8B,0x05,0xF8,0xFF,0xFF,0xFF,0xC3],
                      memory: try! X64VirtualMemory(baseAddress: 0, size: 16), programBaseAddress: 0) { error in
            if case X64Sandbox.SandboxError.effectiveAddressOverflow = error { return true }
            return false
        }
        expectFailure("out-of-range branch", bytes: [0xEB, 0x7F, 0xC3]) { error in
            if case X64Sandbox.SandboxError.invalidBranchTarget = error { return true }
            return false
        }
        expectFailure("program-size limit", bytes: Array(repeating: 0x90, count: X64Sandbox.maximumProgramBytes + 1)) { error in
            if case X64Sandbox.SandboxError.programTooLarge = error { return true }
            return false
        }
        expectFailure("instruction-count limit", bytes: Array(repeating: 0x90, count: X64Sandbox.maximumInstructions + 1) + [0xC3]) { error in
            if case X64Sandbox.SandboxError.instructionLimit = error { return true }
            return false
        }

        // MOV [RBX],RAX then MOV RCX,[RBX] through the bounded region.
        let memoryProgram: [UInt8] = [
            0x48,0xB8,0x78,0x56,0x34,0x12,0,0,0,0,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x89,0x03,
            0x48,0x8B,0x0B,
            0xC3
        ]
        let initialMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 64)
        let memoryExecution = try! X64Sandbox.execute(memoryProgram, memory: initialMemory)
        require(memoryExecution[.rcx] == 0x12345678, "MOV memory round-trip failed")
        require(try! memoryExecution.memory!.readUInt64(at: 0x12000) == 0x12345678,
                "Interpreter did not preserve its memory write")
        expectFailure("memory operand without mapped region", bytes: [
            0x48,0xB8,1,0,0,0,0,0,0,0,
            0x48,0xBB,0,0x20,0x01,0,0,0,0,0,
            0x48,0x89,0x03,0xC3
        ]) { error in
            if case X64Sandbox.SandboxError.memoryNotMapped = error { return true }
            return false
        }

        // 64-bit ADD and 32-bit SUB operate on mapped memory with bounded writeback.
        var arithmeticMemory64 = try! X64VirtualMemory(baseAddress: 0x12000, size: 32)
        try! arithmeticMemory64.writeUInt64(5, at: 0x12000)
        let addMemory64 = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0xB8,7,0,0,0,0,0,0,0,
            0x48,0x01,0x03, // ADD [RBX], RAX
            0xC3
        ], memory: arithmeticMemory64)
        require(try! addMemory64.memory!.readUInt64(at: 0x12000) == 12,
                "64-bit ADD memory writeback failed")

        var arithmeticMemory32 = try! X64VirtualMemory(baseAddress: 0x12000, size: 32)
        try! arithmeticMemory32.writeUInt32(10, at: 0x12000)
        let subMemory32 = try! X64Sandbox.execute([
            0xBB,0x00,0x20,0x01,0, // MOV EBX, 0x12000
            0xB8,3,0,0,0,           // MOV EAX, 3
            0x29,0x03,              // SUB [RBX], EAX
            0xC3
        ], memory: arithmeticMemory32)
        require(try! subMemory32.memory!.readUInt32(at: 0x12000) == 7,
                "32-bit SUB memory writeback failed")

        // CMP and TEST memory operands update flags without modifying the region.
        var compareMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! compareMemory.writeUInt32(9, at: 0x12000)
        let compareMemoryResult = try! X64Sandbox.execute([
            0xBB,0x00,0x20,0x01,0,
            0xB8,9,0,0,0,
            0x39,0x03, // CMP [RBX], EAX
            0xC3
        ], memory: compareMemory)
        require(compareMemoryResult.zeroFlag &&
                (try! compareMemoryResult.memory!.readUInt32(at: 0x12000)) == 9,
                "CMP memory form changed data or failed to set ZF")

        // SIB: [RBX + RSI*4 + 8], with an 8-bit displacement.
        let sibProgram: [UInt8] = [
            0x48,0xB8,0xEF,0xBE,0xAD,0xDE,0,0,0,0,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0xBE,2,0,0,0,0,0,0,0,
            0x48,0x89,0x44,0xB3,0x08,
            0x48,0x8B,0x4C,0xB3,0x08,
            0xC3
        ]
        let sibMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 128)
        let sibResult = try! X64Sandbox.execute(sibProgram, memory: sibMemory)
        require(sibResult[.rcx] == 0xDEADBEEF, "SIB indexed MOV round-trip failed")
        require(try! sibResult.memory!.readUInt64(at: 0x12010) == 0xDEADBEEF,
                "SIB displacement wrote to the wrong address")

        // Operand-size override MOV transfers 16 bits and preserves the destination's upper bits.
        var wordMoveMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        let wordMoveProgram = try! X64Sandbox.execute([
            0x48,0xB8,0xF0,0xDE,0xBC,0x9A,0x78,0x56,0x34,0x12,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x66,0x89,0x03, // MOV [RBX], AX
            0x48,0xB9,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,
            0x66,0x8B,0x0B, // MOV CX, [RBX]
            0x66,0xC7,0xC2,0x34,0x12, // MOV DX, 0x1234
            0xC3
        ], memory: wordMoveMemory)
        require(wordMoveProgram[.rcx] == 0x112233445566DEF0 &&
                wordMoveProgram[.rdx] == 0x1234 &&
                (try! wordMoveProgram.memory!.readUInt16(at: 0x12000)) == 0xDEF0,
                "16-bit MOV register/memory/immediate semantics failed")

        // XCHG accumulator, register, byte-register and mapped-memory forms.
        let accumulatorXchg = try! X64Sandbox.execute([
            0xB8,5,0,0,0,
            0xB9,9,0,0,0,
            0x91, // XCHG EAX, ECX
            0xC3
        ])
        require(accumulatorXchg[.rax] == 9 && accumulatorXchg[.rcx] == 5,
                "Accumulator XCHG failed")

        let byteXchg = try! X64Sandbox.execute([
            0x48,0xB8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,
            0x86,0xE0, // XCHG AL, AH
            0xC3
        ])
        require(byteXchg[.rax] == 0x1122334455668877, "Byte XCHG high/low register behavior failed")

        var xchgMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! xchgMemory.writeUInt64(0xAABBCCDD, at: 0x12000)
        let xchgMemoryResult = try! X64Sandbox.execute([
            0x48,0xB8,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x87,0x03, // XCHG [RBX], RAX
            0xC3
        ], memory: xchgMemory)
        require(xchgMemoryResult[.rax] == 0xAABBCCDD &&
                (try! xchgMemoryResult.memory!.readUInt64(at: 0x12000)) == 0x8877665544332211,
                "64-bit memory XCHG failed")

        // Byte MOV supports low-byte registers, legacy high-byte registers, and mapped memory.
        let highByteMove = try! X64Sandbox.execute([
            0x48,0xB8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,
            0x88,0xE0, // MOV AL, AH
            0xC3
        ])
        require(highByteMove[.rax] == 0x1122334455667777,
                "Legacy AH/AL byte-register semantics failed")

        var byteMoveMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        let byteMoveProgram = try! X64Sandbox.execute([
            0x48,0xB8,0xAB,0,0,0,0,0,0,0,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x88,0x03, // MOV [RBX], AL
            0x8A,0x0B, // MOV CL, [RBX]
            0xC3
        ], memory: byteMoveMemory)
        require(byteMoveProgram[.rcx] == 0xAB &&
                (try! byteMoveProgram.memory!.readUInt8(at: 0x12000)) == 0xAB,
                "Byte MOV memory round-trip failed")

        // C6 /0 writes immediate bytes to low/high byte registers and mapped memory.
        let immediateByteRegister = try! X64Sandbox.execute([
            0x48,0xB8,0,0,0,0,0,0,0,0,
            0xC6,0xC4,0xAA, // MOV AH, 0xAA
            0xC3
        ])
        require(immediateByteRegister[.rax] == 0xAA00, "C6 immediate high-byte register write failed")

        var immediateByteMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        let immediateByteMemoryResult = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0xC6,0x03,0xAB,
            0x8A,0x0B,
            0xC3
        ], memory: immediateByteMemory)
        require(immediateByteMemoryResult[.rcx] == 0xAB &&
                (try! immediateByteMemoryResult.memory!.readUInt8(at: 0x12000)) == 0xAB,
                "C6 immediate byte memory write failed")

        // C6 immediate follows SIB and displacement bytes in the encoded instruction.
        var immediateByteSIBMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 64)
        let immediateByteSIB = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0, // RBX = base
            0x48,0xBE,2,0,0,0,0,0,0,0,           // RSI = index
            0xC6,0x44,0xB3,0x08,0xAB,             // MOV byte [RBX+RSI*4+8], 0xAB
            0x0F,0xB6,0x4C,0xB3,0x08,             // MOVZX ECX, byte [RBX+RSI*4+8]
            0xC3
        ], memory: immediateByteSIBMemory)
        require(immediateByteSIB[.rcx] == 0xAB &&
                (try! immediateByteSIB.memory!.readUInt8(at: 0x12010)) == 0xAB,
                "C6 immediate with SIB/displacement decoded the immediate at the wrong offset")

        // BSF/BSR register and memory forms, including zero-source destination preservation.
        let bitScanRegisters = try! X64Sandbox.execute([
            0x48,0xB8,0x00,0x01,0,0,0,0,0,0, // RAX = 0x100
            0x48,0x0F,0xBC,0xC8,               // BSF RCX, RAX -> 8
            0x48,0x0F,0xBD,0xD0,               // BSR RDX, RAX -> 8
            0xC3
        ])
        require(bitScanRegisters[.rcx] == 8 && bitScanRegisters[.rdx] == 8,
                "64-bit BSF/BSR register forms failed")

        let bitScanZero = try! X64Sandbox.execute([
            0x48,0xB9,0x55,0,0,0,0,0,0,0,     // RCX = sentinel
            0x48,0x31,0xC0,                    // XOR RAX, RAX
            0x48,0x0F,0xBC,0xC8,               // BSF RCX, RAX -> ZF=1, RCX unchanged
            0xC3
        ])
        require(bitScanZero.zeroFlag && bitScanZero[.rcx] == 0x55,
                "BSF zero-source semantics failed")

        var bitScanMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! bitScanMemory.writeUInt32(0x8000_0000, at: 0x12000)
        let bitScanMemoryResult = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x0F,0xBC,0x03, // BSF EAX, dword [RBX] -> 31
            0xC3
        ], memory: bitScanMemory)
        require(bitScanMemoryResult[.rax] == 31,
                "32-bit BSF memory form or zero-extension failed")

        // MOV r8, imm8 preserves unrelated register bits, supports AH without REX,
        // and maps B0+rd through REX.B to R8B-R15B.
        let movImmediateByte = try! X64Sandbox.execute([
            0x48,0xB8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11, // RAX = 0x1122334455667788
            0xB0,0xAA, // MOV AL, 0xAA
            0xB4,0xCC, // MOV AH, 0xCC
            0xC3
        ])
        require(movImmediateByte[.rax] == 0x112233445566CCAA,
                "MOV AL/AH immediate did not preserve surrounding register bits")

        let movImmediateExtendedByte = try! X64Sandbox.execute([
            0x41,0xB0,0x5A, // MOV R8B, 0x5A
            0xC3
        ])
        require(movImmediateExtendedByte[.r8] == 0x5A,
                "REX.B MOV R8B immediate failed")

        // CMPXCHG: equal accumulator replaces the destination; mismatch loads it into AL/EAX/RAX.
        let cmpxchgByte = try! X64Sandbox.execute([
            0xB8,0x05,0,0,0,       // MOV EAX, 5 (AL = 5)
            0xBB,0x05,0,0,0,       // MOV EBX, 5 (BL = 5)
            0xB9,0x09,0,0,0,       // MOV ECX, 9 (CL = 9)
            0x0F,0xB0,0xCB,        // CMPXCHG BL, CL
            0xC3
        ])
        require(cmpxchgByte[.rax] == 5 && (cmpxchgByte[.rbx] & 0xFF) == 9 && cmpxchgByte.flags.zero,
                "8-bit CMPXCHG equal case failed")

        let cmpxchgMismatch = try! X64Sandbox.execute([
            0xB8,0x05,0,0,0,       // MOV EAX, 5
            0xBB,0x07,0,0,0,       // MOV EBX, 7
            0xB9,0x09,0,0,0,       // MOV ECX, 9
            0x0F,0xB1,0xCB,        // CMPXCHG EBX, ECX
            0xC3
        ])
        require(cmpxchgMismatch[.rax] == 7 && cmpxchgMismatch[.rbx] == 7 &&
                !cmpxchgMismatch.flags.zero && cmpxchgMismatch.flags.carry,
                "32-bit CMPXCHG mismatch case did not load destination into EAX")

        // 16-bit CMPXCHG preserves upper register bits on both success and mismatch.
        let cmpxchgWord = try! X64Sandbox.execute([
            0xB8,0x05,0x00,0xCD,0xAB, // EAX = 0xABCD0005 (AX = 5)
            0xBB,0x05,0x00,0x34,0x12, // EBX = 0x12340005 (BX = 5)
            0xB9,0x09,0x00,0x65,0x87, // ECX = 0x87650009 (CX = 9)
            0x66,0x0F,0xB1,0xCB,      // CMPXCHG BX, CX
            0xC3
        ])
        require(cmpxchgWord[.rax] == 0xABCD0005 && cmpxchgWord[.rbx] == 0x12340009 &&
                cmpxchgWord.flags.zero,
                "16-bit CMPXCHG equal case did not preserve upper register bits")

        let cmpxchgWordMismatch = try! X64Sandbox.execute([
            0xB8,0x05,0x00,0xCD,0xAB, // AX = 5
            0xBB,0x07,0x00,0x34,0x12, // BX = 7
            0xB9,0x09,0x00,0x65,0x87, // CX = 9
            0x66,0x0F,0xB1,0xCB,      // CMPXCHG BX, CX
            0xC3
        ])
        require(cmpxchgWordMismatch[.rax] == 0xABCD0007 &&
                cmpxchgWordMismatch[.rbx] == 0x12340007 &&
                !cmpxchgWordMismatch.flags.zero && cmpxchgWordMismatch.flags.carry,
                "16-bit CMPXCHG mismatch did not update AX or preserve upper bits")

        var cmpxchgMemory = try! X64VirtualMemory(baseAddress: 0x22000, size: 8)
        try! cmpxchgMemory.writeUInt64(5, at: 0x22000)
        let cmpxchgMemoryResult = try! X64Sandbox.execute([
            0x48,0xB8,5,0,0,0,0,0,0,0,       // RAX = 5
            0x48,0xBB,0x00,0x20,0x02,0,0,0,0,0, // RBX = memory address
            0x48,0xB9,9,0,0,0,0,0,0,0,       // RCX = 9
            0x48,0x0F,0xB1,0x0B,             // CMPXCHG [RBX], RCX
            0xC3
        ], memory: cmpxchgMemory)
        require(try! cmpxchgMemoryResult.memory!.readUInt64(at: 0x22000) == 9 &&
                cmpxchgMemoryResult.flags.zero,
                "64-bit memory CMPXCHG equal case failed")


        var cmpxchgWordMemory = try! X64VirtualMemory(baseAddress: 0x23000, size: 8)
        try! cmpxchgWordMemory.writeUInt16(5, at: 0x23000)
        let cmpxchgWordMemoryResult = try! X64Sandbox.execute([
            0xB8,0x05,0,0,0,                 // AX = 5
            0xBB,0x00,0x30,0x02,0,           // RBX = 0x23000
            0xB9,0x09,0,0,0,                 // CX = 9
            0x66,0x0F,0xB1,0x0B,             // CMPXCHG word [RBX], CX
            0xC3
        ], memory: cmpxchgWordMemory)
        require(try! cmpxchgWordMemoryResult.memory!.readUInt16(at: 0x23000) == 9 &&
                cmpxchgWordMemoryResult.flags.zero,
                "16-bit memory CMPXCHG equal case failed")

        // BSWAP supports both 32-bit zero-extending and 64-bit register forms.
        let byteSwap32 = try! X64Sandbox.execute([
            0xB8,0x12,0x34,0x56,0x78, // EAX = 0x78563412
            0x0F,0xC8,                 // BSWAP EAX -> 0x12345678
            0xC3
        ])
        require(byteSwap32[.rax] == 0x12345678,
                "32-bit BSWAP did not reverse bytes and zero-extend")

        let byteSwap64 = try! X64Sandbox.execute([
            0x48,0xB8,0xEF,0xCD,0xAB,0x89,0x67,0x45,0x23,0x01, // RAX = 0x0123456789ABCDEF
            0x48,0x0F,0xC8,             // BSWAP RAX -> 0xEFCDAB8967452301
            0xC3
        ])
        require(byteSwap64[.rax] == 0xEFCDAB8967452301,
                "64-bit BSWAP returned an incorrect result")

        // MOVZX loads unsigned byte and word values from mapped memory.
        var movzxMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 32)
        try! movzxMemory.write([0xFE,0x34,0x12], at: 0x12000)
        let movzxProgram = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x0F,0xB6,0x03,       // MOVZX RAX, byte [RBX]
            0x48,0x0F,0xB7,0x4B,0x01, // MOVZX RCX, word [RBX+1]
            0xC3
        ], memory: movzxMemory)
        require(movzxProgram[.rax] == 0xFE && movzxProgram[.rcx] == 0x1234,
                "MOVZX byte/word memory loads failed")

        // MOVSX sign-extends signed byte and word memory values.
        var movsxMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 32)
        try! movsxMemory.write([0xFE,0x34,0x12,0xFE,0xFF], at: 0x12000)
        let movsxProgram = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x0F,0xBE,0x03,       // MOVSX RAX, byte [RBX]
            0x48,0x0F,0xBF,0x4B,0x03, // MOVSX RCX, word [RBX+3]
            0xC3
        ], memory: movsxMemory)
        require(movsxProgram[.rax] == UInt64.max - 1 &&
                movsxProgram[.rcx] == UInt64.max - 1,
                "MOVSX byte/word sign extension failed")

        // MOVZX/MOVSX also accept register sources, including legacy AH and R8B.
        let extendHighByte = try! X64Sandbox.execute([
            0x48,0xB8,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,
            0x0F,0xB6,0xCC, // MOVZX ECX, AH
            0x0F,0xBE,0xD4, // MOVSX EDX, AH (AH = 0x77)
            0xC3
        ])
        require(extendHighByte[.rcx] == 0x77 && extendHighByte[.rdx] == 0x77,
                "MOVZX/MOVSX legacy high-byte register source failed")

        let extendR8Byte = try! X64Sandbox.execute([
            0x49,0xB8,0xFE,0,0,0,0,0,0,0, // R8 = 0xFE
            0x49,0x0F,0xB6,0xC0,           // MOVZX RAX, R8B
            0xC3
        ])
        require(extendR8Byte[.rax] == 0xFE, "MOVZX R8B register source failed")

        // Immediate MOV decodes SIB/displacement bytes before consuming its immediate.
        var immediateAddressMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 64)
        let immediateAddressProgram = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0xC6,0x43,0x08,0xCC,             // MOV byte [RBX+8], 0xCC
            0xC7,0x43,0x10,0x78,0x56,0x34,0x12, // MOV dword [RBX+16], 0x12345678
            0xC3
        ], memory: immediateAddressMemory)
        require(try! immediateAddressProgram.memory!.readUInt8(at: 0x12008) == 0xCC &&
                (try! immediateAddressProgram.memory!.readUInt32(at: 0x12010)) == 0x12345678,
                "Immediate MOV with displacement decoded operand bytes incorrectly")

        // MOVSXD sign-extends a register and a mapped 32-bit memory value.
        let movsxdRegister = try! X64Sandbox.execute([
            0x48,0xC7,0xC3,0xFE,0xFF,0xFF,0xFF,
            0x48,0x63,0xC3,
            0xC3
        ])
        require(movsxdRegister[.rax] == UInt64.max - 1, "MOVSXD register sign extension failed")

        var movsxdMemory = try! X64VirtualMemory(baseAddress: 0x12000, size: 16)
        try! movsxdMemory.writeUInt32(0xFFFF_FFFE, at: 0x12000)
        let movsxdMemoryResult = try! X64Sandbox.execute([
            0x48,0xBF,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x63,0x07,
            0xC3
        ], memory: movsxdMemory)
        require(movsxdMemoryResult[.rax] == UInt64.max - 1, "MOVSXD memory sign extension failed")

        // LEA computes SIB base + scaled index + displacement without mapped memory.
        let leaSIB = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0xBE,3,0,0,0,0,0,0,0,
            0x48,0x8D,0x44,0xB3,0x08,
            0xC3
        ])
        require(leaSIB[.rax] == 0x12014, "LEA SIB effective address was incorrect")

        let lea32 = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x8D,0x43,0x08,
            0xC3
        ])
        require(lea32[.rax] == 0x12008, "32-bit LEA did not zero-extend its result")

        // RIP-relative MOV resolves against the synthetic code base and next IP.
        var ripMemory = try! X64VirtualMemory(baseAddress: 0x40010, size: 16)
        try! ripMemory.writeUInt64(0x1122334455667788, at: 0x40010)
        let ripRelative = try! X64Sandbox.execute(
            [0x48,0x8B,0x05,0x09,0,0,0,0xC3],
            memory: ripMemory,
            programBaseAddress: 0x40000
        )
        require(ripRelative[.rax] == 0x1122334455667788, "RIP-relative MOV loaded from the wrong address")

        // A negative RIP displacement is also relative to the end of the instruction.
        let ripNegative = try! X64Sandbox.execute(
            [0x48,0x8B,0x05,0xF9,0xFF,0xFF,0xFF,0xC3],
            memory: ripMemory,
            programBaseAddress: 0x40010
        )
        require(ripNegative[.rax] == 0x1122334455667788, "Negative RIP-relative MOV failed")

        let ripLEA = try! X64Sandbox.execute(
            [0x48,0x8D,0x05,0x09,0,0,0,0xC3],
            programBaseAddress: 0x40000
        )
        require(ripLEA[.rax] == 0x40010, "RIP-relative LEA calculated the wrong address")

        // Base + 32-bit displacement form: [RBX + 16].
        let disp32Program: [UInt8] = [
            0x48,0xB8,0x34,0x12,0,0,0,0,0,0,
            0x48,0xBB,0x00,0x20,0x01,0,0,0,0,0,
            0x48,0x89,0x83,0x10,0,0,0,
            0x48,0x8B,0x8B,0x10,0,0,0,
            0xC3
        ]
        let disp32Memory = try! X64VirtualMemory(baseAddress: 0x12000, size: 128)
        let disp32Result = try! X64Sandbox.execute(disp32Program, memory: disp32Memory)
        require(disp32Result[.rcx] == 0x1234, "32-bit displacement MOV failed")

        // A decoded effective address outside the mapped region must be rejected.
        let outOfBoundsProgram: [UInt8] = [
            0x48,0xB8,1,0,0,0,0,0,0,0,
            0x48,0xBB,0xF8,0x20,0x01,0,0,0,0,0,
            0x48,0x89,0x03,0xC3
        ]
        let smallRegion = try! X64VirtualMemory(baseAddress: 0x12000, size: 64)
        do {
            _ = try X64Sandbox.execute(outOfBoundsProgram, memory: smallRegion)
            fatalError("FAIL: memory operand crossing mapped boundary unexpectedly succeeded")
        } catch X64VirtualMemory.MemoryError.addressOutOfRange {
            print("PASS: memory operand crosses mapped boundary")
        } catch {
            fatalError("FAIL: memory boundary check returned unexpected error: \(error)")
        }

        // Bounded synthetic virtual memory: byte access and little-endian words.
        var memory = try! X64VirtualMemory(baseAddress: 0x2000, size: 64)
        try! memory.write([0x11, 0x22, 0x33, 0x44], at: 0x2004)
        require(try! memory.read(at: 0x2004, count: 4) == [0x11, 0x22, 0x33, 0x44],
                "Virtual-memory byte round-trip failed")
        try! memory.writeUInt64(0x8877665544332211, at: 0x2010)
        require(try! memory.readUInt64(at: 0x2010) == 0x8877665544332211,
                "Virtual-memory UInt64 round-trip failed")
        require(try! memory.read(at: 0x2000, count: 4) == [0, 0, 0, 0],
                "Virtual memory was not zero-initialized")

        expectMemoryFailure("read before region", matching: .addressOutOfRange) {
            _ = try memory.read(at: 0x1FFF, count: 1)
        }
        expectMemoryFailure("read beyond region", matching: .addressOutOfRange) {
            _ = try memory.read(at: 0x203F, count: 2)
        }
        expectMemoryFailure("negative read length", matching: .addressOutOfRange) {
            _ = try memory.read(at: 0x2000, count: -1)
        }
        expectMemoryFailure("zero-sized region", matching: .invalidSize) {
            _ = try X64VirtualMemory(size: 0)
        }
        expectMemoryFailure("oversized region", matching: .regionTooLarge) {
            _ = try X64VirtualMemory(size: X64VirtualMemory.maximumRegionBytes + 1)
        }
        var readOnly = try! X64VirtualMemory(baseAddress: 0x3000, size: 16, access: .readOnly)
        expectMemoryFailure("write to read-only region", matching: .writeDenied) {
            try readOnly.write([1], at: 0x3000)
        }

        // Supplied-startup VEX2 subset: VEX.128 self-XOR proves the full YMM register zero,
        // VZEROUPPER is accepted, and a VEX.256 VMOVUPS store writes all 32 zero bytes.
        var vexMemory = try! X64VirtualMemory(baseAddress: 0x24000, size: 64)
        try! vexMemory.write(Array(repeating: 0xA5, count: 32), at: 0x24000)
        let vexStartupSequence = try! X64Sandbox.execute([
            0x48,0xBB,0x00,0x40,0x02,0,0,0,0,0, // RBX = 0x24000
            0xC5,0xF8,0x57,0xC0,                 // VXORPS XMM0, XMM0, XMM0 (also zeros YMM upper half)
            0xC5,0xF8,0x77,                       // VZEROUPPER
            0xC5,0xFC,0x11,0x03,                 // VMOVUPS YMMWORD PTR [RBX], YMM0
            0xC3
        ], memory: vexMemory)
        let vexResultMemory = vexStartupSequence.memory!
        require((0..<4).allSatisfy { word in
            (try? vexResultMemory.readUInt64(at: 0x24000 + UInt64(word * 8))) == 0
        }, "VEX2 zeroing/store sequence did not clear all 256 bits")
        expectFailure("VEX2 VMOVUPS rejects an unproven-zero YMM source",
                      bytes: [0x48,0xBB,0x00,0x40,0x02,0,0,0,0,0, 0xC5,0xFC,0x11,0x03,0xC3],
                      memory: vexMemory) { if case .unsupportedInstruction = $0 { return true }; return false }

        // Real startup code loads 256-bit constants from RIP-relative image data,
        // then stores them into the XMemAlloc block. Verify the complete data path.
        var vexDataMemory = try! X64VirtualMemory(baseAddress: 0x1000, size: 0x100)
        let sourceVector = (0..<32).map { UInt8($0 + 1) }
        try! vexDataMemory.write(sourceVector, at: 0x1040)
        try! vexDataMemory.write(Array(repeating: 0xA5, count: 32), at: 0x1080)
        let vexLoadStore = try! X64Sandbox.execute([
            0x48,0xBB,0x80,0x10,0,0,0,0,0,0, // RBX = 0x1080
            0xC5,0xFC,0x10,0x05,0x2E,0,0,0, // VMOVUPS YMM0, [RIP+0x2E] -> 0x1040
            0xC5,0xFC,0x11,0x03,             // VMOVUPS [RBX], YMM0
            0xC3
        ], memory: vexDataMemory, programBaseAddress: 0x1000)
        let vexLoadedWords = try! (0..<4).map { wordIndex in
            try vexLoadStore.memory!.readUInt64(at: 0x1080 + UInt64(wordIndex * 8))
        }
        let vexLoadedBytes = vexLoadedWords.flatMap { word in
            (0..<8).map { UInt8(truncatingIfNeeded: word >> UInt64($0 * 8)) }
        }
        require(vexLoadStore.stoppedByReturn && vexLoadedBytes == sourceVector,
                "VEX2 VMOVUPS did not copy the real 256-bit guest-memory vector through a RIP-relative load")

        // XMemAlloc returns bounded guest-heap addresses, not host pointers.
        var xmemAllocMemory: (any X64MemoryAccess)? = try! X64TestAllocatingMemory()
        var xmemAllocDispatcher = X64GuestImportDispatcher()
        var workingSetFixture = xmemAllocMemory as! X64TestAllocatingMemory
        workingSetFixture.guestWorkingSetUsedBytes = 0x10000000
        xmemAllocMemory = workingSetFixture
        let startupWorkingSet = try! invokeGuestStub(
            .xmemGetWorkingSetStatistics, rcx: 0x20000001, rdx: 0x90000,
            dispatcher: &xmemAllocDispatcher, memory: &xmemAllocMemory
        )
        let startupWorkingSetMemory = xmemAllocMemory as! X64TestAllocatingMemory
        require(startupWorkingSet[0] == 1 &&
                (try! startupWorkingSetMemory.readUInt64(at: 0x90000)) == 512 * 1_024 * 1_024 &&
                (try! startupWorkingSetMemory.readUInt64(at: 0x90008)) == 0x10000000,
                "Startup working-set adapter did not report the bounded guest budget and tracked usage")
        let smallAllocation = try! invokeGuestStub(
            .xmemAlloc, rcx: 0x80, rdx: 0,
            dispatcher: &xmemAllocDispatcher, memory: &xmemAllocMemory
        )
        let smallPointer = smallAllocation[0]
        require(smallPointer != 0 && (smallPointer & 0x0F) == 0,
                "XMemAlloc did not return a non-null 16-byte-aligned guest pointer")
        var allocatedMemory = xmemAllocMemory as! X64TestAllocatingMemory
        try! allocatedMemory.writeUInt64(0x1122334455667788, at: smallPointer)
        require((try! allocatedMemory.readUInt64(at: smallPointer)) == 0x1122334455667788,
                "XMemAlloc guest heap did not preserve writes to allocated memory")
        // The memory model is a value type: store the write back so later adapter calls see it.
        xmemAllocMemory = allocatedMemory

        let largeAllocation = try! invokeGuestStub(
            .xmemAlloc, rcx: 0x60000, rdx: 0xF0814000,
            dispatcher: &xmemAllocDispatcher, memory: &xmemAllocMemory
        )
        require(largeAllocation[0] != 0 && largeAllocation[0] != smallPointer,
                "XMemAlloc did not provide a distinct guest allocation for the observed 0x60000-byte request")
        let unsupportedAttributes = try! invokeGuestStub(
            .xmemAlloc, rcx: 0x80, rdx: 0xDEADBEEF,
            dispatcher: &xmemAllocDispatcher, memory: &xmemAllocMemory
        )
        require(unsupportedAttributes[0] == 0,
                "XMemAlloc did not fail closed for unobserved attribute flags")
        require(try! allocatedMemory.readUInt64(at: smallPointer) == 0x1122334455667788,
                "A later XMemAlloc call corrupted an earlier guest allocation")

        _ = try! invokeGuestStub(
            .xmemFree, rcx: largeAllocation[0], rdx: 0xF0814000,
            dispatcher: &xmemAllocDispatcher, memory: &xmemAllocMemory
        )
        var afterFreeMemory = xmemAllocMemory as! X64TestAllocatingMemory
        require(!afterFreeMemory.heap.contains(address: largeAllocation[0], count: 1),
                "XMemFree did not release the matching guest allocation")
        require(afterFreeMemory.heap.contains(address: smallPointer, count: 8) &&
                (try! afterFreeMemory.readUInt64(at: smallPointer)) == 0x1122334455667788,
                "XMemFree released or corrupted a different guest allocation")
        _ = try! invokeGuestStub(
            .xmemFree, rcx: smallPointer, rdx: 0xF0814000,
            dispatcher: &xmemAllocDispatcher, memory: &xmemAllocMemory
        )
        afterFreeMemory = xmemAllocMemory as! X64TestAllocatingMemory
        require(afterFreeMemory.heap.contains(address: smallPointer, count: 8),
                "XMemFree accepted mismatched allocation attributes")
        _ = try! invokeGuestStub(
            .xmemFree, rcx: 0x12345678, rdx: 0,
            dispatcher: &xmemAllocDispatcher, memory: &xmemAllocMemory
        )
        afterFreeMemory = xmemAllocMemory as! X64TestAllocatingMemory
        require(afterFreeMemory.heap.contains(address: smallPointer, count: 8),
                "XMemFree accepted an unknown pointer and altered a live allocation")

        print("All x86-64 sandbox tests passed.")
    }

    private static func expectFailure(
        _ name: String,
        bytes: [UInt8],
        memory: X64VirtualMemory? = nil,
        programBaseAddress: UInt64 = 0x4_0000,
        entryOffset: Int = 0,
        matching predicate: (X64Sandbox.SandboxError) -> Bool
    ) {
        do {
            _ = try X64Sandbox.execute(bytes, memory: memory, programBaseAddress: programBaseAddress, entryOffset: entryOffset)
            fatalError("FAIL: \(name) unexpectedly succeeded")
        } catch let error as X64Sandbox.SandboxError {
            require(predicate(error), "FAIL: \(name) returned unexpected error: \(error)")
            print("PASS: \(name)")
        } catch let error as X64VirtualMemory.MemoryError {
            if case .addressOutOfRange = error {
                print("PASS: \(name)")
            } else {
                fatalError("FAIL: \(name) returned unexpected memory error: \(error)")
            }
        } catch {
            fatalError("FAIL: \(name) returned non-sandbox error: \(error)")
        }
    }


    private static func expectMemoryFailure(
        _ name: String,
        matching expected: X64VirtualMemory.MemoryError,
        operation: () throws -> Void
    ) {
        do {
            try operation()
            fatalError("FAIL: \(name) unexpectedly succeeded")
        } catch let error as X64VirtualMemory.MemoryError {
            let matches: Bool
            switch (expected, error) {
            case (.invalidSize, .invalidSize),
                 (.regionTooLarge, .regionTooLarge),
                 (.addressOutOfRange, .addressOutOfRange),
                 (.writeDenied, .writeDenied):
                matches = true
            default: matches = false
            }
            require(matches, "FAIL: \(name) returned unexpected error: \(error)")
            print("PASS: \(name)")
        } catch {
            fatalError("FAIL: \(name) returned non-memory error: \(error)")
        }
    }

    private static func invokeGuestStub(
        _ stub: X64GuestImportStub,
        rcx: UInt64 = 0,
        rdx: UInt64 = 0,
        r8: UInt64 = 0,
        r9: UInt64 = 0,
        dispatcher: inout X64GuestImportDispatcher,
        memory: inout (any X64MemoryAccess)?
    ) throws -> [UInt64] {
        dispatcher.register(stub)
        var registers = Array(repeating: UInt64.zero, count: 16)
        registers[X64Sandbox.Register.rcx.rawValue] = rcx
        registers[X64Sandbox.Register.rdx.rawValue] = rdx
        registers[X64Sandbox.Register.r8.rawValue] = r8
        registers[X64Sandbox.Register.r9.rawValue] = r9
        _ = try dispatcher.invoke(
            target: stub.guestAddress,
            isCall: true,
            returnAddress: nil,
            registers: &registers,
            memory: &memory
        )
        return registers
    }

    // Instruction forms reached by MinGW's standard C runtime startup and its printf.
    private static func runCRuntimeInstructionTests() {
        func registersWith(_ values: [X64Sandbox.Register: UInt64]) -> [UInt64] {
            var file = Array(repeating: UInt64.zero, count: 16)
            for (register, value) in values { file[register.rawValue] = value }
            return file
        }

        // LOCK CMPXCHG [rdx], rcx: single guest thread, so LOCK only needs to be accepted.
        var lockMemory = try! X64VirtualMemory(baseAddress: 0x90000, size: 0x1000)
        let locked = try! X64Sandbox.execute(
            [0xF0, 0x48, 0x0F, 0xB1, 0x0A, 0xC3], memory: lockMemory,
            initialRegisters: registersWith([.rax: 0, .rcx: 5, .rdx: 0x90000])
        )
        lockMemory = locked.memory as! X64VirtualMemory
        require(locked.zeroFlag && (try! lockMemory.readUInt64(at: 0x90000)) == 5,
                "LOCK CMPXCHG did not swap the expected guest memory value")

        // CMP WORD [rdx], 0x5A4D ('MZ') and ADD AX, -1 preserving the upper register bits.
        var wordMemory = try! X64VirtualMemory(baseAddress: 0x90000, size: 0x1000)
        try! wordMemory.writeUInt16(0x5A4D, at: 0x90000)
        let wordCompare = try! X64Sandbox.execute(
            [0x66, 0x81, 0x3A, 0x4D, 0x5A, 0xC3], memory: wordMemory,
            initialRegisters: registersWith([.rdx: 0x90000])
        )
        require(wordCompare.zeroFlag, "16-bit CMP r/m16, imm16 did not match the MZ signature")
        let wordAdd = try! X64Sandbox.execute(
            [0x66, 0x83, 0xC0, 0xFF, 0xC3],
            initialRegisters: registersWith([.rax: 0x1_0000_0000_0000])
        )
        require(wordAdd[.rax] == 0x1_0000_0000_FFFF && wordAdd.flags.sign && !wordAdd.flags.carry,
                "16-bit ADD AX, imm8 did not wrap within AX or set its flags")

        // Accumulator-immediate forms.
        let compareEAX = try! X64Sandbox.execute([0x3D, 42, 0, 0, 0, 0xC3], initialRegisters: registersWith([.rax: 42]))
        require(compareEAX.zeroFlag && compareEAX[.rax] == 42, "CMP EAX, imm32 did not set ZF without writing RAX")
        let subtractRAX = try! X64Sandbox.execute([0x48, 0x2D, 1, 0, 0, 0, 0xC3])
        require(subtractRAX[.rax] == UInt64.max && subtractRAX.flags.carry, "SUB RAX, imm32 did not borrow to all ones")
        let andEAX = try! X64Sandbox.execute([0x25, 0xFF, 0, 0, 0, 0xC3], initialRegisters: registersWith([.rax: UInt64.max]))
        require(andEAX[.rax] == 0xFF, "AND EAX, imm32 did not zero-extend into RAX")
        let testAL = try! X64Sandbox.execute([0xA8, 0x80, 0xC3], initialRegisters: registersWith([.rax: 0x80]))
        require(!testAL.zeroFlag && testAL.flags.sign, "TEST AL, imm8 did not set SF for bit 7")
        let compareAL = try! X64Sandbox.execute([0x3C, 0x5A, 0xC3], initialRegisters: registersWith([.rax: 0x15B]))
        require(!compareAL.zeroFlag && !compareAL.flags.carry, "CMP AL, imm8 compared more than the low byte")

        // CMP AH, 1 (opcode 80 without REX selects the high byte register).
        let compareAH = try! X64Sandbox.execute([0x80, 0xFC, 0x01, 0xC3], initialRegisters: registersWith([.rax: 0x0100]))
        require(compareAH.zeroFlag, "CMP r/m8, imm8 did not address AH without a REX prefix")
        var byteMemory = try! X64VirtualMemory(baseAddress: 0x90000, size: 0x1000)
        let orByte = try! X64Sandbox.execute(
            [0x80, 0x0A, 0x81, 0xC3], memory: byteMemory, initialRegisters: registersWith([.rdx: 0x90000])
        )
        byteMemory = orByte.memory as! X64VirtualMemory
        require((try! byteMemory.readUInt8(at: 0x90000)) == 0x81 && orByte.flags.sign,
                "OR BYTE [rdx], imm8 did not write memory and set SF")

        // CMOVS / CMOVNS use the sign flag.
        let cmovs = try! X64Sandbox.execute(
            [0x48, 0x85, 0xC0, 0x48, 0x0F, 0x48, 0xCA, 0x48, 0x0F, 0x49, 0xDA, 0xC3],
            initialRegisters: registersWith([.rax: UInt64.max, .rdx: 7, .rbx: 9])
        )
        require(cmovs[.rcx] == 7 && cmovs[.rbx] == 9, "CMOVS/CMOVNS did not follow the sign flag")

        // LEA wraps like real x86 arithmetic instead of failing as an address overflow.
        let wrappedLEA = try! X64Sandbox.execute([0x41, 0x8D, 0x43, 0xFE, 0xC3])
        require(wrappedLEA[.rax] == 0xFFFF_FFFE, "LEA EAX, [R11-2] did not wrap to 0xFFFFFFFE")

        // FNINIT is accepted; other x87 forms still fail closed.
        require((try? X64Sandbox.execute([0xDB, 0xE3, 0xC3])) != nil, "FNINIT was rejected")
        require((try? X64Sandbox.execute([0xD9, 0xE8, 0xC3])) == nil, "An unmodelled x87 instruction was accepted")
    }

    private static func runCRuntimeAdapterTests() {
        // printf formatting, checked against a C library (msvcrt differs only in its 3-digit exponents).
        var arguments: [UInt64] = []
        func format(_ text: String, _ values: [UInt64], memory: any X64MemoryAccess = try! X64VirtualMemory(size: 16)) -> String {
            arguments = values
            let bytes = try! X64GuestImportDispatcher.formatPrintf(Array(text.utf8), memory: memory) {
                arguments.removeFirst()
            }
            return String(decoding: bytes, as: UTF8.self)
        }
        require(format("%d|%5d|%-5d|%05d|%+d|%i", [UInt64(bitPattern: -42), 7, 7, 42, 3, 0]) ==
                "-42|    7|7    |00042|+3|0", "printf signed integer formatting was wrong")
        require(format("%u %x %X %#x %o %08.3x", [UInt64(UInt32.max), 255, 255, 255, 8, 0x1F]) ==
                "4294967295 ff FF 0xff 10      01f", "printf unsigned/hex/octal formatting was wrong")
        require(format("%lld %I64x %hhd %hd", [UInt64(bitPattern: -5_000_000_000), 0x1_0000_0000, 0x1FF, 0x1_FFFF]) ==
                "-5000000000 100000000 -1 -1", "printf length modifiers were wrong")
        require(format("%p %c %%", [0x1234, 65]) == "0000000000001234 A %", "printf %p/%c/%% were wrong")
        require(format("%.2f %e %g %8.3f", [1.005.bitPattern, 1234.5.bitPattern, 0.0001.bitPattern, (-3.14159).bitPattern]) ==
                "1.00 1.234500e+003 0.0001   -3.142", "printf floating-point formatting was wrong")
        require(format("%#o %#x %.0d|%+.3d %g", [0, 0, 0, 5, 0.00001.bitPattern]) == "0 0 |+005 1e-005",
                "printf zero/precision edge cases or msvcrt exponent width were wrong")
        require(format("%*d|%-*d|%.*s", [4, 9, 3, 1, 2, 0]) == "   9|1  |(n",
                "printf * width/precision were wrong")
        var stringMemory = try! X64VirtualMemory(baseAddress: 0x90000, size: 0x100)
        try! stringMemory.write(Array("guest".utf8) + [0], at: 0x90000)
        require(format("[%s] [%.3s] [%7s]", [0x90000, 0x90000, 0x90000], memory: stringMemory) ==
                "[guest] [gue] [  guest]", "printf %s did not read guest strings with precision/width")
        require((try? X64GuestImportDispatcher.formatPrintf(Array("%n".utf8), memory: stringMemory) { 0 }) == nil,
                "printf accepted %n")

        // Heap, string and stdio adapters through the dispatcher.
        var dispatcher = X64GuestImportDispatcher()
        var memory: (any X64MemoryAccess)? = try! X64TestAllocatingMemory()
        let pointer = try! invokeGuestStub(.malloc, rcx: 16, dispatcher: &dispatcher, memory: &memory)[0]
        require(pointer != 0 && (pointer & 0xF) == 0, "malloc did not return an aligned guest pointer")
        _ = try! invokeGuestStub(.memset, rcx: pointer, rdx: 0x41, r8: 3, dispatcher: &dispatcher, memory: &memory)
        let length = try! invokeGuestStub(.strlen, rcx: pointer, dispatcher: &dispatcher, memory: &memory)[0]
        require(length == 3, "memset/strlen did not operate on guest heap memory")
        let compared = try! invokeGuestStub(.strncmp, rcx: pointer, rdx: pointer, r8: 8, dispatcher: &dispatcher, memory: &memory)[0]
        require(compared == 0, "strncmp did not report equal guest strings")
        _ = try! invokeGuestStub(.fputc, rcx: 0x5A, rdx: X64GuestRuntimeData.stdoutAddress,
                                 dispatcher: &dispatcher, memory: &memory)
        _ = try! invokeGuestStub(.puts, rcx: pointer, dispatcher: &dispatcher, memory: &memory)
        require(dispatcher.state.consoleOutput == Array("ZAAA\n".utf8), "fputc/puts did not reach the guest console")
        let badStream = try! invokeGuestStub(.fputc, rcx: 0x41, rdx: X64GuestRuntimeData.stdinAddress,
                                             dispatcher: &dispatcher, memory: &memory)[0]
        require(Int64(bitPattern: badStream) == -1, "fputc wrote to stdin")
        _ = try! invokeGuestStub(.free, rcx: pointer, dispatcher: &dispatcher, memory: &memory)
        require((try? invokeGuestStub(.free, rcx: pointer, dispatcher: &dispatcher, memory: &memory)) == nil,
                "A double free was not detected")

        var exitRegisters = Array(repeating: UInt64.zero, count: 16)
        exitRegisters[X64Sandbox.Register.rcx.rawValue] = 7
        dispatcher.register(.exitCRT)
        let exitOutcome = try! dispatcher.invoke(target: X64GuestImportStub.exitCRT.guestAddress, isCall: true,
                                                 returnAddress: nil, registers: &exitRegisters, memory: &memory)
        require(exitOutcome == .exitProcess && dispatcher.state.exitCode == 7, "exit() did not end the guest with its code")

        // Imports without an adapter fail with their name instead of a bad branch.
        dispatcher.registerMissingImport("msvcrt.dll!qsort", at: X64GuestImportDispatcher.missingImportTrapBase)
        var trapRegisters = Array(repeating: UInt64.zero, count: 16)
        do {
            _ = try dispatcher.invoke(target: X64GuestImportDispatcher.missingImportTrapBase, isCall: true,
                                      returnAddress: nil, registers: &trapRegisters, memory: &memory)
            require(false, "A missing import trap returned normally")
        } catch {
            require(error.localizedDescription.contains("msvcrt.dll!qsort"), "Missing import error did not name the import")
        }
        require(X64GuestRuntimeData.dataImportAddress(module: "MSVCRT.dll", symbol: "_fmode") == X64GuestRuntimeData.fmodeAddress,
                "msvcrt data imports did not resolve to guest variables")
    }

    private static func require(_ condition: Bool, _ message: String) {
        guard condition else { fatalError(message) }
    }
}
