import CryptoKit
import Foundation

struct PESectionInfo: Sendable, Identifiable {
    let name: String
    let virtualAddress: UInt32
    let virtualSize: UInt32
    let rawOffset: UInt32
    let rawSize: UInt32
    let characteristics: UInt32

    var id: String { "\(name.lowercased())!\(virtualAddress)" }
    var isReadable: Bool { (characteristics & 0x4000_0000) != 0 }
    var isWritable: Bool { (characteristics & 0x8000_0000) != 0 }
    var isExecutable: Bool { (characteristics & 0x2000_0000) != 0 }
    var permissions: String {
        "\(isReadable ? "R" : "-")\(isWritable ? "W" : "-")\(isExecutable ? "X" : "-")"
    }
}

/// Describes a sparse PE image segment without allocating or populating image memory.
/// File-backed bytes and zero-fill bytes remain separate so a future mapper can page them safely.
struct PEImageMappingSegment: Sendable, Identifiable {
    let name: String
    let virtualAddress: UInt32
    let virtualSize: UInt64
    let fileOffset: UInt32
    let fileBackedSize: UInt64
    let zeroFillSize: UInt64
    let alignmentPadding: UInt64
    let mappedSize: UInt64
    let permissions: String

    var id: String { "\(name.lowercased())!\(virtualAddress)" }
}

struct PETLSInfo: Sendable {
    let templateRVA: UInt32?
    let templateSize: UInt64
    let indexRVA: UInt32?
    let zeroFillSize: UInt32
    let characteristics: UInt32
    let callbackRVAs: [UInt32]
    var callbackCount: Int { callbackRVAs.count }
}

struct PEExceptionSummary: Sendable {
    let runtimeFunctionCount: Int
    let uniqueUnwindInfoCount: Int
    let unwindVersionCounts: [String: Int]
    let unwindFlagCounts: [String: Int]
    let handlerCount: Int
    let chainedRecordCount: Int
    let opcodeCounts: [String: Int]
    let unknownOpcodeCount: Int
}

struct PELoadConfigInfo: Sendable {
    let declaredSize: UInt32
    let securityCookieRVA: UInt32?
    let guardCFCheckPointerRVA: UInt32?
    let guardCFDispatchPointerRVA: UInt32?
    let guardCFFunctionTableRVA: UInt32?
    let guardCFFunctionCount: UInt64
    let guardFlags: UInt32
}

struct PEDataDirectoryInfo: Sendable, Identifiable {
    let index: Int
    let name: String
    let address: UInt32
    let size: UInt32
    let addressKind: String
    var id: Int { index }
}

struct PEImportGroup: Sendable, Identifiable {
    let name: String
    let modules: [String]
    var id: String { name }
}

struct PEImportLibrary: Sendable, Identifiable {
    let module: String
    let symbols: [String]
    /// IAT slot RVAs correspond to symbols by array index.
    let iatSlotRVAs: [UInt32]
    var id: String { module.lowercased() }
}

enum PEGuestPlatformModuleCategory: String, CaseIterable, Sendable {
    case graphics
    case memory
    case input
    case networking
    case audio
    case media
    case storage
    case threading
    case security
    case platformUI
    case cRuntime
    case windowsRuntime
    case other

    var displayName: String {
        switch self {
        case .graphics: return "Graphics / ray tracing"
        case .memory: return "Memory / allocation"
        case .input: return "Controller / input"
        case .networking: return "Networking / Xbox services"
        case .audio: return "Audio"
        case .media: return "Video / media"
        case .storage: return "File / storage / IPC"
        case .threading: return "Threading / synchronization"
        case .security: return "Security / cryptography"
        case .platformUI: return "Platform UI / notifications"
        case .cRuntime: return "C / C++ runtime"
        case .windowsRuntime: return "Windows runtime"
        case .other: return "Other platform dependency"
        }
    }
}

enum PEGuestPlatformModuleCoverage: String, Sendable {
    case partial = "PARTIAL"
    case unimplemented = "NOT IMPLEMENTED"
}

struct PEGuestPlatformModuleAssessment: Sendable, Identifiable {
    let module: String
    let category: PEGuestPlatformModuleCategory
    let symbolCount: Int
    let supportedSymbolCount: Int
    var coverage: PEGuestPlatformModuleCoverage {
        supportedSymbolCount > 0 ? .partial : .unimplemented
    }
    var id: String { module.lowercased() }
}

struct PEGuestPlatformCategorySummary: Sendable, Identifiable {
    let category: PEGuestPlatformModuleCategory
    let moduleCount: Int
    let partiallyCoveredModuleCount: Int
    let symbolCount: Int
    let supportedSymbolCount: Int
    var id: String { category.rawValue }
}

/// Groups imported modules by the platform service they imply. A module is only marked
/// partial when at least one exact symbol has a tested guest stub; familiar module names
/// never imply that the rest of the module is compatible.
enum PEGuestPlatformModuleCatalog {
    static func category(for module: String) -> PEGuestPlatformModuleCategory {
        switch module.lowercased() {
        case "d3d12_xs.dll", "xg_xs.dll", "xboxbvhbuilder.dll", "amd_fidelityfx_loader_xbox.dll":
            return .graphics
        case "xmem.dll", "api-ms-win-core-memory-l1-1-0.dll", "api-ms-win-core-heap-l2-1-0.dll":
            return .memory
        case "gameinput.dll":
            return .input
        case "xapu.dll", "acphal.dll":
            return .audio
        case "chad.dll", "bink2scarlett.dll", "mfplat.dll", "mfreadwrite.dll":
            return .media
        case "libhttpclient.gdk.dll", "xcrdapi.dll", "ws2_32.dll", "winhttp.dll":
            return .networking
        case "api-ms-win-core-file-l1-1-0.dll", "api-ms-win-core-file-l2-1-0.dll",
             "api-ms-win-core-namedpipe-l1-1-0.dll":
            return .storage
        case "api-ms-win-core-processthreads-l1-1-0.dll",
             "api-ms-win-core-processthreads-l1-1-1.dll",
             "api-ms-win-core-processthreads-l1-1-2.dll",
             "api-ms-win-core-synch-l1-1-0.dll",
             "api-ms-win-core-synch-l1-2-0.dll",
             "api-ms-win-core-synch-l1-2-1.dll",
             "api-ms-win-core-processtopology-l1-1-0.dll",
             "api-ms-win-core-interlocked-l1-1-0.dll":
            return .threading
        case "bcrypt.dll", "advapi32.dll", "api-ms-win-core-rtlsupport-l1-1-0.dll":
            return .security
        case "ext-ms-win-rtcore-ntuser-window-ansi-l1-1-0.dll",
             "ext-ms-win-rtcore-ntuser-window-l1-1-0.dll",
             "ext-ms-win-rtcore-ntuser-message-ansi-l1-1-0.dll",
             "ext-ms-win-rtcore-ntuser-message-l1-1-0.dll",
             "api-ms-win-core-psm-appnotify-l1-1-0.dll",
             "api-ms-win-core-psm-appnotify-l1-1-1.dll":
            return .platformUI
        default:
            let name = module.lowercased()
            if name == "msvcp140.dll" || name == "vcruntime140.dll" ||
                name == "vcruntime140_1.dll" || name.hasPrefix("api-ms-win-crt-") {
                return .cRuntime
            }
            if name.hasPrefix("api-ms-win-core-") || name.hasPrefix("ext-ms-win-") {
                return .windowsRuntime
            }
            return .other
        }
    }

    static func assessments(for libraries: [PEImportLibrary]) -> [PEGuestPlatformModuleAssessment] {
        libraries.map { library in
            let supported = library.symbols.filter {
                X64GuestImportStub.resolve(module: library.module, symbol: $0) != nil
            }.count
            return PEGuestPlatformModuleAssessment(
                module: library.module,
                category: category(for: library.module),
                symbolCount: library.symbols.count,
                supportedSymbolCount: supported
            )
        }
        .sorted {
            if $0.category.rawValue != $1.category.rawValue {
                return $0.category.rawValue < $1.category.rawValue
            }
            return $0.module.localizedCaseInsensitiveCompare($1.module) == .orderedAscending
        }
    }

    static func summaries(for libraries: [PEImportLibrary]) -> [PEGuestPlatformCategorySummary] {
        let items = assessments(for: libraries)
        return PEGuestPlatformModuleCategory.allCases.compactMap { category in
            let group = items.filter { $0.category == category }
            guard !group.isEmpty else { return nil }
            return PEGuestPlatformCategorySummary(
                category: category,
                moduleCount: group.count,
                partiallyCoveredModuleCount: group.filter { $0.coverage == .partial }.count,
                symbolCount: group.reduce(0) { $0 + $1.symbolCount },
                supportedSymbolCount: group.reduce(0) { $0 + $1.supportedSymbolCount }
            )
        }
    }
}

struct PERelocationSummary: Sendable {
    let directoryPresent: Bool
    let blockCount: Int
    let entryCount: Int
    let validatedTargetCount: Int
    let typeCounts: [String: Int]
    let sampleTargetRVAs: [String]
}

enum PEImportCompatibilityStatus: String, Codable, Sendable {
    case implemented
    case partial
    case unsupported
    case unreviewed
}

struct PEImportAssessment: Sendable, Identifiable {
    let module: String
    let symbol: String
    let status: PEImportCompatibilityStatus
    let evidence: String
    var id: String { "\(module.lowercased())!\(symbol)" }
}

/// Entries are added only when a corresponding adapter has implementation and test evidence.
/// An absent entry deliberately remains unreviewed; module-name heuristics are not compatibility proof.
enum PEImportCompatibilityCatalog {
    static let entries: [String: (PEImportCompatibilityStatus, String)] = [
        "api-ms-win-core-sysinfo-l1-1-0.dll!GetSystemTimeAsFileTime":
            (.implemented, "Bounded guest FILETIME write adapter; exercised through the x64 import-call dispatcher."),
        "api-ms-win-core-processthreads-l1-1-0.dll!GetCurrentThreadId":
            (.implemented, "Single-guest-thread identity adapter; returns a stable guest thread ID."),
        "api-ms-win-core-processthreads-l1-1-0.dll!GetCurrentProcessId":
            (.implemented, "Single-guest-process identity adapter; returns a stable guest process ID."),
        "api-ms-win-core-profile-l1-1-0.dll!QueryPerformanceCounter":
            (.implemented, "Bounded guest performance-counter write adapter; exercised through the x64 import-call dispatcher."),
        "api-ms-win-core-interlocked-l1-1-0.dll!InitializeSListHead":
            (.implemented, "Initializes a 16-byte-aligned guest x64 SLIST_HEADER to the empty state; does not claim concurrent lock-free list operations."),
        "xmem.dll!XMemIsToolsMemAvailable":
            (.partial, "Virtualizes the observed startup capability check as available; this does not provide a real Xbox tools-memory partition."),
        "xmem.dll!XMemGetWorkingSetStatistics":
            (.partial, "Supports only the observed 0x2000000A flag and 0x78-byte output range as a deterministic zero snapshot; it does not report real host working-set statistics."),
        "xmem.dll!XMemTransferMemory":
            (.partial, "Supports direction 1 with the statically observed 2 MiB-granular size range up to 16 MiB as a no-op because the guest has no separate Xbox memory partitions; unknown requests return FALSE."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_initterm":
            (.implemented, "Bounded guest CRT initializer-table dispatcher; invokes each non-null function pointer within the executable window and instruction budget."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_initterm_e":
            (.implemented, "Bounded guest CRT error-returning initializer-table dispatcher; stops on the first non-zero initializer result."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_register_thread_local_exe_atexit_callback":
            (.implemented, "Records the guest thread-local atexit callback in the bounded guest import state."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_get_narrow_winmain_command_line":
            (.implemented, "Returns a deterministic guest command-line buffer initialized in process environment memory."),
        "api-ms-win-crt-runtime-l1-1-0.dll!__p___argv":
            (.implemented, "Returns the guest argv pointer-variable address from the initialized process environment."),
        "api-ms-win-crt-runtime-l1-1-0.dll!__p___argc":
            (.implemented, "Returns the guest argc variable address from the initialized process environment."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_set_app_type":
            (.implemented, "Stores the bounded guest CRT application-type setting."),
        "api-ms-win-crt-stdio-l1-1-0.dll!_set_fmode":
            (.implemented, "Stores the bounded guest CRT file-mode setting."),
        "api-ms-win-crt-stdio-l1-1-0.dll!__p__commode":
            (.implemented, "Returns the guest commode variable address in process environment memory."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_configure_narrow_argv":
            (.implemented, "Stores the narrow-argv configuration mode in guest CRT state."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_initialize_narrow_environment":
            (.implemented, "Marks the bounded guest narrow environment as initialized."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_initialize_onexit_table":
            (.implemented, "Initializes a guest on-exit table with bounded array pointers and capacity."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_register_onexit_function":
            (.implemented, "Adds a callback to a validated guest on-exit table and advances its end pointer."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_crt_atexit":
            (.implemented, "Records a guest CRT atexit callback in bounded import state."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_errno":
            (.implemented, "Returns the guest errno variable address in process environment memory."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_get_errno":
            (.implemented, "Writes the guest CRT errno value to a caller-supplied guest pointer."),
        "api-ms-win-crt-runtime-l1-1-0.dll!_set_errno":
            (.implemented, "Updates guest CRT errno state and synchronizes its guest memory variable."),
        "api-ms-win-crt-math-l1-1-0.dll!__setusermatherr":
            (.implemented, "Stores the guest user-math-error handler pointer."),
        "api-ms-win-crt-locale-l1-1-0.dll!_configthreadlocale":
            (.implemented, "Stores the guest thread-locale mode and returns the previous mode."),
        "api-ms-win-core-psm-appnotify-l1-1-0.dll!RegisterAppStateChangeNotification":
            (.implemented, "Records callback/context and writes a synthetic guest notification handle; no host lifecycle callback is delivered."),
        "api-ms-win-core-psm-appnotify-l1-1-0.dll!UnregisterAppStateChangeNotification":
            (.implemented, "Removes a previously registered guest app-state notification handle."),
        "api-ms-win-core-psm-appnotify-l1-1-1.dll!RegisterAppConstrainedChangeNotification":
            (.implemented, "Records callback/context and writes a synthetic guest constrained-state handle; no host lifecycle callback is delivered."),
        "api-ms-win-core-psm-appnotify-l1-1-1.dll!UnregisterAppConstrainedChangeNotification":
            (.implemented, "Removes a previously registered guest constrained-state notification handle.")
    ]

    static func assessment(module: String, symbol: String) -> PEImportAssessment {
        let key = "\(module.lowercased())!\(symbol)"
        let record = entries[key]
        return PEImportAssessment(
            module: module,
            symbol: symbol,
            status: record?.0 ?? .unreviewed,
            evidence: record?.1 ?? "No tested compatibility adapter is registered."
        )
    }
}

/// Ordered import-to-IAT slot inventory used as the input to a future guest import dispatcher.
/// It deliberately contains no host function pointers and does not claim an adapter exists.
struct PEImportBindingSlot: Sendable, Identifiable {
    let module: String
    let symbol: String
    let iatSlotRVA: UInt32?
    let assessment: PEImportAssessment
    var id: String { "\(module.lowercased())!\(symbol)!\(iatSlotRVA.map(String.init) ?? "missing")" }
}

struct PEImportBindingPlan: Sendable {
    let slots: [PEImportBindingSlot]

    init(libraries: [PEImportLibrary]) {
        slots = libraries.flatMap { library in
            library.symbols.enumerated().map { index, symbol in
                PEImportBindingSlot(
                    module: library.module,
                    symbol: symbol,
                    iatSlotRVA: index < library.iatSlotRVAs.count ? library.iatSlotRVAs[index] : nil,
                    assessment: PEImportCompatibilityCatalog.assessment(module: library.module, symbol: symbol)
                )
            }
        }
    }

    var slotCount: Int { slots.count }
    var mappedSlotCount: Int { slots.filter { $0.iatSlotRVA != nil }.count }
    var missingSlotCount: Int { slotCount - mappedSlotCount }
    var resolvableStubCount: Int {
        slots.filter { X64GuestImportStub.resolve(module: $0.module, symbol: $0.symbol) != nil }.count
    }
    var unresolvedResolverCount: Int { slotCount - resolvableStubCount }
    var implementedAdapterCount: Int { slots.filter { $0.assessment.status == .implemented }.count }
    var unresolvedAdapterCount: Int { slotCount - implementedAdapterCount }
}

struct PEGuestImportBindingReport: Sendable {
    let boundCount: Int
    let unresolvedCount: Int
    let missingIATSlotCount: Int
}

enum PEGuestImportBindingError: LocalizedError {
    case duplicateIATSlot(UInt32)

    var errorDescription: String? {
        switch self {
        case .duplicateIATSlot(let rva):
            return "Multiple imported symbols claim the same IAT slot at RVA 0x\(String(rva, radix: 16, uppercase: true))."
        }
    }
}

/// Resolves only exact, explicitly tested module/symbol pairs. Unknown imports remain untouched
/// and will fail closed if the guest attempts to call them.
enum PEGuestImportBinder {
    static func bind(
        report: PEInspectionReport,
        image: inout PEGuestAddressSpace,
        dispatcher: inout X64GuestImportDispatcher
    ) throws -> PEGuestImportBindingReport {
        try bind(libraries: report.importLibraries, image: &image, dispatcher: &dispatcher)
    }

    static func bind(
        libraries: [PEImportLibrary],
        image: inout PEGuestAddressSpace,
        dispatcher: inout X64GuestImportDispatcher
    ) throws -> PEGuestImportBindingReport {
        let plan = PEImportBindingPlan(libraries: libraries)
        // Validate slot uniqueness before patching any IAT entry. A malformed import table
        // must not make two unrelated symbols alias the same guest thunk location.
        var claimedIATSlots = Set<UInt32>()
        for slot in plan.slots {
            guard let rva = slot.iatSlotRVA else { continue }
            guard claimedIATSlots.insert(rva).inserted else {
                throw PEGuestImportBindingError.duplicateIATSlot(rva)
            }
        }

        var bound = 0
        var unresolved = 0
        var missingSlots = 0

        for slot in plan.slots {
            guard let iatRVA = slot.iatSlotRVA else {
                missingSlots += 1
                continue
            }
            let (iatAddress, overflow) = image.imageBase.addingReportingOverflow(UInt64(iatRVA))
            guard !overflow else { throw PEImageReadError.unmappedRange }
            func writeSlot(_ value: UInt64) throws {
                let bytes = Data((0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) })
                try image.loaderWrite(bytes, at: iatAddress)
            }
            if let dataAddress = X64GuestRuntimeData.dataImportAddress(module: slot.module, symbol: slot.symbol) {
                try writeSlot(dataAddress)
                bound += 1
                continue
            }
            guard let stub = X64GuestImportStub.resolve(module: slot.module, symbol: slot.symbol) else {
                // Point the slot at a per-import trap so a call reports which import is missing.
                let trap = X64GuestImportDispatcher.missingImportTrapBase + UInt64(unresolved) * 16
                try writeSlot(trap)
                dispatcher.registerMissingImport("\(slot.module)!\(slot.symbol)", at: trap)
                unresolved += 1
                continue
            }
            let bytes = Data((0..<8).map { UInt8(truncatingIfNeeded: stub.guestAddress >> ($0 * 8)) })
            try image.loaderWrite(bytes, at: iatAddress)
            dispatcher.register(stub)
            bound += 1
        }

        return PEGuestImportBindingReport(
            boundCount: bound,
            unresolvedCount: unresolved,
            missingIATSlotCount: missingSlots
        )
    }
}

struct PEInspectionReport: Sendable {
    let fileName: String
    let fileSize: Int
    let sha256: String
    let architecture: String
    let machine: String
    let subsystem: String
    let dllCharacteristics: UInt16
    let imageBase: UInt64
    let entryPointRVA: UInt32
    let sizeOfImage: UInt32
    let sizeOfHeaders: UInt32
    let sectionAlignment: UInt32
    let fileAlignment: UInt32
    let sectionNames: [String]
    let sectionDetails: [PESectionInfo]
    let dataDirectories: [PEDataDirectoryInfo]
    let exceptionFunctionEntryCount: Int?
    let exceptionSummary: PEExceptionSummary?
    let tlsInfo: PETLSInfo?
    let loadConfigInfo: PELoadConfigInfo?
    let importLibraries: [PEImportLibrary]
    let hasCLRHeader: Bool

    /// A metadata-only sparse mapping plan. It intentionally does not allocate SizeOfImage.
    var imageMappingPlan: [PEImageMappingSegment] {
        let alignment = UInt64(max(1, sectionAlignment))
        var segments = [PEImageMappingSegment(
            name: "headers", virtualAddress: 0, virtualSize: UInt64(sizeOfHeaders),
            fileOffset: 0, fileBackedSize: UInt64(sizeOfHeaders), zeroFillSize: 0,
            alignmentPadding: 0, mappedSize: UInt64(sizeOfHeaders), permissions: "R--"
        )]
        for section in sectionDetails {
            let span = max(UInt64(section.virtualSize), UInt64(section.rawSize))
            let remainder = span % alignment
            let mapped = remainder == 0 ? span : span + (alignment - remainder)
            segments.append(PEImageMappingSegment(
                name: section.name, virtualAddress: section.virtualAddress,
                virtualSize: UInt64(section.virtualSize), fileOffset: section.rawOffset,
                fileBackedSize: UInt64(section.rawSize),
                zeroFillSize: UInt64(section.virtualSize > section.rawSize ? section.virtualSize - section.rawSize : 0),
                alignmentPadding: mapped - span, mappedSize: mapped,
                permissions: section.permissions
            ))
        }
        return segments
    }
    var sparseMappedByteCount: UInt64 { imageMappingPlan.reduce(0) { $0 + $1.mappedSize } }

    var dllCharacteristicFlags: [String] {
        let flags: [(UInt16, String)] = [
            (0x0020, "HIGH_ENTROPY_VA"), (0x0040, "DYNAMIC_BASE"),
            (0x0080, "FORCE_INTEGRITY"), (0x0100, "NX_COMPAT"),
            (0x0200, "NO_ISOLATION"), (0x0400, "NO_SEH"),
            (0x0800, "NO_BIND"), (0x1000, "APPCONTAINER"),
            (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"),
            (0x8000, "TERMINAL_SERVER_AWARE")
        ]
        return flags.filter { dllCharacteristics & $0.0 != 0 }.map(\.1)
    }

    var importBindingPlan: PEImportBindingPlan { PEImportBindingPlan(libraries: importLibraries) }
    var importedModules: [String] { importLibraries.map(\.module) }
    var importedSymbolCount: Int { importLibraries.reduce(0) { $0 + $1.symbols.count } }
    var importAssessments: [PEImportAssessment] {
        importLibraries.flatMap { library in
            library.symbols.map { PEImportCompatibilityCatalog.assessment(module: library.module, symbol: $0) }
        }
    }
    var implementedImportCount: Int { importAssessments.filter { $0.status == .implemented }.count }
    var partialImportCount: Int { importAssessments.filter { $0.status == .partial }.count }
    var unsupportedImportCount: Int { importAssessments.filter { $0.status == .unsupported }.count }
    var unreviewedImportCount: Int { importAssessments.filter { $0.status == .unreviewed }.count }
    let hasResourceDirectory: Bool
    let relocationSummary: PERelocationSummary

    var matchesRecordedReferenceHash: Bool {
        sha256.caseInsensitiveCompare(PEInspector.recordedReferenceSHA256) == .orderedSame
    }

    var importGroups: [PEImportGroup] {
        var grouped: [String: [String]] = [:]
        for module in importedModules {
            let name = module.lowercased()
            let category: String
            if name.contains("d3d12") || name.contains("bvh") {
                category = "Graphics and GPU"
            } else if name.contains("xmem") || name.contains("memory") {
                category = "Memory"
            } else if name.contains("xapu") || name.contains("acphal")
                        || name.contains("bink") || name.contains("xaudio")
                        || name.contains("xma") {
                category = "Audio and video"
            } else if name.contains("gameinput") || name.contains("xinput") {
                category = "Input"
            } else if name.contains("directstorage") || name.contains("storage") {
                category = "Storage"
            } else if name.contains("http") || name.contains("socket")
                        || name.contains("wininet") {
                category = "Networking"
            } else if name.contains("xg_") || name.contains("xgame")
                        || name.contains("xuser") || name.contains("xasync") {
                category = "Xbox platform services"
            } else {
                category = "Other"
            }
            grouped[category, default: []].append(module)
        }

        let order = [
            "Graphics and GPU", "Memory", "Xbox platform services",
            "Storage", "Audio and video", "Input", "Networking", "Other"
        ]
        return order.compactMap { category in
            guard let modules = grouped[category], !modules.isEmpty else { return nil }
            return PEImportGroup(name: category, modules: modules.sorted())
        }
    }

    var formattedSize: String {
        ByteCountFormatter.string(fromByteCount: Int64(fileSize), countStyle: .file)
    }

    var manifestJSON: String {
        let payload: [String: Any] = [
            "format": "Victoria PE Import Inventory",
            "schemaVersion": 9,
            "fileName": fileName,
            "fileSize": fileSize,
            "sha256": sha256,
            "architecture": architecture,
            "machine": machine,
            "subsystem": subsystem,
            "dllCharacteristics": String(format: "0x%04X", dllCharacteristics),
            "dllCharacteristicFlags": dllCharacteristicFlags,
            "imageLayout": [
                "imageBase": String(format: "0x%016llX", imageBase),
                "entryPointRVA": String(format: "0x%08X", entryPointRVA),
                "sizeOfImage": sizeOfImage,
                "sizeOfHeaders": sizeOfHeaders,
                "sectionAlignment": sectionAlignment,
                "fileAlignment": fileAlignment
            ] as [String: Any],
            "sparseImageMappingPlan": imageMappingPlan.map { segment in
                [
                    "name": segment.name,
                    "virtualAddress": String(format: "0x%08X", segment.virtualAddress),
                    "virtualSize": segment.virtualSize,
                    "fileOffset": segment.fileOffset,
                    "fileBackedSize": segment.fileBackedSize,
                    "zeroFillSize": segment.zeroFillSize,
                    "alignmentPadding": segment.alignmentPadding,
                    "mappedSize": segment.mappedSize,
                    "permissions": segment.permissions
                ] as [String: Any]
            },
            "sparseMappedByteCount": sparseMappedByteCount,
            "exceptionFunctionEntryCount": exceptionFunctionEntryCount as Any? ?? NSNull(),
            "exceptionSummary": exceptionSummary.map { summary in
                [
                    "runtimeFunctionCount": summary.runtimeFunctionCount,
                    "uniqueUnwindInfoCount": summary.uniqueUnwindInfoCount,
                    "unwindVersionCounts": summary.unwindVersionCounts,
                    "unwindFlagCounts": summary.unwindFlagCounts,
                    "handlerCount": summary.handlerCount,
                    "chainedRecordCount": summary.chainedRecordCount,
                    "opcodeCounts": summary.opcodeCounts,
                    "unknownOpcodeCount": summary.unknownOpcodeCount
                ] as [String: Any]
            } as Any? ?? NSNull(),
            "loadConfig": loadConfigInfo.map { loadConfig in
                [
                    "declaredSize": loadConfig.declaredSize,
                    "securityCookieRVA": loadConfig.securityCookieRVA.map { String(format: "0x%08X", $0) } as Any? ?? NSNull(),
                    "guardCFCheckPointerRVA": loadConfig.guardCFCheckPointerRVA.map { String(format: "0x%08X", $0) } as Any? ?? NSNull(),
                    "guardCFDispatchPointerRVA": loadConfig.guardCFDispatchPointerRVA.map { String(format: "0x%08X", $0) } as Any? ?? NSNull(),
                    "guardCFFunctionTableRVA": loadConfig.guardCFFunctionTableRVA.map { String(format: "0x%08X", $0) } as Any? ?? NSNull(),
                    "guardCFFunctionCount": loadConfig.guardCFFunctionCount,
                    "guardFlags": String(format: "0x%08X", loadConfig.guardFlags)
                ] as [String: Any]
            } as Any? ?? NSNull(),
            "tls": tlsInfo.map { tls in
                [
                    "templateSize": tls.templateSize,
                    "zeroFillSize": tls.zeroFillSize,
                    "characteristics": String(format: "0x%08X", tls.characteristics),
                    "callbackCount": tls.callbackCount
                ] as [String: Any]
            } as Any? ?? NSNull(),
            "dataDirectories": dataDirectories.map { directory in
                [
                    "index": directory.index,
                    "name": directory.name,
                    "address": String(format: "0x%08X", directory.address),
                    "size": directory.size,
                    "addressKind": directory.addressKind
                ] as [String: Any]
            },
            "sections": sectionDetails.map { section in
                [
                    "name": section.name,
                    "virtualAddress": String(format: "0x%08X", section.virtualAddress),
                    "virtualSize": section.virtualSize,
                    "rawOffset": section.rawOffset,
                    "rawSize": section.rawSize,
                    "characteristics": String(format: "0x%08X", section.characteristics),
                    "permissions": section.permissions
                ] as [String: Any]
            },
            "imports": importLibraries.map { library in
                [
                    "module": library.module,
                    "symbols": library.symbols,
                    "iatSlotRVAs": library.iatSlotRVAs.map { String(format: "0x%08X", $0) }
                ] as [String: Any]
            },
            "compatibilityAssessments": importAssessments.map { assessment in
                [
                    "module": assessment.module,
                    "symbol": assessment.symbol,
                    "status": assessment.status.rawValue,
                    "evidence": assessment.evidence
                ] as [String: Any]
            },
            "baseRelocations": [
                "directoryPresent": relocationSummary.directoryPresent,
                "blockCount": relocationSummary.blockCount,
                "entryCount": relocationSummary.entryCount,
                "validatedTargetCount": relocationSummary.validatedTargetCount,
                "typeCounts": relocationSummary.typeCounts,
                "sampleTargetRVAs": relocationSummary.sampleTargetRVAs
            ] as [String: Any]
        ]
        guard let data = try? JSONSerialization.data(
            withJSONObject: payload,
            options: [.prettyPrinted, .sortedKeys]
        ), let json = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return json
    }

}

/// Read-only, file-backed view of a validated PE image. It reads only requested
/// ranges and synthesizes zero-fill bytes; it never allocates SizeOfImage.
struct PEImageReadOnlyView: Sendable {
    static let defaultMaximumReadSize = 16_777_216
    let url: URL
    let segments: [PEImageMappingSegment]
    let maximumReadSize: Int

    init(url: URL, report: PEInspectionReport, maximumReadSize: Int = Self.defaultMaximumReadSize) {
        self.url = url
        self.segments = report.imageMappingPlan
        self.maximumReadSize = maximumReadSize
    }

    func read(rva: UInt32, count: Int) throws -> Data {
        guard count >= 0, count <= maximumReadSize else {
            throw PEImageReadError.readLimitExceeded
        }
        if count == 0 { return Data() }

        let start = UInt64(rva)
        let length = UInt64(count)
        let (end, overflow) = start.addingReportingOverflow(length)
        guard !overflow,
              let segment = segments.first(where: { candidate in
                  let segmentStart = UInt64(candidate.virtualAddress)
                  return start >= segmentStart && end <= segmentStart + candidate.mappedSize
              }) else {
            throw PEImageReadError.unmappedRange
        }
        guard segment.permissions.contains("R") else {
            throw PEImageReadError.accessDenied
        }

        let delta = start - UInt64(segment.virtualAddress)
        let fileAvailable = delta < segment.fileBackedSize
            ? min(length, segment.fileBackedSize - delta)
            : 0
        var result = Data()
        result.reserveCapacity(count)

        if fileAvailable > 0 {
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed { url.stopAccessingSecurityScopedResource() }
            }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let (offset, offsetOverflow) = UInt64(segment.fileOffset).addingReportingOverflow(delta)
            guard !offsetOverflow else { throw PEImageReadError.invalidFileOffset }
            try handle.seek(toOffset: offset)
            var remaining = Int(fileAvailable)
            while remaining > 0 {
                let bytes = try handle.read(upToCount: remaining) ?? Data()
                guard !bytes.isEmpty else {
                    throw PEImageReadError.truncatedBackingFile
                }
                result.append(bytes)
                remaining -= bytes.count
            }
        }

        let zeroFillCount = count - result.count
        if zeroFillCount > 0 {
            result.append(Data(repeating: 0, count: zeroFillCount))
        }
        return result
    }
}

/// Small LRU cache of PE-backed executable pages. This is an instruction-fetch
/// foundation only; it is not a CPU, ABI, import resolver, or runnable process.
struct PEImagePageCache: Sendable {
    static let pageSize = 4096
    static let maximumExecutableReadSize = 16_777_216
    let base: PEImageReadOnlyView
    let maximumCachedPages: Int
    private(set) var pages: [UInt32: Data] = [:]
    private var accessOrder: [UInt32] = []

    init(base: PEImageReadOnlyView, maximumCachedPages: Int = 64) {
        self.base = base
        self.maximumCachedPages = max(1, maximumCachedPages)
    }

    var cachedPageCount: Int { pages.count }

    mutating func readExecutable(rva: UInt32, count: Int) throws -> Data {
        guard count >= 0, count <= Self.maximumExecutableReadSize else {
            throw PEImageReadError.pageCacheReadLimit
        }
        if count == 0 { return Data() }

        let start = UInt64(rva)
        let (end, overflow) = start.addingReportingOverflow(UInt64(count))
        guard !overflow, end <= UInt64(UInt32.max) + 1 else {
            throw PEImageReadError.unmappedRange
        }

        // The PE entry-point window is page-aligned and contiguous within one executable
        // section. Read it in one file operation, then populate the bounded page cache.
        // This avoids opening the selected file once for each of thousands of pages.
        if rva % UInt32(Self.pageSize) == 0 && count % Self.pageSize == 0 {
            let requestedSegment = base.segments.first { candidate in
                let lower = UInt64(candidate.virtualAddress)
                let upper = lower + candidate.mappedSize
                return start >= lower && end <= upper && candidate.permissions.contains("X")
            }
            guard requestedSegment != nil else { throw PEImageReadError.executeAccessDenied }

            let pageCount = count / Self.pageSize
            let pageRVAs = (0..<pageCount).map { rva + UInt32($0 * Self.pageSize) }
            if pageRVAs.allSatisfy({ pages[$0] != nil }) {
                var cachedOutput = Data()
                cachedOutput.reserveCapacity(count)
                for pageRVA in pageRVAs {
                    if let page = pages[pageRVA] { cachedOutput.append(page) }
                }
                return cachedOutput
            }

            let output = try base.read(rva: rva, count: count)
            for (index, pageRVA) in pageRVAs.enumerated() {
                let lower = index * Self.pageSize
                let page = output.subdata(in: lower..<(lower + Self.pageSize))
                pages[pageRVA] = page
                accessOrder.removeAll { $0 == pageRVA }
                accessOrder.append(pageRVA)
                while pages.count > maximumCachedPages, let oldest = accessOrder.first {
                    accessOrder.removeFirst()
                    pages.removeValue(forKey: oldest)
                }
            }
            return output
        }

        var output = Data()
        output.reserveCapacity(count)
        var cursor = start
        while cursor < end {
            let pageRVA = UInt32(cursor & ~UInt64(Self.pageSize - 1))
            let pageOffset = Int(cursor - UInt64(pageRVA))
            let chunkCount = min(Int(end - cursor), Self.pageSize - pageOffset)
            let segment = base.segments.first { candidate in
                let lower = UInt64(candidate.virtualAddress)
                let upper = lower + candidate.mappedSize
                return cursor >= lower && cursor + UInt64(chunkCount) <= upper
            }
            guard let segment, segment.permissions.contains("X") else {
                throw PEImageReadError.executeAccessDenied
            }
            let page = try cachedPage(at: pageRVA)
            output.append(page.subdata(in: pageOffset..<(pageOffset + chunkCount)))
            cursor += UInt64(chunkCount)
        }
        return output
    }

    private mutating func cachedPage(at rva: UInt32) throws -> Data {
        if let existing = pages[rva] {
            accessOrder.removeAll { $0 == rva }
            accessOrder.append(rva)
            return existing
        }
        let page = try base.read(rva: rva, count: Self.pageSize)
        pages[rva] = page
        accessOrder.append(rva)
        while pages.count > maximumCachedPages, let oldest = accessOrder.first {
            accessOrder.removeFirst()
            pages.removeValue(forKey: oldest)
        }
        return page
    }
}

/// Fetches a small, bounded instruction window from a validated PE entry point.
/// Bytes are sourced through the executable-only page cache; this does not decode or execute them.
enum PEEntryPointFetch {
    static let maximumWindowBytes = 256

    enum FetchError: Error {
        case missingEntryPoint
        case invalidWindowSize
    }

    static func read(url: URL, report: PEInspectionReport, count: Int = 16) throws -> Data {
        guard report.entryPointRVA != 0 else { throw FetchError.missingEntryPoint }
        guard count > 0 && count <= maximumWindowBytes else { throw FetchError.invalidWindowSize }
        var cache = PEImagePageCache(
            base: PEImageReadOnlyView(url: url, report: report),
            maximumCachedPages: 2
        )
        return try cache.readExecutable(rva: report.entryPointRVA, count: count)
    }
}

struct PEGuestRelocationReport: Sendable {
    let blockCount: Int
    let entryCount: Int
    let dir64Applied: Int
    let absolutePaddingEntries: Int
}

/// Applies validated PE32+ DIR64 relocations to the guest-only patch overlay.
/// The source executable remains unchanged; unsupported relocation types fail closed.
enum PEGuestRelocationLoader {
    static let maximumDirectoryBytes = 2_097_152
    static let maximumBlocks = 65_536
    static let maximumEntries = 1_000_000

    static func apply(report: PEInspectionReport, to memory: inout PEGuestAddressSpace) throws -> PEGuestRelocationReport {
        guard let directory = report.dataDirectories.first(where: { $0.index == 5 }),
              directory.address != 0, directory.size != 0 else {
            return PEGuestRelocationReport(blockCount: 0, entryCount: 0, dir64Applied: 0, absolutePaddingEntries: 0)
        }
        guard directory.addressKind == "RVA", directory.size >= 8,
              directory.size <= maximumDirectoryBytes else {
            throw PERelocationApplyError.invalidDirectory
        }

        let delta: Int64
        if memory.imageBase >= report.imageBase {
            let difference = memory.imageBase - report.imageBase
            guard difference <= UInt64(Int64.max) else { throw PERelocationApplyError.relocationOverflow }
            delta = Int64(difference)
        } else {
            let difference = report.imageBase - memory.imageBase
            guard difference <= UInt64(Int64.max) else { throw PERelocationApplyError.relocationOverflow }
            delta = -Int64(difference)
        }

        let (directoryAddress, addressOverflow) = memory.imageBase.addingReportingOverflow(UInt64(directory.address))
        guard !addressOverflow else { throw PERelocationApplyError.invalidDirectory }
        var bytes = Data()
        bytes.reserveCapacity(Int(directory.size))
        var directoryOffset = 0
        while directoryOffset < Int(directory.size) {
            let remaining = Int(directory.size) - directoryOffset
            let chunkCount = min(remaining, memory.base.maximumReadSize)
            let (chunkAddress, chunkOverflow) = directoryAddress.addingReportingOverflow(UInt64(directoryOffset))
            guard !chunkOverflow else { throw PERelocationApplyError.invalidDirectory }
            bytes.append(try memory.read(at: chunkAddress, count: chunkCount))
            directoryOffset += chunkCount
        }
        var consumed = 0
        var blocks = 0
        var entries = 0
        var applied = 0
        var absolute = 0
        var seenTargets = Set<UInt32>()
        var targetRVAs: [UInt32] = []

        func u16(_ offset: Int) throws -> UInt16 {
            guard offset >= 0, offset <= bytes.count - 2 else { throw PERelocationApplyError.invalidDirectory }
            return UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
        }
        func u32(_ offset: Int) throws -> UInt32 {
            guard offset >= 0, offset <= bytes.count - 4 else { throw PERelocationApplyError.invalidDirectory }
            return UInt32(bytes[offset]) | (UInt32(bytes[offset + 1]) << 8) |
                (UInt32(bytes[offset + 2]) << 16) | (UInt32(bytes[offset + 3]) << 24)
        }

        while consumed < bytes.count {
            guard bytes.count - consumed >= 8, blocks < maximumBlocks else {
                throw PERelocationApplyError.invalidBlock
            }
            let pageRVA = try u32(consumed)
            let blockSize = try u32(consumed + 4)
            guard pageRVA & 0xFFF == 0, blockSize >= 8, blockSize % 2 == 0,
                  UInt64(blockSize) <= UInt64(bytes.count - consumed) else {
                throw PERelocationApplyError.invalidBlock
            }
            let blockEntries = Int((blockSize - 8) / 2)
            guard entries <= maximumEntries - blockEntries else {
                throw PERelocationApplyError.entryLimitExceeded
            }
            for index in 0..<blockEntries {
                let item = try u16(consumed + 8 + index * 2)
                let type = item >> 12
                entries += 1
                if type == 0 {
                    absolute += 1
                    continue
                }
                guard type == 10 else { throw PERelocationApplyError.unsupportedRelocationType(type) }
                let (targetRVA, overflow) = pageRVA.addingReportingOverflow(UInt32(item & 0x0FFF))
                guard !overflow, UInt64(targetRVA) + 8 <= UInt64(report.sizeOfImage),
                      seenTargets.insert(targetRVA).inserted else {
                    throw PERelocationApplyError.invalidTarget
                }
                guard memory.base.segments.contains(where: { segment in
                    let lower = UInt64(segment.virtualAddress)
                    let upper = lower + segment.mappedSize
                    return segment.permissions.contains("R") &&
                        UInt64(targetRVA) >= lower && UInt64(targetRVA) + 8 <= upper
                }) else {
                    throw PERelocationApplyError.invalidTarget
                }
                targetRVAs.append(targetRVA)
                applied += 1
            }
            blocks += 1
            consumed += Int(blockSize)
        }

        // Read original relocation targets a page at a time. The executable may contain
        // hundreds of thousands of fixups; opening the file once per 8-byte target is too costly.
        var sourcePages: [UInt32: (startRVA: UInt32, bytes: Data)] = [:]
        var patches: [(UInt32, UInt64)] = []
        patches.reserveCapacity(targetRVAs.count)
        for targetRVA in targetRVAs {
            let pageRVA = targetRVA & ~UInt32(PEImagePageCache.pageSize - 1)
            guard let segment = memory.base.segments.first(where: { candidate in
                let lower = UInt64(candidate.virtualAddress)
                let upper = lower + candidate.mappedSize
                return UInt64(targetRVA) >= lower && UInt64(targetRVA) + 8 <= upper
            }) else {
                throw PERelocationApplyError.invalidTarget
            }
            let segmentStart = UInt64(segment.virtualAddress)
            let segmentEnd = segmentStart + segment.mappedSize
            let pageStart = UInt64(pageRVA)
            let readStart = max(pageStart, segmentStart)
            let readEnd = min(pageStart + UInt64(PEImagePageCache.pageSize), segmentEnd)
            let original: UInt64
            if UInt64(targetRVA) + 8 <= readEnd {
                let cached: (startRVA: UInt32, bytes: Data)
                if let existing = sourcePages[pageRVA] {
                    cached = existing
                } else {
                    let startRVA = UInt32(readStart)
                    let pageBytes = try memory.overlay.read(
                        rva: startRVA,
                        count: Int(readEnd - readStart)
                    )
                    cached = (startRVA, pageBytes)
                    sourcePages[pageRVA] = cached
                }
                let offset = Int(UInt64(targetRVA) - UInt64(cached.startRVA))
                guard offset >= 0, offset <= cached.bytes.count - 8 else {
                    throw PERelocationApplyError.invalidTarget
                }
                original = (0..<8).reduce(UInt64.zero) {
                    $0 | (UInt64(cached.bytes[offset + $1]) << ($1 * 8))
                }
            } else {
                let (targetAddress, overflow) = memory.imageBase.addingReportingOverflow(UInt64(targetRVA))
                guard !overflow else { throw PERelocationApplyError.invalidTarget }
                let targetBytes = try memory.read(at: targetAddress, count: 8)
                original = targetBytes.enumerated().reduce(UInt64.zero) {
                    $0 | (UInt64($1.element) << ($1.offset * 8))
                }
            }

            let relocated: UInt64
            if delta >= 0 {
                let (value, overflow) = original.addingReportingOverflow(UInt64(delta))
                guard !overflow else { throw PERelocationApplyError.relocationOverflow }
                relocated = value
            } else {
                let (value, overflow) = original.subtractingReportingOverflow(delta.magnitude)
                guard !overflow else { throw PERelocationApplyError.relocationOverflow }
                relocated = value
            }
            patches.append((targetRVA, relocated))
        }

        for (targetRVA, value) in patches {
            let (targetAddress, overflow) = memory.imageBase.addingReportingOverflow(UInt64(targetRVA))
            guard !overflow else { throw PERelocationApplyError.invalidTarget }
            let patch = Data((0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) })
            try memory.loaderWrite(patch, at: targetAddress)
        }
        return PEGuestRelocationReport(
            blockCount: blocks, entryCount: entries,
            dir64Applied: applied, absolutePaddingEntries: absolute
        )
    }
}

/// Minimal guest process memory composed of a sparse PE image and a bounded synthetic stack.
/// A bounded guest stack is combined with the sparse PE image. Cross-region accesses fail closed.
enum X64ProcessMemoryError: LocalizedError {
    case tlsAlreadyInitialized
    case invalidTLSTemplate
    case tlsRegionTooLarge
    case commandLineTooLarge

    var errorDescription: String? {
        switch self {
        case .tlsAlreadyInitialized: return "Guest TLS has already been initialized."
        case .invalidTLSTemplate: return "The PE TLS template metadata is incomplete."
        case .tlsRegionTooLarge: return "The PE TLS block exceeds the 1 MiB guest safety limit."
        case .commandLineTooLarge: return "The guest command line exceeds its bounded environment buffer."
        }
    }
}

struct X64ProcessMemory: Sendable, X64MemoryAccess {
    static let tlsBaseAddress: UInt64 = 0x0000_7FFE_0000_0000
    static let tlsVectorBaseAddress: UInt64 = 0x0000_7FFE_4000_0000
    static let tlsVectorSize = 4_096
    static let environmentBaseAddress: UInt64 = 0x0000_7FFE_1000_0000
    static let tebBaseAddress: UInt64 = 0x0000_7FFE_2000_0000
    static let pebBaseAddress: UInt64 = 0x0000_7FFE_3000_0000
    static let environmentBufferSize = 4_096
    static let argvPointerVariableAddress: UInt64 = environmentBaseAddress + 0x20
    static let argcVariableAddress: UInt64 = environmentBaseAddress + 0x30
    static let argvArrayAddress: UInt64 = environmentBaseAddress + 0x40
    static let argv0Address: UInt64 = environmentBaseAddress + 0x100
    static let commandLineAddress: UInt64 = environmentBaseAddress + 0x200
    static let maximumTLSBytes = 1_048_576

    var image: PEGuestAddressSpace
    let guestImageSize: UInt64
    var stack: X64VirtualMemory
    var environment: X64VirtualMemory
    let guestEnvironment: PEGuestBootstrapEnvironment
    var teb: X64VirtualMemory
    var peb: X64VirtualMemory
    /// C runtime variables and adapter buffers at fixed guest addresses (X64GuestRuntimeData).
    var runtimeData: X64VirtualMemory
    var heap = X64GuestHeap()
    private(set) var tlsVector: X64VirtualMemory?
    private(set) var tlsBlock: X64VirtualMemory?
    private(set) var tlsIndexAddress: UInt64?
    private(set) var tlsIndexValue: UInt32?
    private(set) var tlsCallbackAddresses: [UInt64] = []
    private(set) var tlsInitialized = false

    init(
        url: URL,
        report: PEInspectionReport,
        guestImageBase: UInt64? = nil,
        stackSize: Int = 65_536,
        maximumCachedPages: Int = 2,
        commandLine: String = "",
        executableName: String = "game.exe",
        guestEnvironment: PEGuestBootstrapEnvironment = .testEnvironment
    ) throws {
        image = PEGuestAddressSpace(
            url: url, report: report, guestImageBase: guestImageBase,
            maximumCachedPages: maximumCachedPages
        )
        guestImageSize = UInt64(report.sizeOfImage)
        stack = try X64VirtualMemory(baseAddress: 0, size: stackSize, access: .readWrite)
        try stack.writeUInt64(0x0000_7FFF_FF00_FF00, at: stack.baseAddress + UInt64(stack.size) - 0x28)
        let commandLineBytes = Array(commandLine.utf8)
        let executableNameBytes = Array(executableName.utf8)
        guard commandLineBytes.count < Self.environmentBufferSize - 0x200,
              executableNameBytes.count < Self.environmentBufferSize - 0x100 else {
            throw X64ProcessMemoryError.commandLineTooLarge
        }
        var environmentMemory = try X64VirtualMemory(
            baseAddress: Self.environmentBaseAddress,
            size: Self.environmentBufferSize,
            access: .readWrite
        )
        try environmentMemory.writeUInt64(Self.argvArrayAddress, at: guestEnvironment.argvPointerVariableAddress)
        try environmentMemory.writeUInt32(1, at: guestEnvironment.argcVariableAddress)
        try environmentMemory.writeUInt64(Self.argv0Address, at: Self.argvArrayAddress)
        try environmentMemory.writeUInt64(0, at: Self.argvArrayAddress + 8)
        try environmentMemory.write(executableNameBytes + [0], at: Self.argv0Address)
        try environmentMemory.write(commandLineBytes + [0], at: guestEnvironment.commandLineAddress)
        environment = environmentMemory
        self.guestEnvironment = guestEnvironment

        var pebMemory = try X64VirtualMemory(
            baseAddress: Self.pebBaseAddress, size: 4_096, access: .readWrite
        )
        try pebMemory.writeUInt64(image.imageBase, at: Self.pebBaseAddress + 0x10)
        peb = pebMemory

        var tebMemory = try X64VirtualMemory(
            baseAddress: Self.tebBaseAddress, size: 4_096, access: .readWrite
        )
        try tebMemory.writeUInt64(UInt64(stack.baseAddress + UInt64(stack.size)), at: Self.tebBaseAddress + 0x08)
        try tebMemory.writeUInt64(stack.baseAddress, at: Self.tebBaseAddress + 0x10)
        try tebMemory.writeUInt64(Self.tebBaseAddress, at: Self.tebBaseAddress + 0x30)
        try tebMemory.writeUInt64(UInt64(guestEnvironment.processID), at: Self.tebBaseAddress + 0x40)
        try tebMemory.writeUInt64(UInt64(guestEnvironment.threadID), at: Self.tebBaseAddress + 0x48)
        try tebMemory.writeUInt64(0, at: Self.tebBaseAddress + 0x58)
        try tebMemory.writeUInt64(Self.pebBaseAddress, at: Self.tebBaseAddress + 0x60)
        try tebMemory.writeUInt32(0, at: Self.tebBaseAddress + 0x68)
        teb = tebMemory

        var runtimeDataMemory = try X64VirtualMemory(
            baseAddress: X64GuestRuntimeData.baseAddress, size: X64GuestRuntimeData.size, access: .readWrite
        )
        try X64GuestRuntimeData.initialize(&runtimeDataMemory)
        runtimeData = runtimeDataMemory

        tlsVector = nil
        tlsBlock = nil
        tlsIndexAddress = nil
        tlsIndexValue = nil
        tlsCallbackAddresses = []
        tlsInitialized = false
    }

    var guestWorkingSetUsedBytes: UInt64 {
        guestImageSize +
        UInt64(stack.size + environment.size + teb.size + peb.size + runtimeData.size + heap.allocatedBytes) +
        UInt64(tlsBlock?.size ?? 0) +
        UInt64(tlsVector?.size ?? 0)
    }

    var initialStackPointer: UInt64 {
        stack.baseAddress + UInt64(stack.size) - 0x28
    }

    var gsBaseAddress: UInt64? { Self.tebBaseAddress }


    /// Copies the validated PE TLS template into a bounded guest-only block, zero-fills
    /// its declared tail, initializes the image TLS index, and rebases callback pointers.
    /// TLS callbacks are recorded but deliberately not executed by this initializer.
    mutating func initializeTLS(report: PEInspectionReport) throws {
        guard !tlsInitialized else { throw X64ProcessMemoryError.tlsAlreadyInitialized }
        guard let info = report.tlsInfo else {
            var vector = try X64VirtualMemory(
                baseAddress: Self.tlsVectorBaseAddress, size: Self.tlsVectorSize, access: .readWrite
            )
            try vector.writeUInt64(0, at: Self.tlsVectorBaseAddress)
            try teb.writeUInt64(Self.tlsVectorBaseAddress, at: Self.tebBaseAddress + 0x58)
            tlsVector = vector
            tlsInitialized = true
            return
        }
        let (totalBytes, overflow) = info.templateSize.addingReportingOverflow(UInt64(info.zeroFillSize))
        guard !overflow, totalBytes <= UInt64(Self.maximumTLSBytes),
              totalBytes <= UInt64(Int.max) else {
            throw X64ProcessMemoryError.tlsRegionTooLarge
        }

        var preparedTLSBlock: X64VirtualMemory?
        if totalBytes > 0 {
            var block = try X64VirtualMemory(
                baseAddress: Self.tlsBaseAddress,
                size: Int(totalBytes),
                access: .readWrite
            )
            if info.templateSize > 0 {
                guard let templateRVA = info.templateRVA else {
                    throw X64ProcessMemoryError.invalidTLSTemplate
                }
                let (templateAddress, addressOverflow) = image.imageBase.addingReportingOverflow(UInt64(templateRVA))
                guard !addressOverflow else { throw X64ProcessMemoryError.invalidTLSTemplate }
                let template = try image.read(at: templateAddress, count: Int(info.templateSize))
                try block.write(Array(template), at: Self.tlsBaseAddress)
            }
            preparedTLSBlock = block
        }

        var preparedIndexAddress: UInt64?
        if let indexRVA = info.indexRVA {
            let (indexAddress, addressOverflow) = image.imageBase.addingReportingOverflow(UInt64(indexRVA))
            guard !addressOverflow else { throw X64ProcessMemoryError.invalidTLSTemplate }
            preparedIndexAddress = indexAddress
        }
        var rebasedCallbacks: [UInt64] = []
        for callbackRVA in info.callbackRVAs {
            let (callbackAddress, addressOverflow) = image.imageBase.addingReportingOverflow(UInt64(callbackRVA))
            guard !addressOverflow else { throw X64ProcessMemoryError.invalidTLSTemplate }
            rebasedCallbacks.append(callbackAddress)
        }

        // Commit the image index and process fields only after all addresses and template
        // bytes have been validated and prepared successfully.
        if let preparedIndexAddress {
            try image.writeUInt32(0, at: preparedIndexAddress)
        }
        tlsBlock = preparedTLSBlock
        tlsIndexAddress = preparedIndexAddress
        tlsIndexValue = preparedIndexAddress == nil ? nil : 0
        tlsCallbackAddresses = rebasedCallbacks
        var vector = try X64VirtualMemory(
            baseAddress: Self.tlsVectorBaseAddress, size: Self.tlsVectorSize, access: .readWrite
        )
        try vector.writeUInt64(preparedTLSBlock == nil ? 0 : Self.tlsBaseAddress, at: Self.tlsVectorBaseAddress)
        try teb.writeUInt64(Self.tlsVectorBaseAddress, at: Self.tebBaseAddress + 0x58)
        tlsVector = vector
        tlsInitialized = true
    }

    private func containsRange(base: UInt64, size: Int, address: UInt64, count: Int) -> Bool {
        guard count >= 0, size >= 0 else { return false }
        let (end, overflow) = address.addingReportingOverflow(UInt64(count))
        return !overflow && address >= base && end <= base + UInt64(size)
    }

    func read(at address: UInt64, count: Int) throws -> [UInt8] {
        if containsRange(base: stack.baseAddress, size: stack.size, address: address, count: count) {
            return try stack.read(at: address, count: count)
        }
        if heap.contains(address: address, count: count) {
            return try heap.read(at: address, count: count)
        }
        if let tlsBlock,
           containsRange(base: tlsBlock.baseAddress, size: tlsBlock.size, address: address, count: count) {
            return try tlsBlock.read(at: address, count: count)
        }
        if let tlsVector,
           containsRange(base: tlsVector.baseAddress, size: tlsVector.size, address: address, count: count) {
            return try tlsVector.read(at: address, count: count)
        }
        if containsRange(base: environment.baseAddress, size: environment.size, address: address, count: count) {
            return try environment.read(at: address, count: count)
        }
        if containsRange(base: teb.baseAddress, size: teb.size, address: address, count: count) {
            return try teb.read(at: address, count: count)
        }
        if containsRange(base: peb.baseAddress, size: peb.size, address: address, count: count) {
            return try peb.read(at: address, count: count)
        }
        if containsRange(base: runtimeData.baseAddress, size: runtimeData.size, address: address, count: count) {
            return try runtimeData.read(at: address, count: count)
        }
        return Array(try image.read(at: address, count: count))
    }

    mutating func write(_ bytes: [UInt8], at address: UInt64) throws {
        if containsRange(base: stack.baseAddress, size: stack.size, address: address, count: bytes.count) {
            try stack.write(bytes, at: address)
            return
        }
        if heap.contains(address: address, count: bytes.count) {
            try heap.write(bytes, at: address)
            return
        }
        if var tls = tlsBlock,
           containsRange(base: tls.baseAddress, size: tls.size, address: address, count: bytes.count) {
            try tls.write(bytes, at: address)
            tlsBlock = tls
            return
        }
        if var vector = tlsVector,
           containsRange(base: vector.baseAddress, size: vector.size, address: address, count: bytes.count) {
            try vector.write(bytes, at: address)
            tlsVector = vector
            return
        }
        if containsRange(base: environment.baseAddress, size: environment.size, address: address, count: bytes.count) {
            try environment.write(bytes, at: address)
            return
        }
        if containsRange(base: teb.baseAddress, size: teb.size, address: address, count: bytes.count) {
            try teb.write(bytes, at: address)
            return
        }
        if containsRange(base: peb.baseAddress, size: peb.size, address: address, count: bytes.count) {
            try peb.write(bytes, at: address)
            return
        }
        if containsRange(base: runtimeData.baseAddress, size: runtimeData.size, address: address, count: bytes.count) {
            try runtimeData.write(bytes, at: address)
            return
        }
        try image.write(Data(bytes), at: address)
    }

    mutating func allocateGuestMemory(size: Int, alignment: Int, attributes: UInt64) throws -> UInt64? {
        try heap.allocate(size: size, alignment: alignment, attributes: attributes)
    }

    mutating func freeGuestMemory(address: UInt64, attributes: UInt64) throws -> Bool {
        heap.deallocate(address: address, attributes: attributes)
    }

    func readUInt8(at address: UInt64) throws -> UInt8 { try read(at: address, count: 1)[0] }
    func readUInt16(at address: UInt64) throws -> UInt16 {
        let b = try read(at: address, count: 2)
        return UInt16(b[0]) | (UInt16(b[1]) << 8)
    }
    func readUInt32(at address: UInt64) throws -> UInt32 {
        let b = try read(at: address, count: 4)
        return b.enumerated().reduce(UInt32.zero) { $0 | (UInt32($1.element) << ($1.offset * 8)) }
    }
    func readUInt64(at address: UInt64) throws -> UInt64 {
        let b = try read(at: address, count: 8)
        return b.enumerated().reduce(UInt64.zero) { $0 | (UInt64($1.element) << ($1.offset * 8)) }
    }
    mutating func writeUInt8(_ value: UInt8, at address: UInt64) throws { try write([value], at: address) }
    mutating func writeUInt16(_ value: UInt16, at address: UInt64) throws {
        try write((0..<2).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }, at: address)
    }
    mutating func writeUInt32(_ value: UInt32, at address: UInt64) throws {
        try write((0..<4).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }, at: address)
    }
    mutating func writeUInt64(_ value: UInt64, at address: UInt64) throws {
        try write((0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }, at: address)
    }
}

/// Runs a bounded multi-page PE code window through the interpreter.
/// The guest image is never mapped into host process memory; imported calls still require
/// explicit guest-side memory and tested adapters and will fail closed when unavailable.
struct PEExecutableCodeWindow: Sendable {
    let startRVA: UInt32
    let byteCount: Int
    let entryOffset: Int
    let cachedPageCount: Int

    static func make(
        report: PEInspectionReport,
        entryPointRVA requestedEntryPointRVA: UInt32? = nil
    ) throws -> PEExecutableCodeWindow {
        let targetEntryPointRVA = requestedEntryPointRVA ?? report.entryPointRVA
        guard targetEntryPointRVA != 0 else { throw PEEntryPointFetch.FetchError.missingEntryPoint }
        let pageSize = UInt64(PEImagePageCache.pageSize)
        let entryRVA = UInt64(targetEntryPointRVA)
        let entryPageRVA = entryRVA & ~(pageSize - 1)
        guard let segment = report.imageMappingPlan.first(where: { candidate in
            let lower = UInt64(candidate.virtualAddress)
            return candidate.permissions.contains("X") &&
                entryRVA >= lower && entryRVA < lower + candidate.mappedSize
        }) else {
            throw PEImageReadError.executeAccessDenied
        }

        let maximumBytes = UInt64(PEImagePageCache.maximumExecutableReadSize)
        // Keep a focused lookback around the entry point while leaving most of the
        // bounded window available for forward calls into nearby startup helpers.
        let lookback = min(UInt64(1_048_576), maximumBytes - pageSize)
        let candidateStart = entryPageRVA > lookback ? entryPageRVA - lookback : 0
        let segmentStart = UInt64(segment.virtualAddress)
        let start = max(segmentStart, candidateStart) & ~(pageSize - 1)
        let segmentEnd = segmentStart + segment.mappedSize
        let (candidateEnd, overflow) = start.addingReportingOverflow(maximumBytes)
        guard !overflow else { throw PEImageReadError.unmappedRange }
        let end = min(segmentEnd, candidateEnd)
        guard end > start, entryRVA >= start, entryRVA < end else {
            throw PEImageReadError.unmappedRange
        }
        let count = Int(end - start)
        let pageCount = (count + PEImagePageCache.pageSize - 1) / PEImagePageCache.pageSize
        return PEExecutableCodeWindow(
            startRVA: UInt32(start),
            byteCount: count,
            entryOffset: Int(entryRVA - start),
            cachedPageCount: pageCount
        )
    }
}

/// Runs a bounded contiguous executable window from the PE entry point through the interpreter.
/// The window spans at most 16 MiB (4,096 PE pages), clipped to the executable section.
enum PEEntryPointExecutionProbeError: LocalizedError {
    case relocationFailed(String)
    case tlsInitializationFailed(String)
    case tlsCallbackFailed(index: Int, address: UInt64, reason: String)
    case tlsCallbackDidNotReturn(index: Int, address: UInt64)
    case tlsCallbackStackMismatch(index: Int, address: UInt64, expected: UInt64, actual: UInt64)
    case importBindingFailed(String)
    case entryPointFailed(String)

    var errorDescription: String? {
        switch self {
        case .relocationFailed(let reason):
            return "PE relocation stage failed: \(reason)"
        case .tlsInitializationFailed(let reason):
            return "PE TLS/TEB initialization failed: \(reason)"
        case .tlsCallbackFailed(let index, let address, let reason):
            return "TLS callback \(index + 1) at 0x\(String(address, radix: 16, uppercase: true)) failed: \(reason)"
        case .tlsCallbackDidNotReturn(let index, let address):
            return "TLS callback \(index + 1) at 0x\(String(address, radix: 16, uppercase: true)) did not return."
        case .tlsCallbackStackMismatch(let index, let address, let expected, let actual):
            return "TLS callback \(index + 1) at 0x\(String(address, radix: 16, uppercase: true)) corrupted RSP (expected 0x\(String(expected, radix: 16)), got 0x\(String(actual, radix: 16)))."
        case .importBindingFailed(let reason):
            return "PE import-binding stage failed: \(reason)"
        case .entryPointFailed(let reason):
            return "PE entry-point execution stopped: \(reason)"
        }
    }
}

struct PEEntryPointExecutionReport {
    let execution: X64Sandbox.Result
    let guestImageBase: UInt64
    let entryPointAddress: UInt64
    let codeWindowByteCount: Int
    let relocation: PEGuestRelocationReport?
    let tlsCallbackCount: Int
    let tlsCallbackInstructions: Int
    let importBinding: PEGuestImportBindingReport?
    let importInvocationCounts: [X64GuestImportStub: Int]
    /// Bytes written by the guest to its console handles through WriteFile.
    var consoleOutput: [UInt8] = []
    var consoleOutputText: String { String(decoding: consoleOutput, as: UTF8.self) }
    /// The guest's ExitProcess code, when it exited instead of returning from the entry point.
    var exitCode: UInt32? { execution.exitCode }
}

enum PEEntryPointExecutionProbe {
    static func run(
        url: URL,
        report: PEInspectionReport,
        memory: (any X64MemoryAccess)? = nil,
        guestImageBase: UInt64? = nil
    ) throws -> X64Sandbox.Result {
        try runDetailed(url: url, report: report, memory: memory, guestImageBase: guestImageBase).execution
    }

    static func runDetailed(
        url: URL,
        report: PEInspectionReport,
        memory: (any X64MemoryAccess)? = nil,
        guestImageBase: UInt64? = nil
    ) throws -> PEEntryPointExecutionReport {
        let codeWindow = try PEExecutableCodeWindow.make(report: report)
        let windowRVA = codeWindow.startRVA
        let entryOffset = codeWindow.entryOffset
        let (preferredCodeBase, overflow) = report.imageBase.addingReportingOverflow(UInt64(windowRVA))
        guard !overflow else { throw PEImageReadError.unmappedRange }

        var guestMemory: any X64MemoryAccess
        let initialStackPointer: UInt64?
        let page: Data
        let codeBaseAddress: UInt64
        var importDispatcher: (any X64ImportDispatch)?
        var guestDispatcherToConfigure: X64GuestImportDispatcher?
        var codeWindowProvider: X64CodeWindowProvider?
        var relocationReport: PEGuestRelocationReport?
        var importBindingReport: PEGuestImportBindingReport?
        var tlsCallbackCount = 0
        var tlsCallbackInstructions = 0
        var guestImageBaseUsed = report.imageBase
        if let memory {
            var cache = PEImagePageCache(
                base: PEImageReadOnlyView(url: url, report: report),
                maximumCachedPages: codeWindow.cachedPageCount
            )
            page = try cache.readExecutable(rva: windowRVA, count: codeWindow.byteCount)
            guestMemory = memory
            initialStackPointer = nil
            codeBaseAddress = preferredCodeBase
        } else {
            var processMemory = try X64ProcessMemory(
                url: url,
                report: report,
                guestImageBase: guestImageBase,
                stackSize: 65_536,
                maximumCachedPages: codeWindow.cachedPageCount,
                executableName: url.lastPathComponent
            )
            guestImageBaseUsed = processMemory.image.imageBase
            do {
                relocationReport = try PEGuestRelocationLoader.apply(report: report, to: &processMemory.image)
            } catch {
                throw PEEntryPointExecutionProbeError.relocationFailed(error.localizedDescription)
            }
            do {
                try processMemory.initializeTLS(report: report)
            } catch {
                throw PEEntryPointExecutionProbeError.tlsInitializationFailed(error.localizedDescription)
            }
            var dispatcher = X64GuestImportDispatcher(environment: processMemory.guestEnvironment)
            do {
                importBindingReport = try PEGuestImportBinder.bind(
                    libraries: report.importLibraries, image: &processMemory.image, dispatcher: &dispatcher
                )
            } catch {
                throw PEEntryPointExecutionProbeError.importBindingFailed(error.localizedDescription)
            }
            guestDispatcherToConfigure = dispatcher
            codeWindowProvider = { targetAddress, memory in
                guard var guestProcessMemory = memory as? X64ProcessMemory else {
                    throw X64Sandbox.SandboxError.memoryNotMapped
                }
                let (targetRVA, underflow) = targetAddress.subtractingReportingOverflow(guestProcessMemory.image.imageBase)
                guard !underflow, targetRVA <= UInt64(UInt32.max) else {
                    throw PEImageReadError.unmappedRange
                }
                let targetWindow = try PEExecutableCodeWindow.make(
                    report: report,
                    entryPointRVA: UInt32(targetRVA)
                )
                let (windowBaseAddress, addressOverflow) = guestProcessMemory.image.imageBase.addingReportingOverflow(UInt64(targetWindow.startRVA))
                guard !addressOverflow else { throw PEImageReadError.unmappedRange }
                let windowBytes = try guestProcessMemory.image.fetchInstructions(
                    at: windowBaseAddress,
                    count: targetWindow.byteCount
                )
                memory = guestProcessMemory
                return (Array(windowBytes), windowBaseAddress)
            }
            let (guestCodeAddress, guestCodeOverflow) = processMemory.image.imageBase.addingReportingOverflow(UInt64(windowRVA))
            guard !guestCodeOverflow else { throw PEImageReadError.unmappedRange }
            page = try processMemory.image.fetchInstructions(
                at: guestCodeAddress,
                count: codeWindow.byteCount
            )
            guestMemory = processMemory
            initialStackPointer = processMemory.initialStackPointer
            codeBaseAddress = guestCodeAddress
        }
        let codeBytes = Array(page)
        if var dispatcher = guestDispatcherToConfigure {
            dispatcher.configure(
                codeWindow: codeBytes,
                codeBaseAddress: codeBaseAddress,
                codeWindowProvider: codeWindowProvider
            )
            if var processMemory = guestMemory as? X64ProcessMemory {
                tlsCallbackCount = processMemory.tlsCallbackAddresses.count
                for (callbackIndex, callbackAddress) in processMemory.tlsCallbackAddresses.enumerated() {
                    var callbackCode = codeBytes
                    var callbackBase = codeBaseAddress
                    var (callbackOffset, underflow) = callbackAddress.subtractingReportingOverflow(callbackBase)
                    if underflow || callbackOffset >= UInt64(callbackCode.count) {
                        guard let codeWindowProvider else {
                            throw PEEntryPointExecutionProbeError.tlsCallbackFailed(
                                index: callbackIndex, address: callbackAddress,
                                reason: "No executable code-window provider was available for this callback."
                            )
                        }
                        var memoryForFetch: (any X64MemoryAccess)? = processMemory
                        let fetched: (bytes: [UInt8], baseAddress: UInt64)
                        do {
                            fetched = try codeWindowProvider(callbackAddress, &memoryForFetch)
                        } catch {
                            throw PEEntryPointExecutionProbeError.tlsCallbackFailed(
                                index: callbackIndex, address: callbackAddress,
                                reason: "Could not fetch callback code: \(error.localizedDescription)"
                            )
                        }
                        guard let updatedProcessMemory = memoryForFetch as? X64ProcessMemory else {
                            throw PEEntryPointExecutionProbeError.tlsCallbackFailed(
                                index: callbackIndex, address: callbackAddress,
                                reason: "Callback code fetch did not return guest process memory."
                            )
                        }
                        processMemory = updatedProcessMemory
                        callbackCode = fetched.bytes
                        callbackBase = fetched.baseAddress
                        (callbackOffset, underflow) = callbackAddress.subtractingReportingOverflow(callbackBase)
                        guard !underflow, callbackOffset < UInt64(callbackCode.count) else {
                            throw PEEntryPointExecutionProbeError.tlsCallbackFailed(
                                index: callbackIndex, address: callbackAddress,
                                reason: "Fetched code window did not contain the callback address."
                            )
                        }
                    }

                    dispatcher.configure(
                        codeWindow: callbackCode,
                        codeBaseAddress: callbackBase,
                        codeWindowProvider: codeWindowProvider
                    )
                    var callbackRegisters = Array(repeating: UInt64.zero, count: 16)
                    callbackRegisters[X64Sandbox.Register.rcx.rawValue] = processMemory.image.imageBase
                    callbackRegisters[X64Sandbox.Register.rdx.rawValue] = 1 // DLL_PROCESS_ATTACH
                    callbackRegisters[X64Sandbox.Register.r8.rawValue] = 0
                    callbackRegisters[X64Sandbox.Register.r9.rawValue] = 0
                    let callbackResult: X64Sandbox.Result
                    do {
                        callbackResult = try X64Sandbox.execute(
                            callbackCode,
                            memory: processMemory,
                            programBaseAddress: callbackBase,
                            entryOffset: Int(callbackOffset),
                            initialStackPointer: processMemory.initialStackPointer,
                            importDispatcher: dispatcher,
                            initialRegisters: callbackRegisters
                        )
                    } catch {
                        throw PEEntryPointExecutionProbeError.tlsCallbackFailed(
                            index: callbackIndex, address: callbackAddress,
                            reason: error.localizedDescription
                        )
                    }
                    guard callbackResult.stoppedByReturn,
                          let updatedProcessMemory = callbackResult.memory as? X64ProcessMemory else {
                        throw PEEntryPointExecutionProbeError.tlsCallbackDidNotReturn(
                            index: callbackIndex, address: callbackAddress
                        )
                    }
                    let callbackStackPointer = callbackResult.registers[X64Sandbox.Register.rsp.rawValue]
                    guard callbackStackPointer == processMemory.initialStackPointer else {
                        throw PEEntryPointExecutionProbeError.tlsCallbackStackMismatch(
                            index: callbackIndex, address: callbackAddress,
                            expected: processMemory.initialStackPointer, actual: callbackStackPointer
                        )
                    }
                    processMemory = updatedProcessMemory
                    tlsCallbackInstructions += callbackResult.instructionsExecuted
                    guard tlsCallbackInstructions <= 16_384 else {
                        throw PEEntryPointExecutionProbeError.tlsCallbackFailed(
                            index: callbackIndex, address: callbackAddress,
                            reason: "Aggregate TLS callback instruction budget exceeded (16,384 instructions)."
                        )
                    }
                }
                guestMemory = processMemory
            }
            dispatcher.configure(
                codeWindow: codeBytes,
                codeBaseAddress: codeBaseAddress,
                codeWindowProvider: codeWindowProvider
            )
            importDispatcher = dispatcher
        }
        do {
            let execution = try X64Sandbox.execute(
                codeBytes,
                memory: guestMemory,
                programBaseAddress: codeBaseAddress,
                entryOffset: entryOffset,
                initialStackPointer: initialStackPointer,
                importDispatcher: importDispatcher
            )
            let (entryPointAddress, entryPointOverflow) =
                guestImageBaseUsed.addingReportingOverflow(UInt64(report.entryPointRVA))
            guard !entryPointOverflow else { throw PEImageReadError.unmappedRange }
            return PEEntryPointExecutionReport(
                execution: execution,
                guestImageBase: guestImageBaseUsed,
                entryPointAddress: entryPointAddress,
                codeWindowByteCount: codeWindow.byteCount,
                relocation: relocationReport,
                tlsCallbackCount: tlsCallbackCount,
                tlsCallbackInstructions: tlsCallbackInstructions,
                importBinding: importBindingReport,
                importInvocationCounts: guestDispatcherToConfigure?.state.invocationCounts ?? [:],
                consoleOutput: guestDispatcherToConfigure?.state.consoleOutput ?? []
            )
        } catch {
            throw PEEntryPointExecutionProbeError.entryPointFailed(error.localizedDescription)
        }
    }
}

enum PEImageWriteMode: Sendable {
    case runtime
    case loader
}

/// One sparse 4 KiB patch page. A bit mask distinguishes untouched bytes from
/// legitimate zero-valued patches, avoiding one dictionary entry per relocated byte.
struct PEImagePatchPage: Sendable {
    static let pageSize = 4_096
    private(set) var bytes = Array(repeating: UInt8.zero, count: pageSize)
    private var writtenMask = Array(repeating: UInt64.zero, count: pageSize / 64)
    private(set) var patchedCount = 0

    func value(at offset: Int) -> UInt8? {
        guard offset >= 0 && offset < Self.pageSize else { return nil }
        let word = offset >> 6
        let bit = UInt64(1) << UInt64(offset & 63)
        return (writtenMask[word] & bit) == 0 ? nil : bytes[offset]
    }

    mutating func set(_ value: UInt8, at offset: Int) {
        guard offset >= 0 && offset < Self.pageSize else { return }
        let word = offset >> 6
        let bit = UInt64(1) << UInt64(offset & 63)
        if (writtenMask[word] & bit) == 0 {
            writtenMask[word] |= bit
            patchedCount += 1
        }
        bytes[offset] = value
    }
}

/// Bounded page-oriented in-memory patch overlay over the read-only file-backed view.
/// Loader and runtime writes never touch the source file.
struct PEImagePatchOverlay: Sendable {
    let base: PEImageReadOnlyView
    let maximumPatchBytes: Int
    private(set) var pages: [UInt32: PEImagePatchPage] = [:]
    private(set) var patchByteCount = 0

    init(base: PEImageReadOnlyView, maximumPatchBytes: Int = 8_388_608) {
        self.base = base
        self.maximumPatchBytes = max(0, maximumPatchBytes)
    }

    var cachedPatchPageCount: Int { pages.count }

    func patchedByte(at rva: UInt32) -> UInt8? {
        let pageRVA = rva & ~UInt32(PEImagePatchPage.pageSize - 1)
        return pages[pageRVA]?.value(at: Int(rva - pageRVA))
    }

    mutating func write(rva: UInt32, bytes: Data, mode: PEImageWriteMode) throws {
        if bytes.isEmpty { return }
        guard bytes.count <= maximumPatchBytes else {
            throw PEImageOverlayError.patchLimitExceeded
        }

        let start = UInt64(rva)
        let length = UInt64(bytes.count)
        let (end, overflow) = start.addingReportingOverflow(length)
        guard !overflow,
              let segment = base.segments.first(where: { candidate in
                  let segmentStart = UInt64(candidate.virtualAddress)
                  return start >= segmentStart && end <= segmentStart + candidate.mappedSize
              }) else {
            throw PEImageOverlayError.unmappedRange
        }

        switch mode {
        case .runtime:
            guard segment.permissions.contains("W") else {
                throw PEImageOverlayError.writeAccessDenied
            }
        case .loader:
            guard segment.name != "headers" else {
                throw PEImageOverlayError.headerWriteDenied
            }
        }

        var newByteCount = 0
        for index in 0..<bytes.count {
            let address = UInt32(start + UInt64(index))
            if patchedByte(at: address) == nil { newByteCount += 1 }
        }
        guard newByteCount <= maximumPatchBytes - patchByteCount else {
            throw PEImageOverlayError.patchLimitExceeded
        }

        for index in 0..<bytes.count {
            let address = UInt32(start + UInt64(index))
            let pageRVA = address & ~UInt32(PEImagePatchPage.pageSize - 1)
            pages[pageRVA, default: PEImagePatchPage()].set(
                bytes[index],
                at: Int(address - pageRVA)
            )
        }
        patchByteCount += newByteCount
    }

    func read(rva: UInt32, count: Int) throws -> Data {
        var result = try base.read(rva: rva, count: count)
        for index in 0..<result.count {
            let address = UInt64(rva) + UInt64(index)
            guard address <= UInt64(UInt32.max),
                  let replacement = patchedByte(at: UInt32(address)) else { continue }
            result[index] = replacement
        }
        return result
    }
}

enum PEImageOverlayError: LocalizedError {
    case unmappedRange
    case writeAccessDenied
    case headerWriteDenied
    case patchLimitExceeded

    var errorDescription: String? {
        switch self {
        case .unmappedRange: return "The patch range is outside a mapped PE segment."
        case .writeAccessDenied: return "The section does not permit runtime writes."
        case .headerWriteDenied: return "Loader overlay writes to PE headers are not permitted."
        case .patchLimitExceeded: return "The bounded PE patch overlay limit was exceeded."
        }
    }
}

enum PEImageReadError: LocalizedError {
    case executeAccessDenied
    case pageCacheReadLimit
    case readLimitExceeded
    case unmappedRange
    case accessDenied
    case invalidFileOffset
    case truncatedBackingFile

    var errorDescription: String? {
        switch self {
        case .executeAccessDenied: return "The requested PE page is not executable."
        case .pageCacheReadLimit: return "The requested executable read exceeds the page-cache limit."
        case .readLimitExceeded: return "The requested image read exceeds the bounded read limit."
        case .unmappedRange: return "The requested RVA range is outside a mapped PE segment."
        case .accessDenied: return "The requested PE segment is not readable."
        case .invalidFileOffset: return "The PE file offset overflowed."
        case .truncatedBackingFile: return "The PE backing file ended before the requested bytes were read."
        }
    }
}

/// Sparse guest image address space backed by the selected PE file and a bounded patch overlay.
/// It translates guest virtual addresses to validated RVAs without allocating SizeOfImage.
struct PEGuestAddressSpace: Sendable, X64MemoryAccess {
    let imageBase: UInt64
    let base: PEImageReadOnlyView
    var overlay: PEImagePatchOverlay
    var pageCache: PEImagePageCache

    init(url: URL, report: PEInspectionReport, guestImageBase: UInt64? = nil, maximumCachedPages: Int = 64, maximumPatchBytes: Int = 8_388_608) {
        let view = PEImageReadOnlyView(url: url, report: report)
        imageBase = guestImageBase ?? report.imageBase
        base = view
        overlay = PEImagePatchOverlay(base: view, maximumPatchBytes: maximumPatchBytes)
        pageCache = PEImagePageCache(base: view, maximumCachedPages: maximumCachedPages)
    }

    func read(at guestAddress: UInt64, count: Int) throws -> Data {
        let rva = try relativeRVA(for: guestAddress, count: count)
        return try overlay.read(rva: rva, count: count)
    }

    mutating func write(_ bytes: Data, at guestAddress: UInt64) throws {
        let rva = try relativeRVA(for: guestAddress, count: bytes.count)
        try overlay.write(rva: rva, bytes: bytes, mode: .runtime)
    }

    mutating func loaderWrite(_ bytes: Data, at guestAddress: UInt64) throws {
        let rva = try relativeRVA(for: guestAddress, count: bytes.count)
        try overlay.write(rva: rva, bytes: bytes, mode: .loader)
    }

    mutating func fetchInstructions(at guestAddress: UInt64, count: Int) throws -> Data {
        let rva = try relativeRVA(for: guestAddress, count: count)
        var result = try pageCache.readExecutable(rva: rva, count: count)
        // Preserve execute-permission validation from the page cache, then apply guest-only
        // loader/runtime overlay bytes so relocated code is what the interpreter fetches.
        for index in 0..<result.count {
            let (currentRVA, overflow) = rva.addingReportingOverflow(UInt32(index))
            guard !overflow else { throw PEImageReadError.unmappedRange }
            if let replacement = overlay.patchedByte(at: currentRVA) {
                result[index] = replacement
            }
        }
        return result
    }

    func readUInt8(at address: UInt64) throws -> UInt8 {
        try read(at: address, count: 1)[0]
    }

    func readUInt16(at address: UInt64) throws -> UInt16 {
        let bytes = try read(at: address, count: 2)
        return UInt16(bytes[0]) | (UInt16(bytes[1]) << 8)
    }

    func readUInt32(at address: UInt64) throws -> UInt32 {
        let bytes = try read(at: address, count: 4)
        return bytes.enumerated().reduce(UInt32.zero) { value, item in
            value | (UInt32(item.element) << (item.offset * 8))
        }
    }

    func readUInt64(at address: UInt64) throws -> UInt64 {
        let bytes = try read(at: address, count: 8)
        return bytes.enumerated().reduce(UInt64.zero) { value, item in
            value | (UInt64(item.element) << (item.offset * 8))
        }
    }

    mutating func writeUInt8(_ value: UInt8, at address: UInt64) throws {
        try write(Data([value]), at: address)
    }

    mutating func writeUInt16(_ value: UInt16, at address: UInt64) throws {
        try write(Data([UInt8(truncatingIfNeeded: value), UInt8(truncatingIfNeeded: value >> 8)]), at: address)
    }

    mutating func writeUInt32(_ value: UInt32, at address: UInt64) throws {
        let bytes = (0..<4).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
        try write(Data(bytes), at: address)
    }

    mutating func writeUInt64(_ value: UInt64, at address: UInt64) throws {
        let bytes = (0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
        try write(Data(bytes), at: address)
    }

    private func relativeRVA(for guestAddress: UInt64, count: Int) throws -> UInt32 {
        guard count >= 0, count <= base.maximumReadSize else {
            throw PEImageReadError.readLimitExceeded
        }
        let (relative, underflow) = guestAddress.subtractingReportingOverflow(imageBase)
        let (end, overflow) = relative.addingReportingOverflow(UInt64(count))
        guard !underflow, !overflow, relative <= UInt64(UInt32.max),
              end <= UInt64(UInt32.max) + 1 else {
            throw PEImageReadError.unmappedRange
        }
        return UInt32(relative)
    }
}

struct PEBaseRelocationApplicationReport: Sendable {
    let blockCount: Int
    let entryCount: Int
    let dir64Applied: Int
    let absolutePaddingEntries: Int
}

/// Applies only PE32+ DIR64 fixups to a small synthetic image used by unit tests.
/// It validates the complete directory and computes every patch before mutating bytes.
enum PESyntheticRelocationApplier {
    static let maximumSyntheticImageSize = 16 * 1024 * 1024
    static let maximumBlocks = 65_536
    static let maximumEntries = 1_000_000

    static func applyDIR64(
        image: inout Data,
        directoryRVA: UInt32,
        directorySize: UInt32,
        delta: Int64
    ) throws -> PEBaseRelocationApplicationReport {
        guard !image.isEmpty, image.count <= maximumSyntheticImageSize,
              directorySize >= 8 else {
            throw PERelocationApplyError.invalidDirectory
        }
        let directoryStart = UInt64(directoryRVA)
        let directoryLength = UInt64(directorySize)
        let (directoryEnd, directoryOverflow) = directoryStart.addingReportingOverflow(directoryLength)
        guard !directoryOverflow, directoryEnd <= UInt64(image.count) else {
            throw PERelocationApplyError.invalidDirectory
        }

        var consumed: UInt64 = 0
        var blocks = 0
        var entries = 0
        var applied = 0
        var absolute = 0
        var seenTargets = Set<UInt32>()
        var patches: [(offset: Int, value: UInt64)] = []

        while consumed < directoryLength {
            guard directoryLength - consumed >= 8, blocks < maximumBlocks else {
                throw PERelocationApplyError.invalidBlock
            }
            let blockOffset = Int(directoryStart + consumed)
            let pageRVA = try readUInt32(image, at: blockOffset)
            let blockSize = try readUInt32(image, at: blockOffset + 4)
            guard pageRVA & 0xFFF == 0,
                  blockSize >= 8, blockSize % 2 == 0,
                  UInt64(blockSize) <= directoryLength - consumed else {
                throw PERelocationApplyError.invalidBlock
            }

            let blockEntries = Int((blockSize - 8) / 2)
            guard entries <= maximumEntries - blockEntries else {
                throw PERelocationApplyError.entryLimitExceeded
            }
            for index in 0..<blockEntries {
                let item = try readUInt16(image, at: blockOffset + 8 + index * 2)
                let type = item >> 12
                let pageOffset = UInt32(item & 0x0FFF)
                entries += 1

                if type == 0 {
                    absolute += 1
                    continue
                }
                guard type == 10 else {
                    throw PERelocationApplyError.unsupportedRelocationType(type)
                }
                let (targetRVA, targetOverflow) = pageRVA.addingReportingOverflow(pageOffset)
                guard !targetOverflow,
                      UInt64(targetRVA) + 8 <= UInt64(image.count),
                      seenTargets.insert(targetRVA).inserted else {
                    throw PERelocationApplyError.invalidTarget
                }
                let targetOffset = Int(targetRVA)
                let original = try readUInt64(image, at: targetOffset)
                let relocated: UInt64
                if delta >= 0 {
                    let (value, overflow) = original.addingReportingOverflow(UInt64(delta))
                    guard !overflow else { throw PERelocationApplyError.relocationOverflow }
                    relocated = value
                } else {
                    let (value, overflow) = original.subtractingReportingOverflow(delta.magnitude)
                    guard !overflow else { throw PERelocationApplyError.relocationOverflow }
                    relocated = value
                }
                patches.append((targetOffset, relocated))
                applied += 1
            }

            blocks += 1
            consumed += UInt64(blockSize)
        }

        for patch in patches {
            writeUInt64(patch.value, to: &image, at: patch.offset)
        }
        return PEBaseRelocationApplicationReport(
            blockCount: blocks, entryCount: entries,
            dir64Applied: applied, absolutePaddingEntries: absolute
        )
    }

    private static func readUInt16(_ data: Data, at offset: Int) throws -> UInt16 {
        guard offset >= 0, offset <= data.count - 2 else {
            throw PERelocationApplyError.invalidDirectory
        }
        return UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func readUInt32(_ data: Data, at offset: Int) throws -> UInt32 {
        guard offset >= 0, offset <= data.count - 4 else {
            throw PERelocationApplyError.invalidDirectory
        }
        return UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private static func readUInt64(_ data: Data, at offset: Int) throws -> UInt64 {
        guard offset >= 0, offset <= data.count - 8 else {
            throw PERelocationApplyError.invalidTarget
        }
        var value: UInt64 = 0
        for index in 0..<8 {
            value |= UInt64(data[offset + index]) << (index * 8)
        }
        return value
    }

    private static func writeUInt64(_ value: UInt64, to data: inout Data, at offset: Int) {
        for index in 0..<8 {
            data[offset + index] = UInt8(truncatingIfNeeded: value >> (index * 8))
        }
    }
}

enum PERelocationApplyError: LocalizedError {
    case invalidDirectory
    case invalidBlock
    case entryLimitExceeded
    case unsupportedRelocationType(UInt16)
    case invalidTarget
    case relocationOverflow

    var errorDescription: String? {
        switch self {
        case .invalidDirectory: return "The synthetic relocation directory is invalid or outside the image."
        case .invalidBlock: return "A synthetic base-relocation block is malformed."
        case .entryLimitExceeded: return "The synthetic relocation entry limit was exceeded."
        case .unsupportedRelocationType(let type): return "Relocation type \(type) is not supported by the synthetic DIR64 applier."
        case .invalidTarget: return "A synthetic DIR64 relocation target is invalid or duplicated."
        case .relocationOverflow: return "A synthetic DIR64 relocation arithmetic operation overflowed."
        }
    }
}

enum PEInspector {
    static let maximumFileSize = 512 * 1024 * 1024
    static let maximumImportedSymbols = 200_000
    static let maximumDeclaredImageSize: UInt32 = 512 * 1024 * 1024

    // Previously published in the project README; the app compares against it
    // but does not treat a hash match as proof of provenance or authenticity.
    static let recordedReferenceSHA256 = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"

    static func inspect(url: URL) throws -> PEInspectionReport {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }

        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        if let size = attributes[.size] as? NSNumber,
           size.int64Value > Int64(maximumFileSize) {
            throw InspectionError.fileTooLarge
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        guard data.count <= maximumFileSize else { throw InspectionError.fileTooLarge }
        guard data.count >= 0x40, data[0] == 0x4D, data[1] == 0x5A else {
            throw InspectionError.invalidDOSHeader
        }

        let peOffset = Int(try readUInt32(data, at: 0x3C))
        guard peOffset >= 0, peOffset <= data.count - 24,
              data[peOffset] == 0x50, data[peOffset + 1] == 0x45,
              data[peOffset + 2] == 0, data[peOffset + 3] == 0 else {
            throw InspectionError.invalidPEHeader
        }

        let coff = peOffset + 4
        let machineValue = try readUInt16(data, at: coff)
        let sectionCount = Int(try readUInt16(data, at: coff + 2))
        let optionalSize = Int(try readUInt16(data, at: coff + 16))
        let optional = coff + 20
        guard optionalSize >= 112, optional <= data.count,
              optionalSize <= data.count - optional else {
            throw InspectionError.invalidOptionalHeader
        }

        let magic = try readUInt16(data, at: optional)
        guard magic == 0x20B else {
            throw InspectionError.unsupportedPEFormat(magic)
        }

        let entryPointRVA = try readUInt32(data, at: optional + 16)
        let imageBase = try readUInt64(data, at: optional + 24)
        let sectionAlignment = try readUInt32(data, at: optional + 32)
        let fileAlignment = try readUInt32(data, at: optional + 36)
        let sizeOfImage = try readUInt32(data, at: optional + 56)
        let subsystemValue = try readUInt16(data, at: optional + 68)
        let dllCharacteristics = try readUInt16(data, at: optional + 70)
        let sizeOfHeaders = Int(try readUInt32(data, at: optional + 60))
        let directoryCount = Int(try readUInt32(data, at: optional + 108))
        let directoryNames = [
            "Export", "Import", "Resource", "Exception", "Security",
            "Base Relocation", "Debug", "Architecture", "Global Pointer",
            "TLS", "Load Configuration", "Bound Import", "Import Address Table",
            "Delay Import", "CLR", "Reserved"
        ]
        let availableDirectorySlots = max(0, (optionalSize - 112) / 8)
        guard directoryCount <= availableDirectorySlots else {
            throw InspectionError.invalidOptionalHeader
        }
        var dataDirectories: [PEDataDirectoryInfo] = []
        for index in 0..<min(directoryCount, directoryNames.count) {
            let address = try readUInt32(data, at: optional + 112 + index * 8)
            let size = try readUInt32(data, at: optional + 116 + index * 8)
            if address != 0 || size != 0 {
                dataDirectories.append(PEDataDirectoryInfo(
                    index: index,
                    name: directoryNames[index],
                    address: address,
                    size: size,
                    addressKind: index == 4 ? "File offset" : "RVA"
                ))
            }
        }
        let sectionTable = optional + optionalSize
        guard sectionCount <= 4096,
              sectionTable <= data.count,
              sectionCount * 40 <= data.count - sectionTable else {
            throw InspectionError.invalidSectionTable
        }

        var sections: [Section] = []
        var sectionNames: [String] = []
        var sectionDetails: [PESectionInfo] = []
        for index in 0..<sectionCount {
            let offset = sectionTable + index * 40
            let nameBytes = data[offset..<offset + 8].prefix { $0 != 0 }
            let name = String(decoding: nameBytes, as: UTF8.self)
            let virtualSize = try readUInt32(data, at: offset + 8)
            let virtualAddress = try readUInt32(data, at: offset + 12)
            let rawSize = try readUInt32(data, at: offset + 16)
            let rawPointer = try readUInt32(data, at: offset + 20)
            let characteristics = try readUInt32(data, at: offset + 36)
            sections.append(Section(
                name: name,
                virtualSize: virtualSize,
                virtualAddress: virtualAddress,
                rawSize: rawSize,
                rawPointer: rawPointer,
                characteristics: characteristics
            ))
            let displayName = name.isEmpty ? "(unnamed)" : name
            sectionNames.append(displayName)
            sectionDetails.append(PESectionInfo(
                name: displayName,
                virtualAddress: virtualAddress,
                virtualSize: virtualSize,
                rawOffset: rawPointer,
                rawSize: rawSize,
                characteristics: characteristics
            ))
        }

        // Validate the layout before any RVA-to-file translation. This is inventory
        // validation only: no image allocation, section copying, or relocation occurs.
        guard sectionAlignment > 0, fileAlignment > 0,
              (sectionAlignment & (sectionAlignment - 1)) == 0,
              (fileAlignment & (fileAlignment - 1)) == 0,
              sectionAlignment >= fileAlignment,
              (sectionAlignment >= 0x1000 || sectionAlignment == fileAlignment),
              sizeOfImage > 0, sizeOfImage <= maximumDeclaredImageSize,
              sizeOfImage % sectionAlignment == 0,
              sizeOfHeaders > 0, sizeOfHeaders <= data.count,
              sizeOfHeaders % Int(fileAlignment) == 0,
              sectionTable + sectionCount * 40 <= sizeOfHeaders else {
            throw InspectionError.invalidImageLayout
        }

        let virtualRanges: [(start: UInt64, end: UInt64)] = try sections.map { section in
            let span = UInt64(max(section.virtualSize, section.rawSize))
            let start = UInt64(section.virtualAddress)
            let (unroundedEnd, overflow) = start.addingReportingOverflow(span)
            guard !overflow else { throw InspectionError.invalidImageLayout }
            let alignment = UInt64(sectionAlignment)
            let (roundedInput, roundOverflow) = unroundedEnd.addingReportingOverflow(alignment - 1)
            guard !roundOverflow else { throw InspectionError.invalidImageLayout }
            let end = (roundedInput / alignment) * alignment
            guard start >= UInt64(sizeOfHeaders),
                  section.virtualAddress % sectionAlignment == 0,
                  end <= UInt64(sizeOfImage) else {
                throw InspectionError.invalidImageLayout
            }
            return (start, end)
        }.sorted { $0.start < $1.start }
        if virtualRanges.count > 1 {
            for index in 1..<virtualRanges.count where virtualRanges[index].start < virtualRanges[index - 1].end {
                throw InspectionError.invalidImageLayout
            }
        }

        let rawRanges: [(start: UInt64, end: UInt64)] = try sections.compactMap { section in
            guard section.rawSize > 0 else { return nil }
            let start = UInt64(section.rawPointer)
            let size = UInt64(section.rawSize)
            let (end, overflow) = start.addingReportingOverflow(size)
            guard !overflow, start >= UInt64(sizeOfHeaders),
                  section.rawPointer % fileAlignment == 0,
                  section.rawSize % fileAlignment == 0,
                  end <= UInt64(data.count) else {
                throw InspectionError.invalidImageLayout
            }
            return (start, end)
        }.sorted { $0.start < $1.start }
        if rawRanges.count > 1 {
            for index in 1..<rawRanges.count where rawRanges[index].start < rawRanges[index - 1].end {
                throw InspectionError.invalidImageLayout
            }
        }
        if entryPointRVA != 0 {
            let isExecutableEntry = sections.contains { section in
                let span = max(section.virtualSize, section.rawSize)
                return section.characteristics & 0x2000_0000 != 0 &&
                    entryPointRVA >= section.virtualAddress &&
                    UInt64(entryPointRVA) < UInt64(section.virtualAddress) + UInt64(span)
            }
            guard isExecutableEntry else { throw InspectionError.invalidImageLayout }
        }

        func fileOffset(for rva: UInt32, length: Int = 1) throws -> Int {
            if rva < sizeOfHeaders {
                let offset = Int(rva)
                guard offset <= data.count, length <= data.count - offset else {
                    throw InspectionError.invalidRVA
                }
                return offset
            }
            for section in sections {
                let span = max(section.virtualSize, section.rawSize)
                guard rva >= section.virtualAddress,
                      rva - section.virtualAddress < span else { continue }
                let delta = rva - section.virtualAddress
                guard delta <= section.rawSize,
                      UInt64(delta) + UInt64(length) <= UInt64(section.rawSize) else {
                    throw InspectionError.invalidRVA
                }
                let offset = UInt64(section.rawPointer) + UInt64(delta)
                guard offset <= UInt64(data.count),
                      UInt64(length) <= UInt64(data.count) - offset else {
                    throw InspectionError.invalidRVA
                }
                return Int(offset)
            }
            throw InspectionError.invalidRVA
        }

        func readCString(at offset: Int) throws -> String {
            guard offset >= 0, offset < data.count else {
                throw InspectionError.invalidImportName
            }
            let endLimit = min(data.count, offset + 4096)
            guard let terminator = data[offset..<endLimit].firstIndex(of: 0) else {
                throw InspectionError.invalidImportName
            }
            return String(decoding: data[offset..<terminator], as: UTF8.self)
        }

        func rvaFromImageVA(_ address: UInt64) throws -> UInt32 {
            guard address >= imageBase else { throw InspectionError.invalidTLSDirectory }
            let relative = address - imageBase
            guard relative < UInt64(sizeOfImage), relative <= UInt64(UInt32.max) else {
                throw InspectionError.invalidTLSDirectory
            }
            return UInt32(relative)
        }

        func isExecutableImageRange(_ start: UInt32, _ end: UInt32) -> Bool {
            guard start < end, UInt64(end) <= UInt64(sizeOfImage) else { return false }
            return sections.contains { section in
                let sectionStart = UInt64(section.virtualAddress)
                let sectionEnd = sectionStart + UInt64(max(section.virtualSize, section.rawSize))
                return section.characteristics & 0x2000_0000 != 0 &&
                    UInt64(start) >= sectionStart && UInt64(end) <= sectionEnd
            }
        }

        var exceptionFunctionEntryCount: Int?
        var exceptionSummary: PEExceptionSummary?
        if directoryCount > 3, optionalSize >= 144, machineValue == 0x8664 {
            let exceptionRVA = try readUInt32(data, at: optional + 112 + 3 * 8)
            let exceptionSize = try readUInt32(data, at: optional + 112 + 3 * 8 + 4)
            if exceptionRVA != 0 || exceptionSize != 0 {
                guard exceptionRVA != 0, exceptionSize > 0, exceptionSize % 12 == 0 else {
                    throw InspectionError.invalidExceptionDirectory
                }
                let tableOffset = try fileOffset(for: exceptionRVA, length: Int(exceptionSize))
                let functionCount = Int(exceptionSize / 12)
                var unwindRVAs = Set<UInt32>()

                for index in 0..<functionCount {
                    let record = tableOffset + index * 12
                    let beginRVA = try readUInt32(data, at: record)
                    let endRVA = try readUInt32(data, at: record + 4)
                    let unwindRVA = try readUInt32(data, at: record + 8)
                    guard isExecutableImageRange(beginRVA, endRVA),
                          unwindRVA != 0, unwindRVA % 4 == 0 else {
                        throw InspectionError.invalidExceptionDirectory
                    }
                    _ = try fileOffset(for: unwindRVA, length: 4)
                    unwindRVAs.insert(unwindRVA)
                }

                var versionCounts: [String: Int] = [:]
                var flagCounts: [String: Int] = [:]
                var opcodeCounts: [String: Int] = [:]
                var handlerCount = 0
                var chainedCount = 0
                var unknownOpcodeCount = 0

                for unwindRVA in unwindRVAs {
                    let unwindOffset = try fileOffset(for: unwindRVA, length: 4)
                    let versionAndFlags = data[unwindOffset]
                    let version = versionAndFlags & 0x07
                    let flags = versionAndFlags >> 3
                    let prologSize = data[unwindOffset + 1]
                    let codeCount = Int(data[unwindOffset + 2])
                    guard version == 1 || version == 2,
                          flags & 0x04 == 0 || flags & 0x03 == 0 else {
                        throw InspectionError.invalidExceptionDirectory
                    }
                    versionCounts[String(version), default: 0] += 1
                    flagCounts[String(format: "0x%X", flags), default: 0] += 1

                    let paddedCodeCount = (codeCount + 1) & ~1
                    let unwindSize = 4 + paddedCodeCount * 2
                    let completeUnwindOffset = try fileOffset(for: unwindRVA, length: unwindSize)
                    var codeIndex = 0
                    while codeIndex < codeCount {
                        let codeOffset = data[completeUnwindOffset + 4 + codeIndex * 2]
                        let operationAndInfo = data[completeUnwindOffset + 5 + codeIndex * 2]
                        let operation = operationAndInfo & 0x0F
                        let operationInfo = operationAndInfo >> 4
                        guard codeOffset <= prologSize else {
                            throw InspectionError.invalidExceptionDirectory
                        }

                        let operationName: String
                        let slots: Int
                        switch operation {
                        case 0: operationName = "PUSH_NONVOL"; slots = 1
                        case 1:
                            operationName = "ALLOC_LARGE"
                            guard operationInfo <= 1 else { throw InspectionError.invalidExceptionDirectory }
                            slots = operationInfo == 0 ? 2 : 3
                        case 2: operationName = "ALLOC_SMALL"; slots = 1
                        case 3: operationName = "SET_FPREG"; slots = 1
                        case 4: operationName = "SAVE_NONVOL"; slots = 2
                        case 5: operationName = "SAVE_NONVOL_FAR"; slots = 3
                        case 6:
                            operationName = "EPILOG"
                            slots = 1
                            if version != 2 { unknownOpcodeCount += 1 }
                        case 7:
                            operationName = "SPARE"
                            slots = 1
                            unknownOpcodeCount += 1
                        case 8: operationName = "SAVE_XMM128"; slots = 2
                        case 9: operationName = "SAVE_XMM128_FAR"; slots = 3
                        case 10: operationName = "PUSH_MACHFRAME"; slots = 1
                        default:
                            operationName = "UNKNOWN_\(operation)"
                            slots = 1
                            unknownOpcodeCount += 1
                        }
                        guard codeIndex + slots <= codeCount else {
                            throw InspectionError.invalidExceptionDirectory
                        }
                        opcodeCounts[operationName, default: 0] += 1
                        codeIndex += slots
                    }

                    let (trailerRVA, trailerOverflow) = unwindRVA.addingReportingOverflow(UInt32(unwindSize))
                    guard !trailerOverflow else { throw InspectionError.invalidExceptionDirectory }
                    if flags & 0x03 != 0 {
                        let handlerOffset = try fileOffset(for: trailerRVA, length: 4)
                        let handlerRVA = try readUInt32(data, at: handlerOffset)
                        guard isExecutableImageRange(handlerRVA, handlerRVA &+ 1) else {
                            throw InspectionError.invalidExceptionDirectory
                        }
                        handlerCount += 1
                    } else if flags & 0x04 != 0 {
                        let chainedOffset = try fileOffset(for: trailerRVA, length: 12)
                        let chainBegin = try readUInt32(data, at: chainedOffset)
                        let chainEnd = try readUInt32(data, at: chainedOffset + 4)
                        let chainUnwindRVA = try readUInt32(data, at: chainedOffset + 8)
                        guard isExecutableImageRange(chainBegin, chainEnd),
                              chainUnwindRVA != 0, chainUnwindRVA % 4 == 0 else {
                            throw InspectionError.invalidExceptionDirectory
                        }
                        _ = try fileOffset(for: chainUnwindRVA, length: 4)
                        chainedCount += 1
                    }
                }

                exceptionFunctionEntryCount = functionCount
                exceptionSummary = PEExceptionSummary(
                    runtimeFunctionCount: functionCount,
                    uniqueUnwindInfoCount: unwindRVAs.count,
                    unwindVersionCounts: versionCounts,
                    unwindFlagCounts: flagCounts,
                    handlerCount: handlerCount,
                    chainedRecordCount: chainedCount,
                    opcodeCounts: opcodeCounts,
                    unknownOpcodeCount: unknownOpcodeCount
                )
            }
        }

        var tlsInfo: PETLSInfo?
        if directoryCount > 9, optionalSize >= 192 {
            let tlsRVA = try readUInt32(data, at: optional + 112 + 9 * 8)
            let tlsSize = try readUInt32(data, at: optional + 112 + 9 * 8 + 4)
            if tlsRVA != 0 || tlsSize != 0 {
                guard tlsRVA != 0, tlsSize >= 40 else {
                    throw InspectionError.invalidTLSDirectory
                }
                let tlsOffset = try fileOffset(for: tlsRVA, length: 40)
                let templateStartVA = try readUInt64(data, at: tlsOffset)
                let templateEndVA = try readUInt64(data, at: tlsOffset + 8)
                let indexVA = try readUInt64(data, at: tlsOffset + 16)
                let callbacksVA = try readUInt64(data, at: tlsOffset + 24)
                let zeroFillSize = try readUInt32(data, at: tlsOffset + 32)
                let tlsCharacteristics = try readUInt32(data, at: tlsOffset + 36)

                var templateSize: UInt64 = 0
                var tlsTemplateRVA: UInt32?
                if templateStartVA != 0 || templateEndVA != 0 {
                    guard templateStartVA != 0, templateEndVA >= templateStartVA else {
                        throw InspectionError.invalidTLSDirectory
                    }
                    let templateRVA = try rvaFromImageVA(templateStartVA)
                    tlsTemplateRVA = templateRVA
                    _ = try rvaFromImageVA(templateEndVA)
                    templateSize = templateEndVA - templateStartVA
                    if templateSize > 0 {
                        guard templateSize <= UInt64(Int.max) else {
                            throw InspectionError.invalidTLSDirectory
                        }
                        _ = try fileOffset(for: templateRVA, length: Int(templateSize))
                    }
                }

                var tlsIndexRVA: UInt32?
                if indexVA != 0 {
                    let indexRVA = try rvaFromImageVA(indexVA)
                    tlsIndexRVA = indexRVA
                    let indexIsWritable = sections.contains { section in
                        let span = max(section.virtualSize, section.rawSize)
                        return section.characteristics & 0x8000_0000 != 0 &&
                            indexRVA >= section.virtualAddress &&
                            UInt64(indexRVA) + 4 <= UInt64(section.virtualAddress) + UInt64(span)
                    }
                    guard indexIsWritable else { throw InspectionError.invalidTLSDirectory }
                }

                var tlsCallbackRVAs: [UInt32] = []
                if callbacksVA != 0 {
                    let callbacksRVA = try rvaFromImageVA(callbacksVA)
                    var terminated = false
                    for index in 0..<1024 {
                        let (callbackRVA, overflow) = callbacksRVA.addingReportingOverflow(UInt32(index * 8))
                        guard !overflow else { throw InspectionError.invalidTLSDirectory }
                        let callbackOffset = try fileOffset(for: callbackRVA, length: 8)
                        let callbackVA = try readUInt64(data, at: callbackOffset)
                        if callbackVA == 0 {
                            terminated = true
                            break
                        }
                        let functionRVA = try rvaFromImageVA(callbackVA)
                        let isExecutableCallback = sections.contains { section in
                            let span = max(section.virtualSize, section.rawSize)
                            return section.characteristics & 0x2000_0000 != 0 &&
                                functionRVA >= section.virtualAddress &&
                                UInt64(functionRVA) < UInt64(section.virtualAddress) + UInt64(span)
                        }
                        guard isExecutableCallback else {
                            throw InspectionError.invalidTLSDirectory
                        }
                        tlsCallbackRVAs.append(functionRVA)
                    }
                    guard terminated else { throw InspectionError.invalidTLSDirectory }
                }

                tlsInfo = PETLSInfo(
                    templateRVA: tlsTemplateRVA,
                    templateSize: templateSize,
                    indexRVA: tlsIndexRVA,
                    zeroFillSize: zeroFillSize,
                    characteristics: tlsCharacteristics,
                    callbackRVAs: tlsCallbackRVAs
                )
            }
        }

        func isMappedImageRange(_ rva: UInt32, length: UInt64) -> Bool {
            let start = UInt64(rva)
            let (end, overflow) = start.addingReportingOverflow(length)
            guard !overflow, end <= UInt64(sizeOfImage) else { return false }
            if start < UInt64(sizeOfHeaders) {
                return end <= UInt64(sizeOfHeaders)
            }
            return sections.contains { section in
                let sectionStart = UInt64(section.virtualAddress)
                let span = UInt64(max(section.virtualSize, section.rawSize))
                return start >= sectionStart && end <= sectionStart + span
            }
        }

        var loadConfigInfo: PELoadConfigInfo?
        if directoryCount > 10, optionalSize >= 200 {
            let loadConfigRVA = try readUInt32(data, at: optional + 112 + 10 * 8)
            let loadConfigDirectorySize = try readUInt32(data, at: optional + 112 + 10 * 8 + 4)
            if loadConfigRVA != 0 || loadConfigDirectorySize != 0 {
                guard loadConfigRVA != 0, loadConfigDirectorySize >= 148 else {
                    throw InspectionError.invalidLoadConfig
                }
                let loadConfigOffset = try fileOffset(for: loadConfigRVA, length: 4)
                let declaredSize = try readUInt32(data, at: loadConfigOffset)
                guard declaredSize >= 148, declaredSize <= loadConfigDirectorySize else {
                    throw InspectionError.invalidLoadConfig
                }
                _ = try fileOffset(for: loadConfigRVA, length: Int(declaredSize))

                func optionalLoadConfigPointer(_ value: UInt64) throws -> UInt32? {
                    guard value != 0 else { return nil }
                    guard value >= imageBase else { throw InspectionError.invalidLoadConfig }
                    let relative = value - imageBase
                    guard relative < UInt64(sizeOfImage), relative <= UInt64(UInt32.max) else {
                        throw InspectionError.invalidLoadConfig
                    }
                    let rva = UInt32(relative)
                    guard isMappedImageRange(rva, length: 1) else {
                        throw InspectionError.invalidLoadConfig
                    }
                    return rva
                }

                let securityCookieRVA = try optionalLoadConfigPointer(
                    try readUInt64(data, at: loadConfigOffset + 88)
                )
                let guardCheckRVA = try optionalLoadConfigPointer(
                    try readUInt64(data, at: loadConfigOffset + 112)
                )
                let guardDispatchRVA = try optionalLoadConfigPointer(
                    try readUInt64(data, at: loadConfigOffset + 120)
                )
                let guardTableRVA = try optionalLoadConfigPointer(
                    try readUInt64(data, at: loadConfigOffset + 128)
                )
                let guardCount = try readUInt64(data, at: loadConfigOffset + 136)
                let guardFlags = try readUInt32(data, at: loadConfigOffset + 144)
                guard guardCount <= 1_000_000,
                      (guardCount == 0) == (guardTableRVA == nil) else {
                    throw InspectionError.invalidLoadConfig
                }
                if let guardTableRVA, guardCount > 0 {
                    let tableBytes = guardCount.multipliedReportingOverflow(by: 4)
                    guard !tableBytes.overflow,
                          isMappedImageRange(guardTableRVA, length: tableBytes.partialValue) else {
                        throw InspectionError.invalidLoadConfig
                    }
                }
                if let securityCookieRVA {
                    let isWritable = sections.contains { section in
                        section.characteristics & 0x8000_0000 != 0 &&
                        securityCookieRVA >= section.virtualAddress &&
                        UInt64(securityCookieRVA) + 8 <=
                            UInt64(section.virtualAddress) + UInt64(max(section.virtualSize, section.rawSize))
                    }
                    guard isWritable else { throw InspectionError.invalidLoadConfig }
                }
                loadConfigInfo = PELoadConfigInfo(
                    declaredSize: declaredSize,
                    securityCookieRVA: securityCookieRVA,
                    guardCFCheckPointerRVA: guardCheckRVA,
                    guardCFDispatchPointerRVA: guardDispatchRVA,
                    guardCFFunctionTableRVA: guardTableRVA,
                    guardCFFunctionCount: guardCount,
                    guardFlags: guardFlags
                )
            }
        }

        var importLibraries: [PEImportLibrary] = []
        var totalImportedSymbols = 0
        if directoryCount > 1, optionalSize >= 128 {
            let importRVA = try readUInt32(data, at: optional + 120)
            let importSize = try readUInt32(data, at: optional + 124)
            if importRVA != 0, importSize >= 20 {
                let maxDescriptors = min(Int(importSize / 20), 4096)
                for index in 0..<maxDescriptors {
                    let (descriptorRVA, overflow) = importRVA.addingReportingOverflow(UInt32(index * 20))
                    guard !overflow else { throw InspectionError.invalidRVA }
                    let descriptor = try fileOffset(for: descriptorRVA, length: 20)
                    let fields = try (0..<5).map {
                        try readUInt32(data, at: descriptor + $0 * 4)
                    }
                    if fields.allSatisfy({ $0 == 0 }) { break }
                    guard fields[3] != 0 else { throw InspectionError.invalidImportName }
                    let nameOffset = try fileOffset(for: fields[3])
                    let moduleName = try readCString(at: nameOffset)
                    let lookupRVA = fields[0] != 0 ? fields[0] : fields[4]
                    var symbols: [String] = []
                    var iatSlotRVAs: [UInt32] = []
                    let firstThunkRVA = fields[4] != 0 ? fields[4] : lookupRVA
                    if lookupRVA != 0 {
                        for thunkIndex in 0..<65_536 {
                            let (thunkRVA, thunkOverflow) = lookupRVA.addingReportingOverflow(UInt32(thunkIndex * 8))
                            guard !thunkOverflow else { throw InspectionError.invalidRVA }
                            let thunkOffset = try fileOffset(for: thunkRVA, length: 8)
                            let thunk = try readUInt64(data, at: thunkOffset)
                            if thunk == 0 { break }
                            guard totalImportedSymbols < maximumImportedSymbols else {
                                throw InspectionError.invalidImportTable
                            }
                            let (iatSlotRVA, iatOverflow) = firstThunkRVA.addingReportingOverflow(UInt32(thunkIndex * 8))
                            guard !iatOverflow else { throw InspectionError.invalidRVA }
                            _ = try fileOffset(for: iatSlotRVA, length: 8)
                            iatSlotRVAs.append(iatSlotRVA)
                            if (thunk & 0x8000_0000_0000_0000) != 0 {
                                symbols.append("Ordinal \(thunk & 0xFFFF)")
                                totalImportedSymbols += 1
                            } else if thunk <= UInt64(UInt32.max) {
                                let importNameOffset = try fileOffset(for: UInt32(thunk), length: 2)
                                let symbolName = try readCString(at: importNameOffset + 2)
                                symbols.append(symbolName)
                                totalImportedSymbols += 1
                            } else {
                                symbols.append("Unresolved thunk (0x\(String(thunk, radix: 16)))")
                                totalImportedSymbols += 1
                            }
                        }
                    }
                    guard symbols.count == iatSlotRVAs.count else {
                        throw InspectionError.invalidImportTable
                    }
                    importLibraries.append(PEImportLibrary(
                        module: moduleName, symbols: symbols, iatSlotRVAs: iatSlotRVAs
                    ))
                }
            }
        }

        // Inventory base-relocation blocks without applying relocations or mapping the image.
        var relocationSummary = PERelocationSummary(
            directoryPresent: false, blockCount: 0, entryCount: 0, validatedTargetCount: 0,
            typeCounts: [:], sampleTargetRVAs: []
        )
        if directoryCount > 5 && optionalSize >= 160 {
            let relocationRVA = try readUInt32(data, at: optional + 112 + 5 * 8)
            let relocationSize = try readUInt32(data, at: optional + 112 + 5 * 8 + 4)
            if relocationRVA != 0 && relocationSize != 0 {
                var consumed: UInt32 = 0
                var blocks = 0
                var entries = 0
                var validatedTargets = 0
                var typeCounts: [String: Int] = [:]
                var sampleTargets: [String] = []
                let typeNames: [UInt16: String] = [
                    0: "ABSOLUTE", 1: "HIGH", 2: "LOW", 3: "HIGHLOW",
                    4: "HIGHADJ", 10: "DIR64"
                ]
                while consumed < relocationSize {
                    guard relocationSize - consumed >= 8, blocks < 65_536 else {
                        throw InspectionError.invalidRelocationTable
                    }
                    let (blockRVA, overflow) = relocationRVA.addingReportingOverflow(consumed)
                    guard !overflow else { throw InspectionError.invalidRVA }
                    let blockOffset = try fileOffset(for: blockRVA, length: 8)
                    let pageRVA = try readUInt32(data, at: blockOffset)
                    let blockSize = try readUInt32(data, at: blockOffset + 4)
                    guard pageRVA & 0xFFF == 0, pageRVA < sizeOfImage,
                          blockSize >= 8, blockSize % 2 == 0,
                          blockSize <= relocationSize - consumed else {
                        throw InspectionError.invalidRelocationTable
                    }
                    let blockFileOffset = try fileOffset(for: blockRVA, length: Int(blockSize))
                    let blockEntries = Int((blockSize - 8) / 2)
                    guard entries <= 1_000_000 - blockEntries else {
                        throw InspectionError.invalidRelocationTable
                    }
                    for index in 0..<blockEntries {
                        let item = try readUInt16(data, at: blockFileOffset + 8 + index * 2)
                        let type = item >> 12
                        let pageOffset = UInt32(item & 0x0FFF)
                        let typeName = typeNames[type] ?? "TYPE_\(type)"
                        typeCounts[typeName, default: 0] += 1
                        if type != 0 {
                            let (targetRVA, targetOverflow) = pageRVA.addingReportingOverflow(pageOffset)
                            let targetWidth: UInt64
                            switch type {
                            case 1, 2, 4: targetWidth = 2
                            case 3: targetWidth = 4
                            case 10: targetWidth = 8
                            default: targetWidth = 1
                            }
                            guard !targetOverflow, isMappedImageRange(targetRVA, length: targetWidth) else {
                                throw InspectionError.invalidRelocationTable
                            }
                            validatedTargets += 1
                            if sampleTargets.count < 32 {
                                sampleTargets.append(String(format: "0x%08X", targetRVA))
                            }
                        }
                    }
                    entries += blockEntries
                    blocks += 1
                    consumed += blockSize
                }
                relocationSummary = PERelocationSummary(
                    directoryPresent: true, blockCount: blocks, entryCount: entries,
                    validatedTargetCount: validatedTargets,
                    typeCounts: typeCounts, sampleTargetRVAs: sampleTargets
                )
            }
        }

        var resourcePresent = false
        if directoryCount > 2 && optionalSize >= 136 {
            resourcePresent = try readUInt32(data, at: optional + 128) != 0
        }
        var clrPresent = false
        if directoryCount > 14 && optionalSize >= 232 {
            clrPresent = try readUInt32(data, at: optional + 112 + 14 * 8) != 0
        }

        let machineNames: [UInt16: String] = [
            0x8664: "x86-64", 0xAA64: "ARM64", 0x14C: "x86"
        ]
        let subsystemNames: [UInt16: String] = [
            2: "Windows GUI", 3: "Windows console"
        ]
        let digest = SHA256.hash(data: data)
            .map { String(format: "%02x", $0) }
            .joined()

        return PEInspectionReport(
            fileName: url.lastPathComponent,
            fileSize: data.count,
            sha256: digest,
            architecture: machineNames[machineValue] ?? "Unknown",
            machine: String(format: "0x%04x", machineValue),
            subsystem: subsystemNames[subsystemValue] ?? "Unknown (\(subsystemValue))",
            dllCharacteristics: dllCharacteristics,
            imageBase: imageBase,
            entryPointRVA: entryPointRVA,
            sizeOfImage: sizeOfImage,
            sizeOfHeaders: UInt32(sizeOfHeaders),
            sectionAlignment: sectionAlignment,
            fileAlignment: fileAlignment,
            sectionNames: sectionNames,
            sectionDetails: sectionDetails,
            dataDirectories: dataDirectories,
            exceptionFunctionEntryCount: exceptionFunctionEntryCount,
            exceptionSummary: exceptionSummary,
            tlsInfo: tlsInfo,
            loadConfigInfo: loadConfigInfo,
            importLibraries: importLibraries,
            hasCLRHeader: clrPresent,
            hasResourceDirectory: resourcePresent,
            relocationSummary: relocationSummary
        )
    }

    private static func readUInt16(_ data: Data, at offset: Int) throws -> UInt16 {
        guard offset >= 0, offset <= data.count - 2 else {
            throw InspectionError.truncatedFile
        }
        return UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func readUInt64(_ data: Data, at offset: Int) throws -> UInt64 {
        guard offset >= 0, offset <= data.count - 8 else {
            throw InspectionError.truncatedFile
        }
        var value: UInt64 = 0
        for index in 0..<8 {
            let byte = UInt64(data[offset + index])
            value |= byte << (index * 8)
        }
        return value
    }

    private static func readUInt32(_ data: Data, at offset: Int) throws -> UInt32 {
        guard offset >= 0, offset <= data.count - 4 else {
            throw InspectionError.truncatedFile
        }
        return UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private struct Section {
        let name: String
        let virtualSize: UInt32
        let virtualAddress: UInt32
        let rawSize: UInt32
        let rawPointer: UInt32
        let characteristics: UInt32
    }

    private enum InspectionError: LocalizedError {
        case invalidDOSHeader
        case invalidPEHeader
        case invalidOptionalHeader
        case unsupportedPEFormat(UInt16)
        case invalidSectionTable
        case invalidImageLayout
        case invalidRVA
        case invalidImportName
        case invalidRelocationTable
        case invalidExceptionDirectory
        case invalidTLSDirectory
        case invalidLoadConfig
        case invalidImportTable
        case fileTooLarge
        case truncatedFile

        var errorDescription: String? {
            switch self {
            case .invalidDOSHeader: return "The selected file does not have a valid DOS executable header."
            case .invalidPEHeader: return "The selected file does not contain a valid PE signature."
            case .invalidOptionalHeader: return "The PE optional header is incomplete."
            case .unsupportedPEFormat(let magic): return String(format: "Only PE32+ is supported (found 0x%04x).", magic)
            case .invalidSectionTable: return "The PE section table is invalid or truncated."
            case .invalidImageLayout: return "The PE image layout contains invalid alignment, an oversized image, overlapping sections, out-of-range data, or a non-executable entry point."
            case .invalidRVA: return "The PE contains an invalid relative virtual address."
            case .invalidImportName: return "The PE import table contains an invalid module name."
            case .invalidRelocationTable: return "The PE base-relocation directory is malformed or exceeds the safety limits."
            case .invalidExceptionDirectory: return "The PE exception directory is malformed or outside raw section data."
            case .invalidTLSDirectory: return "The PE TLS directory, template, index, or callback array is invalid."
            case .invalidLoadConfig: return "The PE load-configuration directory or its security/CFG pointers are invalid."
            case .invalidImportTable: return "The PE import table exceeds the symbol safety limit."
            case .fileTooLarge: return "The selected executable exceeds the 512 MiB inspection safety limit."
            case .truncatedFile: return "The selected file is truncated or malformed."
            }
        }
    }
}
