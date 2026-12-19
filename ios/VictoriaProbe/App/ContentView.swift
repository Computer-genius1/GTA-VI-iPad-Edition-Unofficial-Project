import SwiftUI
import Metal
import UniformTypeIdentifiers

struct ContentView: View {
    private let report = GPUReport.current
    private let x64SelfTests = X64Sandbox.runSelfTests()
    @State private var isImportingExecutable = false
    @State private var isInspectingExecutable = false
    @State private var executableReport: PEInspectionReport?
    @State private var entryPointBytePreview: String?
    @State private var selectedExecutableURL: URL?
    @State private var isRunningEntryPointProbe = false
    @State private var entryPointProbeResult: String?
    @State private var inspectionError: String?

    var body: some View {
        ZStack {
            Color(red: 0.025, green: 0.035, blue: 0.06).ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("VICTORIA")
                            .font(.system(size: 13, weight: .bold, design: .rounded))
                            .tracking(3)
                            .foregroundStyle(.cyan)
                        Text("Scarlett Runtime Bring-up")
                            .font(.system(size: 30, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                        Text("Experimental iPad guest-runtime bring-up for an authorized Scarlett PE executable.")
                            .font(.subheadline)
                            .foregroundStyle(.white.opacity(0.68))
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        Text("GET STARTED")
                            .font(.system(size: 11, weight: .bold, design: .rounded))
                            .tracking(2)
                            .foregroundStyle(.cyan)

                        Text(selectedExecutableURL == nil
                             ? "Please import your Scarlett Master.exe game file."
                             : "Game file selected: \\(selectedExecutableURL!.lastPathComponent)")
                            .font(.system(.title3, design: .rounded, weight: .semibold))
                            .foregroundStyle(.white)
                            .fixedSize(horizontal: false, vertical: true)

                        Text("Choose the authorized game executable from the Files app. Victoria will inspect it locally on your iPad.")
                            .font(.footnote)
                            .foregroundStyle(.white.opacity(0.68))
                            .fixedSize(horizontal: false, vertical: true)

                        Button {
                            isImportingExecutable = true
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: "square.and.arrow.down")
                                Text(selectedExecutableURL == nil ? "Import Scarlett Master.exe" : "Choose game file")
                                Spacer()
                                Image(systemName: "chevron.right")
                            }
                            .font(.system(.subheadline, design: .rounded, weight: .semibold))
                            .foregroundStyle(.black)
                            .padding(15)
                            .frame(maxWidth: .infinity)
                            .background(.cyan, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }
                        .disabled(isInspectingExecutable)
                    }
                    .padding(18)
                    .background(.cyan.opacity(0.09), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).stroke(.cyan.opacity(0.3), lineWidth: 1))

                    MetalCanvas()
                        .frame(height: 230)
                        .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
                        .overlay(alignment: .bottomLeading) {
                            Text("LIVE METAL RENDER")
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .tracking(1.5)
                                .foregroundStyle(.white.opacity(0.8))
                                .padding(14)
                        }

                    VStack(alignment: .leading, spacing: 14) {
                        Text("GPU DIAGNOSTICS")
                            .font(.system(size: 11, weight: .bold, design: .rounded))
                            .tracking(2)
                            .foregroundStyle(.cyan)

                        diagnosticRow("GPU device", value: report.deviceName)
                        diagnosticRow("Metal 3", value: report.metal3 ? "Supported" : "Not reported")
                        diagnosticRow("Metal 4", value: report.metal4Status)
                        diagnosticRow("Apple GPU family 9", value: report.apple9 ? "Supported" : "Not reported")
                        diagnosticRow("Maximum buffer", value: report.maxBuffer)
                        diagnosticRow("Recommended working set", value: report.workingSet)
                    }
                    .padding(18)
                    .background(.white.opacity(0.055), in: RoundedRectangle(cornerRadius: 18))

                    VStack(alignment: .leading, spacing: 14) {
                        Text("X86-64 CPU PROTOTYPE")
                            .font(.system(size: 11, weight: .bold, design: .rounded))
                            .tracking(2)
                            .foregroundStyle(.cyan)

                        Text("Bounded x86-64 interpreter for synthetic tests and experimental PE startup. The guest image uses sparse memory overlays, a 16 MiB executable code-window cap, and a 65,536-instruction execution cap. No native code, JIT, or generated machine code is executed.")
                            .font(.footnote)
                            .foregroundStyle(.white.opacity(0.68))
                            .fixedSize(horizontal: false, vertical: true)

                        diagnosticRow("Self-tests passed", value: "\(x64SelfTests.filter(\.passed).count) / \(x64SelfTests.count)")
                        ForEach(x64SelfTests) { test in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text(test.name)
                                        .foregroundStyle(.white)
                                    Spacer()
                                    Image(systemName: test.passed ? "checkmark.circle.fill" : "xmark.circle.fill")
                                        .foregroundStyle(test.passed ? .green : .orange)
                                }
                                Text(test.detail)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.white.opacity(0.62))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .padding(18)
                    .background(.white.opacity(0.055), in: RoundedRectangle(cornerRadius: 18))

                    VStack(alignment: .leading, spacing: 14) {
                        Text("SCARLETT EXECUTABLE")
                            .font(.system(size: 11, weight: .bold, design: .rounded))
                            .tracking(2)
                            .foregroundStyle(.cyan)

                        Text("Import your authorized game_scarlett_master.exe copy to inspect its PE32+ headers, imports and SHA-256 locally. The source file stays on your iPad; it is not uploaded, launched as native code, modified or decrypted.")
                            .font(.footnote)
                            .foregroundStyle(.white.opacity(0.68))
                            .fixedSize(horizontal: false, vertical: true)

                        Button {
                            isImportingExecutable = true
                        } label: {
                            HStack {
                                Image(systemName: "doc.badge.magnifyingglass")
                                Text("Choose a different game file")
                                Spacer()
                                Image(systemName: "chevron.right")
                            }
                            .font(.system(.subheadline, design: .rounded, weight: .semibold))
                            .foregroundStyle(.white)
                            .padding(14)
                            .background(.cyan.opacity(0.18), in: RoundedRectangle(cornerRadius: 12))
                        }
                        .disabled(isInspectingExecutable)

                        if isInspectingExecutable {
                            HStack(spacing: 10) {
                                ProgressView().tint(.cyan)
                                Text("Inspecting file locally…")
                                    .font(.footnote)
                                    .foregroundStyle(.white.opacity(0.7))
                            }
                        }

                        if let error = inspectionError {
                            Text(error)
                                .font(.footnote)
                                .foregroundStyle(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        if let executableReport {
                            executableCard(executableReport)
                        }
                    }
                    .padding(18)
                    .background(.white.opacity(0.055), in: RoundedRectangle(cornerRadius: 18))

                    Text("This prototype tests native Metal rendering and bounded interpretation of a PE entry-point code window. It does not launch native Xbox code or provide a playable GTA VI port.")
                        .font(.footnote)
                        .foregroundStyle(.white.opacity(0.55))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(22)
                .frame(maxWidth: 760)
                .frame(maxWidth: .infinity)
            }
        }
        .preferredColorScheme(.dark)
        .fileImporter(
            isPresented: $isImportingExecutable,
            allowedContentTypes: [.item],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                inspect(url)
            case .failure(let error):
                inspectionError = error.localizedDescription
            }
        }
    }

    private func inspect(_ url: URL) {
        isInspectingExecutable = true
        selectedExecutableURL = url
        inspectionError = nil
        executableReport = nil
        entryPointBytePreview = nil
        entryPointProbeResult = nil

        Task {
            // File-importer URLs may be security-scoped. Keep access open for the
            // complete detached inspection instead of relying on a stale picker URL.
            let hasScopedAccess = url.startAccessingSecurityScopedResource()
            defer {
                if hasScopedAccess { url.stopAccessingSecurityScopedResource() }
            }
            do {
                let inspection = try await Task.detached(priority: .userInitiated) {
                    let result = try PEInspector.inspect(url: url)
                    let preview: String?
                    if result.entryPointRVA == 0 {
                        preview = nil
                    } else {
                        do {
                            let bytes = try PEEntryPointFetch.read(url: url, report: result, count: 16)
                            preview = bytes.map { String(format: "%02X", $0) }.joined(separator: " ")
                        } catch {
                            preview = "Unavailable: \(error.localizedDescription)"
                        }
                    }
                    return (result, preview)
                }.value
                executableReport = inspection.0
                entryPointBytePreview = inspection.1
            } catch {
                inspectionError = error.localizedDescription
            }
            isInspectingExecutable = false
        }
    }

    private func runEntryPointProbe(url: URL, report: PEInspectionReport) {
        isRunningEntryPointProbe = true
        entryPointProbeResult = nil

        Task {
            // The selected document URL needs a fresh security-scoped access window
            // for this second read; the inspection task above has already released it.
            let hasScopedAccess = url.startAccessingSecurityScopedResource()
            defer {
                if hasScopedAccess { url.stopAccessingSecurityScopedResource() }
            }
            let outcome = await Task.detached(priority: .userInitiated) {
                do {
                    let probe = try PEEntryPointExecutionProbe.runDetailed(url: url, report: report)
                    let relocation = probe.relocation.map {
                        "Relocations: \($0.dir64Applied) DIR64 patches across \($0.blockCount) blocks"
                    } ?? "Relocations: not run"
                    let imports = probe.importBinding.map {
                        "Imports: \($0.boundCount) bound, \($0.unresolvedCount) unresolved, \($0.missingIATSlotCount) missing IAT slots"
                    } ?? "Import binding: not run"
                    let importCalls = probe.importInvocationCounts
                        .sorted { String(describing: $0.key) < String(describing: $1.key) }
                        .map { "\(String(describing: $0.key)): \($0.value)" }
                        .joined(separator: ", ")
                    let importCallSummary = importCalls.isEmpty
                        ? "Guest import calls: none reached"
                        : "Guest import calls: \(importCalls)"
                    let exitSummary = probe.exitCode.map { "Guest called ExitProcess with code \($0)." }
                        ?? "Guest did not call ExitProcess."
                    let consoleSummary = probe.consoleOutput.isEmpty
                        ? "Console output: none"
                        : "Console output:\n\(probe.consoleOutputText)"
                    return """
                    Guest entry point: 0x\(String(probe.entryPointAddress, radix: 16, uppercase: true))
                    Guest image base: 0x\(String(probe.guestImageBase, radix: 16, uppercase: true))
                    Code window: \(probe.codeWindowByteCount) bytes
                    \(relocation)
                    TLS callbacks returned: \(probe.tlsCallbackCount) (\(probe.tlsCallbackInstructions) instructions)
                    \(imports)
                    \(importCallSummary)
                    Interpreter executed \(probe.execution.instructionsExecuted) instructions; entry point returned: \(probe.execution.stoppedByReturn). RAX=0x\(String(probe.execution[.rax], radix: 16, uppercase: true)).
                    \(exitSummary)
                    \(consoleSummary)
                    """
                } catch {
                    return "Interpreter stopped safely: \(error.localizedDescription)"
                }
            }.value
            entryPointProbeResult = outcome
            isRunningEntryPointProbe = false
        }
    }

    private func executableCard(_ result: PEInspectionReport) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(result.fileName)
                .font(.system(.headline, design: .rounded))
                .foregroundStyle(.white)
                .textSelection(.enabled)
            diagnosticRow("File size", value: result.formattedSize)
            diagnosticRow("Format", value: "PE32+")
            diagnosticRow("Architecture", value: result.architecture)
            diagnosticRow("Machine", value: result.machine)
            diagnosticRow("Subsystem", value: result.subsystem)
            diagnosticRow("DLL flags", value: String(format: "0x%04X", result.dllCharacteristics))
            Text(result.dllCharacteristicFlags.joined(separator: " · "))
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(.white.opacity(0.58))
                .fixedSize(horizontal: false, vertical: true)
            diagnosticRow("Image base", value: String(format: "0x%016llX", result.imageBase))
            diagnosticRow("Entry point RVA", value: String(format: "0x%08X", result.entryPointRVA))
            if let entryPointBytePreview {
                diagnosticRow("Entry-point bytes", value: entryPointBytePreview)
                Text("Static byte preview from the executable-only page cache. The experimental startup attempt applies guest relocations, initializes TLS, executes TLS callbacks, binds currently supported imports, and then interprets the entry point with a 65,536-instruction limit.")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button {
                guard let url = selectedExecutableURL else { return }
                runEntryPointProbe(url: url, report: result)
            } label: {
                HStack {
                    if isRunningEntryPointProbe {
                        ProgressView().tint(.black)
                    } else {
                        Image(systemName: "cpu")
                    }
                    Text(isRunningEntryPointProbe ? "Attempting guest startup…" : "Attempt guest startup (experimental)")
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(.cyan)
            .disabled(isRunningEntryPointProbe || selectedExecutableURL == nil)
            if let entryPointProbeResult {
                Text(entryPointProbeResult)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.82))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text("This probe interprets up to a 16 MiB executable window (4,096 PE pages), clipped to the executable section, with a 65,536-instruction limit per interpreter invocation, plus bounded nested-call depth and aggregate instruction limits. It initializes guest TLS/TEB/PEB/stack state, runs TLS callbacks with DLL_PROCESS_ATTACH, and has 37 exact-match imported-symbol resolver cases, including two dynamically resolved condition-variable adapters, plus on-demand code windows for in-image guest CALLs. Unknown imports, unsupported instructions, and out-of-image control flow fail closed. No native code is launched, and this is not a full Windows/Xbox process environment.")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.55))
                .fixedSize(horizontal: false, vertical: true)
            diagnosticRow("Image size", value: "\(result.sizeOfImage) bytes")
            diagnosticRow("Section alignment", value: "\(result.sectionAlignment)")
            diagnosticRow("Sparse map segments", value: "\(result.imageMappingPlan.count)")
            diagnosticRow("Mapped segment bytes", value: ByteCountFormatter.string(fromByteCount: Int64(result.sparseMappedByteCount), countStyle: .memory))
            Text("SPARSE IMAGE MAP PLAN")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundStyle(.cyan)
            Text("Metadata only: describes where headers and sections would map, separating file-backed bytes, zero-fill and alignment padding. No image memory is allocated or populated.")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.55))
                .fixedSize(horizontal: false, vertical: true)
            ForEach(result.imageMappingPlan) { segment in
                VStack(alignment: .leading, spacing: 2) {
                    diagnosticRow(segment.name, value: segment.permissions)
                    Text("RVA \(String(format: "0x%08X", segment.virtualAddress)) · file \(segment.fileBackedSize) · zero-fill \(segment.zeroFillSize) · pad \(segment.alignmentPadding) · mapped \(segment.mappedSize)")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.58))
                }
            }
            diagnosticRow("File alignment", value: "\(result.fileAlignment)")
            diagnosticRow("Sections", value: "\(result.sectionNames.count)")
            if !result.dataDirectories.isEmpty {
                Text("PE DATA DIRECTORIES")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(.cyan)
                ForEach(result.dataDirectories) { directory in
                    diagnosticRow(directory.name,
                                  value: "\(directory.addressKind) \(String(format: "0x%08X", directory.address)) · \(directory.size) bytes")
                }
            }
            if let exceptionCount = result.exceptionFunctionEntryCount {
                diagnosticRow("Exception entries", value: "\(exceptionCount)")
            }
            if let exception = result.exceptionSummary {
                diagnosticRow("Unique unwind records", value: "\(exception.uniqueUnwindInfoCount)")
                diagnosticRow("Unwind versions", value: exception.unwindVersionCounts.sorted { $0.key < $1.key }.map { "v\($0.key): \($0.value)" }.joined(separator: " · "))
                diagnosticRow("Exception handlers", value: "\(exception.handlerCount)")
                diagnosticRow("Chained records", value: "\(exception.chainedRecordCount)")
                diagnosticRow("Unknown unwind opcodes", value: "\(exception.unknownOpcodeCount)")
                Text("UNWIND OPS: " + exception.opcodeCounts.sorted { $0.key < $1.key }.map { "\($0.key) \($0.value)" }.joined(separator: " · "))
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let tls = result.tlsInfo {
                diagnosticRow("TLS template bytes", value: "\(tls.templateSize)")
                diagnosticRow("TLS zero-fill bytes", value: "\(tls.zeroFillSize)")
                diagnosticRow("TLS callbacks", value: "\(tls.callbackCount)")
            }
            if let loadConfig = result.loadConfigInfo {
                diagnosticRow("Load-config size", value: "0x\(String(loadConfig.declaredSize, radix: 16).uppercased())")
                diagnosticRow("Security cookie RVA", value: loadConfig.securityCookieRVA.map { String(format: "0x%08X", $0) } ?? "None")
                diagnosticRow("Guard CF check RVA", value: loadConfig.guardCFCheckPointerRVA.map { String(format: "0x%08X", $0) } ?? "None")
                diagnosticRow("Guard CF dispatch RVA", value: loadConfig.guardCFDispatchPointerRVA.map { String(format: "0x%08X", $0) } ?? "None")
                diagnosticRow("Guard CF table RVA", value: loadConfig.guardCFFunctionTableRVA.map { String(format: "0x%08X", $0) } ?? "None")
                diagnosticRow("Guard CF entries", value: "\(loadConfig.guardCFFunctionCount)")
                diagnosticRow("Guard flags", value: String(format: "0x%08X", loadConfig.guardFlags))
                Text("Load-configuration pointers are validated metadata only; the app does not initialize the security cookie or enforce Control Flow Guard.")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
            }
            diagnosticRow("CLR/.NET header", value: result.hasCLRHeader ? "Present" : "Not present")
            diagnosticRow("Resource directory", value: result.hasResourceDirectory ? "Present" : "Not present")
            diagnosticRow("Base relocations", value: result.relocationSummary.directoryPresent ? "Present" : "Not present")
            if result.relocationSummary.directoryPresent {
                diagnosticRow("Relocation blocks", value: "\(result.relocationSummary.blockCount)")
                diagnosticRow("Relocation entries", value: "\(result.relocationSummary.entryCount)")
                diagnosticRow("Validated targets", value: "\(result.relocationSummary.validatedTargetCount)")
                ForEach(result.relocationSummary.typeCounts.keys.sorted(), id: \.self) { type in
                    diagnosticRow("Reloc \(type)", value: "\(result.relocationSummary.typeCounts[type] ?? 0)")
                }
                if !result.relocationSummary.sampleTargetRVAs.isEmpty {
                    Text("SAMPLE RELOCATION TARGET RVAs")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(.cyan)
                    Text(result.relocationSummary.sampleTargetRVAs.joined(separator: " · "))
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.75))
                        .textSelection(.enabled)
                }
                Text("Relocations are inventoried only; the image is not rebased or loaded.")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
            }
            diagnosticRow("Recorded hash check", value: result.matchesRecordedReferenceHash ? "Matches" : "Different")

            Text("The comparison uses the SHA-256 previously published in this repository. A match checks file identity against that recorded value; it does not prove who created the file or that it is an authentic game build.")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.55))
                .fixedSize(horizontal: false, vertical: true)

            if !result.sectionNames.isEmpty {
                Text("SECTIONS")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(.cyan)
                Text(result.sectionNames.joined(separator: " · "))
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.75))
                    .textSelection(.enabled)
                ForEach(result.sectionDetails) { section in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(section.name)
                                .font(.system(.caption, design: .monospaced).weight(.semibold))
                            Spacer()
                            Text(section.permissions)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.cyan)
                        }
                        Text("VA \(String(format: "0x%08X", section.virtualAddress)) · Virtual \(section.virtualSize) · Raw \(section.rawSize) @ \(String(format: "0x%08X", section.rawOffset))")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.6))
                    }
                }
            }

            if !result.importedModules.isEmpty {
                Text("IMPORTS BY SUBSYSTEM")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(.cyan)
                Text("Filename-based grouping only; this does not prove API compatibility.")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                ForEach(result.importGroups) { group in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(group.name.uppercased())
                            .font(.system(size: 9, weight: .bold, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.58))
                        Text(group.modules.joined(separator: "\n"))
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.82))
                            .textSelection(.enabled)
                    }
                }
            }

            if !result.importLibraries.isEmpty {
                diagnosticRow("Imported symbols", value: "\(result.importedSymbolCount)")
                diagnosticRow("IAT binding slots", value: "\(result.importBindingPlan.mappedSlotCount) / \(result.importBindingPlan.slotCount)")
                diagnosticRow("Exact resolver matches", value: "\(result.importBindingPlan.resolvableStubCount)")
                diagnosticRow("Imports without resolver", value: "\(result.importBindingPlan.unresolvedResolverCount)")
                diagnosticRow("Imports marked implemented", value: "\(result.importBindingPlan.implementedAdapterCount)")
                diagnosticRow("Imports not marked implemented", value: "\(result.importBindingPlan.unresolvedAdapterCount)")
                if result.importBindingPlan.missingSlotCount > 0 {
                    diagnosticRow("Missing IAT slot mappings", value: "\(result.importBindingPlan.missingSlotCount)")
                }
                Text("This is an ordered import-to-IAT inventory. The resolver has 37 exact imported module/symbol matches for this executable, including two dynamically resolved condition-variable adapters. The separate compatibility ledger marks 28 imported pairs as implemented with test evidence; nine exact resolver matches are not yet marked implemented, and 550 imported symbols have no exact resolver match. No host function pointers or real Windows/Xbox APIs are invoked.")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
                Text("API COMPATIBILITY LEDGER")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(.cyan)
                diagnosticRow("Implemented adapters", value: "\(result.implementedImportCount)")
                diagnosticRow("Partial adapters", value: "\(result.partialImportCount)")
                diagnosticRow("Unsupported imports", value: "\(result.unsupportedImportCount)")
                diagnosticRow("Unreviewed imports", value: "\(result.unreviewedImportCount)")
                Text("An import is counted as implemented only after a corresponding adapter is registered with test evidence. Filename grouping and symbol discovery alone never imply compatibility.")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
                Text("PLATFORM SERVICE COVERAGE")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(.cyan)
                ForEach(PEGuestPlatformModuleCatalog.summaries(for: result.importLibraries)) { summary in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(summary.category.displayName)
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.white.opacity(0.84))
                            Spacer()
                            Text("\(summary.partiallyCoveredModuleCount)/\(summary.moduleCount) partial")
                                .font(.system(size: 9, weight: .bold, design: .monospaced))
                                .foregroundStyle(summary.partiallyCoveredModuleCount > 0 ? .orange : .white.opacity(0.5))
                        }
                        Text("\(summary.supportedSymbolCount) of \(summary.symbolCount) imported symbols have guest stubs")
                            .font(.system(size: 9, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.55))
                    }
                    .padding(.vertical, 2)
                }
                Text("Service categories are inferred from imported module names. A partial count means at least one exact symbol has a tested guest stub; it does not mean the full module or Xbox service is compatible.")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
                Text("IMPORTED FUNCTION SYMBOLS")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(.cyan)
                Text("Names are read from the PE import lookup tables. Ordinal imports are shown by ordinal; this inventory is not an implementation or compatibility guarantee.")
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(result.importLibraries) { library in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(library.module.uppercased())
                            .font(.system(size: 9, weight: .bold, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.62))
                        diagnosticRow("IAT slots", value: "\(library.iatSlotRVAs.count)")
                        if library.symbols.isEmpty {
                            Text("No named lookup entries available")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.55))
                        } else {
                            let slotEntries = zip(library.symbols.prefix(24), library.iatSlotRVAs.prefix(24)).map { pair in
                                "\(pair.0) @ \(String(format: "0x%08X", pair.1))"
                            }
                            Text(slotEntries.joined(separator: "\n")
                                 + (library.symbols.count > 24 ? "\n… and \(library.symbols.count - 24) more" : ""))
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.82))
                                .textSelection(.enabled)
                            Text("Each line pairs an imported symbol with its IAT slot RVA.")
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.5))
                        }
                    }
                    .padding(.top, 4)
                }
                ShareLink(item: result.manifestJSON) {
                    Label("Share API inventory (JSON)", systemImage: "square.and.arrow.up")
                        .font(.system(.subheadline, design: .rounded, weight: .semibold))
                        .foregroundStyle(.cyan)
                        .padding(.top, 8)
                }
            }

            Text("SHA-256")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundStyle(.cyan)
            Text(result.sha256)
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(.white.opacity(0.75))
                .textSelection(.enabled)
        }
        .padding(14)
        .background(.black.opacity(0.22), in: RoundedRectangle(cornerRadius: 12))
    }

    private func diagnosticRow(_ title: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title)
                .foregroundStyle(.white.opacity(0.72))
            Spacer(minLength: 12)
            Text(value)
                .font(.system(.subheadline, design: .monospaced))
                .foregroundStyle(.white)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .font(.subheadline)
    }
}

private struct GPUReport {
    let deviceName: String
    let metal3: Bool
    let metal4Status: String
    let apple9: Bool
    let maxBuffer: String
    let workingSet: String

    static var current: GPUReport {
        guard let device = MTLCreateSystemDefaultDevice() else {
            return GPUReport(
                deviceName: "No Metal device available",
                metal3: false, metal4Status: "Unavailable", apple9: false,
                maxBuffer: "Unavailable", workingSet: "Unavailable"
            )
        }

        return GPUReport(
            deviceName: device.name,
            metal3: device.supportsFamily(.metal3),
            metal4Status: "Requires an iOS 26 SDK query",
            apple9: device.supportsFamily(.apple9),
            maxBuffer: ByteCountFormatter.string(fromByteCount: Int64(device.maxBufferLength), countStyle: .memory),
            workingSet: ByteCountFormatter.string(fromByteCount: Int64(device.recommendedMaxWorkingSetSize), countStyle: .memory)
        )
    }
}

#Preview {
    ContentView()
}
