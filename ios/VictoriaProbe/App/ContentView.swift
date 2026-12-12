import SwiftUI
import Metal

struct ContentView: View {
    private let report = GPUReport.current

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
                        Text("Metal Compatibility Probe")
                            .font(.system(size: 30, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                        Text("A native graphics diagnostic for the iPad compatibility research project.")
                            .font(.subheadline)
                            .foregroundStyle(.white.opacity(0.68))
                    }

                    MetalCanvas()
                        .frame(height: 270)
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
                        diagnosticRow("Metal 4", value: report.metal4 ? "Supported" : "Not reported")
                        diagnosticRow("Apple GPU family 9", value: report.apple9 ? "Supported" : "Not reported")
                        diagnosticRow("Maximum buffer", value: report.maxBuffer)
                        diagnosticRow("Recommended working set", value: report.workingSet)
                    }
                    .padding(18)
                    .background(.white.opacity(0.055), in: RoundedRectangle(cornerRadius: 18))

                    Text("This app tests native Metal rendering and reports device capabilities. It does not load or execute the supplied Xbox executable.")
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
        }
        .font(.subheadline)
    }
}

private struct GPUReport {
    let deviceName: String
    let metal3: Bool
    let metal4: Bool
    let apple9: Bool
    let maxBuffer: String
    let workingSet: String

    static var current: GPUReport {
        guard let device = MTLCreateSystemDefaultDevice() else {
            return GPUReport(
                deviceName: "No Metal device available",
                metal3: false, metal4: false, apple9: false,
                maxBuffer: "Unavailable", workingSet: "Unavailable"
            )
        }

        let metal4: Bool
        if #available(iOS 26.0, *) {
            metal4 = device.supportsFamily(.metal4)
        } else {
            metal4 = false
        }

        return GPUReport(
            deviceName: device.name,
            metal3: device.supportsFamily(.metal3),
            metal4: metal4,
            apple9: device.supportsFamily(.apple9),
            maxBuffer: ByteCountFormatter.string(fromByteCount: Int64(device.maxBufferLength), countStyle: .memory),
            workingSet: ByteCountFormatter.string(fromByteCount: Int64(device.recommendedMaxWorkingSetSize), countStyle: .memory)
        )
    }
}

#Preview {
    ContentView()
}
