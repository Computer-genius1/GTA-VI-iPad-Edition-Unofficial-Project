import MetalKit
import SwiftUI

struct MetalCanvas: UIViewRepresentable {
    func makeUIView(context: Context) -> MTKView {
        let view = MTKView(frame: .zero, device: MTLCreateSystemDefaultDevice())
        view.colorPixelFormat = .bgra8Unorm
        view.clearColor = MTLClearColor(red: 0.018, green: 0.025, blue: 0.045, alpha: 1)
        view.preferredFramesPerSecond = 60
        view.enableSetNeedsDisplay = false
        view.isPaused = false
        view.framebufferOnly = true
        context.coordinator.attach(to: view)
        return view
    }

    func updateUIView(_ uiView: MTKView, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    final class Coordinator {
        private var renderer: MetalRenderer?

        func attach(to view: MTKView) {
            do {
                renderer = try MetalRenderer(view: view)
                view.delegate = renderer
            } catch {
                view.isPaused = true
                print("Victoria Metal probe initialization failed: \(error.localizedDescription)")
            }
        }
    }
}
