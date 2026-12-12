import Metal
import MetalKit

final class MetalRenderer: NSObject, MTKViewDelegate {
    private let commandQueue: MTLCommandQueue
    private let pipelineState: MTLRenderPipelineState

    init(view: MTKView) throws {
        guard let device = view.device else {
            throw RendererError.noMetalDevice
        }
        guard let queue = device.makeCommandQueue() else {
            throw RendererError.commandQueueUnavailable
        }
        commandQueue = queue

        let shaderSource = """
        #include <metal_stdlib>
        using namespace metal;

        struct VertexOut {
            float4 position [[position]];
            float2 uv;
        };

        vertex VertexOut victoria_vertex(uint vertexID [[vertex_id]]) {
            constexpr float2 positions[3] = {
                float2(-1.0, -1.0),
                float2( 3.0, -1.0),
                float2(-1.0,  3.0)
            };
            VertexOut out;
            out.position = float4(positions[vertexID], 0.0, 1.0);
            out.uv = positions[vertexID] * 0.5 + 0.5;
            return out;
        }

        fragment float4 victoria_fragment(VertexOut in [[stage_in]]) {
            float horizon = smoothstep(0.0, 1.0, in.uv.y);
            float glow = 0.5 + 0.5 * sin(in.uv.x * 8.0 + in.uv.y * 5.0);
            float3 deep = float3(0.018, 0.035, 0.075);
            float3 teal = float3(0.025, 0.34, 0.42);
            float3 violet = float3(0.22, 0.12, 0.38);
            float3 color = mix(deep, teal, horizon * 0.52);
            color = mix(color, violet, pow(glow, 8.0) * 0.22);
            return float4(color, 1.0);
        }
        """

        let library = try device.makeLibrary(source: shaderSource, options: nil)
        guard let vertex = library.makeFunction(name: "victoria_vertex"),
              let fragment = library.makeFunction(name: "victoria_fragment") else {
            throw RendererError.shaderFunctionMissing
        }

        let descriptor = MTLRenderPipelineDescriptor()
        descriptor.label = "Victoria diagnostic render pipeline"
        descriptor.vertexFunction = vertex
        descriptor.fragmentFunction = fragment
        descriptor.colorAttachments[0].pixelFormat = view.colorPixelFormat
        pipelineState = try device.makeRenderPipelineState(descriptor: descriptor)
        super.init()
    }

    func draw(in view: MTKView) {
        guard let pass = view.currentRenderPassDescriptor,
              let drawable = view.currentDrawable,
              let commandBuffer = commandQueue.makeCommandBuffer(),
              let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: pass) else {
            return
        }

        encoder.label = "Victoria diagnostic triangle"
        encoder.setRenderPipelineState(pipelineState)
        encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: 3)
        encoder.endEncoding()
        commandBuffer.present(drawable)
        commandBuffer.commit()
    }

    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {}

    private enum RendererError: LocalizedError {
        case noMetalDevice
        case commandQueueUnavailable
        case shaderFunctionMissing

        var errorDescription: String? {
            switch self {
            case .noMetalDevice: return "No Metal device is available."
            case .commandQueueUnavailable: return "Could not create a Metal command queue."
            case .shaderFunctionMissing: return "The diagnostic Metal shader functions were not created."
            }
        }
    }
}
