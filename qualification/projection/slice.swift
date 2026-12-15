import Foundation
import Metal

// The two jobs use complementary halves of each original BF16 row.
guard let gpu = MTLCreateSystemDefaultDevice(), let queue = gpu.makeCommandQueue() else {
    fatalError("No Metal device. CPU fallback is deliberately disabled.")
}
let source = """
#include <metal_stdlib>
using namespace metal;
kernel void project(const device ushort *w [[buffer(0)]],
                    device float *y [[buffer(1)]],
                    constant uint &start [[buffer(2)]],
                    uint row [[thread_position_in_grid]]) {
    float s = 0;
    for (uint i = start; i < start + 1440; ++i) {
        float x = float(int((17*i + 7) % 31) - 15) / 16.0f;
        s += as_type<float>(uint(w[2880*row + i]) << 16) * x;
    }
    y[row] = s;
}
"""
let lib = try gpu.makeLibrary(source: source, options: nil)
let pipeline = try gpu.makeComputePipelineState(function: lib.makeFunction(name:"project")!)
let data = try Data(contentsOf: URL(fileURLWithPath:"rows.bin"))
precondition(data.count == 256*2880*2)
let w = data.withUnsafeBytes { gpu.makeBuffer(bytes:$0.baseAddress!, length:data.count, options:.storageModeShared)! }
let y = gpu.makeBuffer(length:256*4, options:.storageModeShared)!
var start = UInt32(CommandLine.arguments[1])!
precondition(start == 0 || start == 1440)
let job = queue.makeCommandBuffer()!
let encoder = job.makeComputeCommandEncoder()!
encoder.setComputePipelineState(pipeline)
encoder.setBuffer(w, offset:0, index:0)
encoder.setBuffer(y, offset:0, index:1)
encoder.setBytes(&start, length:4, index:2)
encoder.dispatchThreadgroups(MTLSize(width:8,height:1,depth:1), threadsPerThreadgroup:MTLSize(width:32,height:1,depth:1))
encoder.endEncoding()
job.commit()
job.waitUntilCompleted()
precondition(job.status == .completed && job.error == nil)
try Data(bytes:y.contents(), count:256*4).write(to:URL(fileURLWithPath:"result.bin"))
print("METAL_DEVICE", gpu.name, "start", start, "completed", job.status == .completed)
