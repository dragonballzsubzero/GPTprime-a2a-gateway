import Foundation
import Metal
import CoreGraphics

guard let gpu = MTLCreateSystemDefaultDevice(), let queue = gpu.makeCommandQueue() else {
    fatalError("No Metal device was exposed.")
}
let src = """
#include <metal_stdlib>
using namespace metal;
kernel void project(const device float *w [[buffer(0)]],
                    const device float *x [[buffer(1)]],
                    device float *y [[buffer(2)]],
                    uint gid [[thread_position_in_grid]]) {
    float sum = 0.0f;
    for (uint k=0; k<2880; ++k) {
        sum += w[(gid/4)*2880+k]*x[(gid%4)*2880+k];
    }
    y[gid] = sum;
}
"""
let lib = try gpu.makeLibrary(source: src, options: nil)
let pipeline = try gpu.makeComputePipelineState(function: lib.makeFunction(name:"project")!)
func input(_ name:String, _ bytes:Int) throws -> MTLBuffer {
    let data = try Data(contentsOf:URL(fileURLWithPath:name))
    precondition(data.count == bytes)
    return data.withUnsafeBytes { gpu.makeBuffer(bytes:$0.baseAddress!,length:bytes,options:.storageModeShared)! }
}
let w = try input("rows.f32",64*2880*4)
let x = try input("inputs.f32",4*2880*4)
let y = gpu.makeBuffer(length:256*4,options:.storageModeShared)!
let job = queue.makeCommandBuffer()!
let enc = job.makeComputeCommandEncoder()!
enc.setComputePipelineState(pipeline)
enc.setBuffer(w,offset:0,index:0)
enc.setBuffer(x,offset:0,index:1)
enc.setBuffer(y,offset:0,index:2)
enc.dispatchThreadgroups(MTLSize(width:8,height:1,depth:1),threadsPerThreadgroup:MTLSize(width:32,height:1,depth:1))
enc.endEncoding()
job.commit()
job.waitUntilCompleted()
precondition(job.status == .completed && job.error == nil)
try Data(bytes:y.contents(),count:1024).write(to:URL(fileURLWithPath:"out.f32"))
print("METAL",gpu.name,"command completed")
