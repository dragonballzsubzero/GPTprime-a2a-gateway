import CoreGraphics
import Foundation
import Metal

let packet=FileHandle.standardInput.readDataToEndOfFile()
precondition(packet.count == 11840*4)
guard let gpu=MTLCreateSystemDefaultDevice() else {
    fatalError("This check requires a Metal device")
}
let source="""
#include <metal_stdlib>
using namespace metal;
kernel void product(device const int *inData [[buffer(0)]],
                    device int *outData [[buffer(1)]],
                    uint pos [[thread_position_in_grid]]) {
    int sum=0;
    uint a=(pos/10)*32;
    uint b=11520+(pos%10)*32;
    for(uint k=0;k<32;k++) sum+=inData[a+k]*inData[b+k];
    outData[pos]=sum;
}
"""
let library=try gpu.makeLibrary(source:source,options:nil)
let pipeline=try gpu.makeComputePipelineState(function:library.makeFunction(name:"product")!)
let input=packet.withUnsafeBytes { bytes in
    gpu.makeBuffer(bytes:bytes.baseAddress!,length:bytes.count,options:.storageModeShared)!
}
let output=gpu.makeBuffer(length:3600*4,options:.storageModeShared)!
let queue=gpu.makeCommandQueue()!
let commands=queue.makeCommandBuffer()!
let encoder=commands.makeComputeCommandEncoder()!
encoder.setComputePipelineState(pipeline)
encoder.setBuffer(input,offset:0,index:0)
encoder.setBuffer(output,offset:0,index:1)
encoder.dispatchThreads(MTLSize(width:3600,height:1,depth:1),
                        threadsPerThreadgroup:MTLSize(width:32,height:1,depth:1))
encoder.endEncoding()
commands.commit()
commands.waitUntilCompleted()
precondition(commands.status == .completed)
FileHandle.standardError.write(Data(("METAL "+gpu.name+"\n").utf8))
FileHandle.standardOutput.write(Data(bytes:output.contents(),count:3600*4))
