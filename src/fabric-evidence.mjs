// Bounded public-model test totals. These observations confer no provider grants.
export function acceleratorEvidence() {
  return {
    schema: "sac-accelerator-observations/v1.10",
    status: "CANDIDATE_ONLY",
    split: {
      devices: 2,
      sampledPositionsPerModel: 16,
      highestSampledPosition: 4097,
      cacheResumeExact: true,
      foreignSessionRejected: true
    },
    directPlacement: {
      positionsPerModel: 386,
      gptOss20b: {bf16Exact:386, packedExact:386, packedVsTorchTop1:385},
      gptOss120b: {bf16Exact:386, packedExact:386, packedVsTorchTop1:376},
      precisionInterchangeable: false
    },
    jobPair: {
      mode: "ENCRYPTED_OBJECT_RELAY",
      stepsPerModel: 8,
      workerReplacementsPerModel: 1,
      scope: "WORKER_PROCESS_ONLY",
      physicalFaultDomainsVerified: false,
      interactiveServingQualified: false
    },
    modelQualityQualified: false,
    productionQualified: false,
    dispatchAuthorized: false
  };
}
