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
    graphReplay: {
      sharedEagerPrefix: true,
      contextTokens: 131072,
      samplesPerModel: 16,
      topTokenMatchesPerModel: 16,
      exactScoreVectorsPerModel: 0,
      overflowRejected: true,
      continuousGraphServingQualified: false
    },
    checkpointRestore: {
      format: "MXFP4_SAME_LAYOUT",
      tensors20b: 363, tensors120b: 543,
      exactOutputsPerModel: 7, foreignIdentityRejected: true
    },
    gsm8kSample: {
      questionsPerModel: 32, tokenLimit: 768,
      exact20b: 29, exact120b: 31, truncated20b: 2, truncated120b: 1
    },
    tiledBF16: {
      a100VsH200: {positionsPerModel: 386, sameTopToken20b: 380, sameTopToken120b: 369},
      hardwareInterchangeable: false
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
