// Public-safe capability contract, never a proof of live inference.
export function runtimeQualification() {
  return {schema:"inference-runtime-qualification/v1.4",
    supportedCandidate:"gpt-oss-open-weight",workerMode:"independent-local",
    state:"NOT_COMMISSIONED",qualifiedBackends:[],dispatchAuthorized:false,
    computeFabric:{candidate:true,jobDispatchEnabled:false,receiptPolicy:"EXTERNAL_RESULT_NOT_AUTHORIZATION",crossProviderState:"UNCOMMISSIONED",boundedConformance:{exactShards:"HOSTED_PASS",portableWasm:"HOSTED_PASS",smallModelLayerHandoff:"HOSTED_NUMERIC_PASS",independentReference:"HOSTED_NUMERIC_PASS"},continuousInference:"NOT_ESTABLISHED"},
    requiredEvidence:["checkpoint-and-tokenizer-digests","cross-backend-logit-conformance",
      "harmony-turn-conformance","context-boundary-and-cache-equivalence",
      "hardware-performance-and-memory","durable-job-claim-and-receipt-reconciliation","backend-specific-hardware-qualification","independent-owner-node-provider-grants"]};
}
