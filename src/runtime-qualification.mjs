import { acceleratorEvidence } from "./fabric-evidence.mjs";
// Public-safe capability contract, never a proof of live inference.
export function runtimeQualification() {
  return {acceleratorEvidence:acceleratorEvidence(),schema:"inference-runtime-qualification/v1.10",
    supportedCandidate:"gpt-oss-open-weight",workerMode:"independent-local",
    state:"NOT_COMMISSIONED",qualifiedBackends:[],dispatchAuthorized:false,
    computeFabric:{candidate:true,jobDispatchEnabled:false,receiptPolicy:"EXTERNAL_RESULT_NOT_AUTHORIZATION",crossProviderState:"UNCOMMISSIONED",boundedConformance:{exactShards:"HOSTED_PASS",portableWasm:"HOSTED_PASS",smallModelLayerHandoff:"HOSTED_NUMERIC_PASS",independentReference:"HOSTED_NUMERIC_PASS",partitionedKv:"HOSTED_NUMERIC_PASS",artifactCausal:"HOSTED_NUMERIC_PASS",localProcessCausal:"HOSTED_NUMERIC_PASS",largePool:"SYNTHETIC_66_WORKER_PASS",signedRegistry:"HOSTED_TEST_PASS",speculativeGreedy:"HOSTED_NUMERIC_PASS",transactionalKv:"HOSTED_NUMERIC_PASS",mutualTlsFraming:"HOSTED_LOOPBACK_PASS",transactionalSocketModel:"HOSTED_LOOPBACK_RECOVERY_PASS",cachePlacementPolicy:"HOSTED_SYNTHETIC_PASS",incrementalKvBlocks:"HOSTED_NUMERIC_PASS",interleavedModel:"HOSTED_NUMERIC_PASS",consensusDecision:"HOSTED_SAME_HOST_PASS",consensusModel:"HOSTED_SAME_HOST_NUMERIC_PASS",hierarchicalKv:"HOSTED_NUMERIC_PASS",erasureCodec:"HOSTED_TEST_PASS",crossHostErasure:"HOSTED_ARTIFACT_NUMERIC_PASS",multiGiBStorage:"HOSTED_SYNTHETIC_STORAGE_PASS"},continuousInference:"NOT_ESTABLISHED"},
    requiredEvidence:["checkpoint-and-tokenizer-digests","cross-backend-logit-conformance",
      "harmony-turn-conformance","context-boundary-and-cache-equivalence",
      "hardware-performance-and-memory","durable-job-claim-and-receipt-reconciliation","backend-specific-hardware-qualification","independent-owner-node-provider-grants"]};
}
