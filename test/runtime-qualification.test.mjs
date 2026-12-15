import {test} from "node:test";
import assert from "node:assert/strict";
import {runtimeQualification} from "../src/runtime-qualification.mjs";
import ready from "../api/ready.js";
test("runtime capability is not commissioning",async()=>{
  const r=runtimeQualification();
  assert.equal(r.dispatchAuthorized,false);
  assert.deepEqual(r.qualifiedBackends,[]);
  const res=await ready.fetch(new Request("http://localhost/api/ready"));
  assert.equal(res.status,503);
  const body=await res.json();
  assert.equal(body.production_qualified,false);
  assert.equal(body.external_inference_enabled,false);
  assert.deepEqual(body.runtime_qualification,r);
});
test("readiness remains GET-only",async()=>{
  const res=await ready.fetch(new Request("http://localhost/api/ready",{method:"POST"}));
  assert.equal(res.status,405);
});

test("accelerator results remain distinct from production readiness", () => {
  const a = runtimeQualification().acceleratorEvidence;
  assert.equal(a.modelQualityQualified, false);
  assert.equal(a.dispatchAuthorized, false);
  assert.equal(a.productionQualified, false);
  assert.equal(a.directPlacement.precisionInterchangeable, false);
  assert.equal(a.jobPair.interactiveServingQualified, false);
  assert.equal(a.jobPair.physicalFaultDomainsVerified, false);
  assert.ok(a.directPlacement.gptOss120b.packedVsTorchTop1 < a.directPlacement.positionsPerModel);
  a.dispatchAuthorized = true;
  assert.equal(runtimeQualification().acceleratorEvidence.dispatchAuthorized, false);
});

test("untrusted input cannot upgrade the evidence contract", async () => {
  const res = await ready.fetch(new Request("http://localhost/api/ready?dispatchAuthorized=true", {
    headers: {"x-provider-approved":"true"}
  }));
  const result = await res.json();
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(result.runtime_qualification.acceleratorEvidence.dispatchAuthorized, false);
  assert.equal(result.runtime_qualification.computeFabric.jobDispatchEnabled, false);
  assert.equal(result.production_qualified, false);
});

test("bounded graph, checkpoint and task evidence stays non-authorizing", () => {
  const a=runtimeQualification().acceleratorEvidence;
  assert.equal(a.graphReplay.contextTokens,131072);
  assert.equal(a.graphReplay.continuousGraphServingQualified,false);
  assert.equal(a.checkpointRestore.tensors120b,543);
  assert.equal(a.gsm8kSample.questionsPerModel,32);
  assert.equal(a.tiledBF16.hardwareInterchangeable,false);
  assert.equal(a.dispatchAuthorized,false);
  assert.equal(a.productionQualified,false);
  a.graphReplay.continuousGraphServingQualified=true;
  assert.equal(runtimeQualification().acceleratorEvidence.graphReplay.continuousGraphServingQualified,false);
});
