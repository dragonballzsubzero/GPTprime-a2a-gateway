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
