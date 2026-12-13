// Usage: node mainframe-ops/verify.mjs receipts.json PINNED_SHA256 [Q30_RELEASE_DIR]
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {verifyLedger,readReceipt} from '../admin-console/operations.mjs';
import assert from 'node:assert/strict';

const [path,pin,q30]=process.argv.slice(2);
const rows=JSON.parse(readFileSync(path,'utf8'));
const head=await verifyLedger(rows,pin);
const checks=[];
for(const row of rows){
  const b=await readReceipt(row);
  checks.push({seq:b.seq,operation:b.operation,recorded:b.recorded_at,
    assessment:b.result.assessment,covered:b.result.observed_minutes,steps:b.result.steps?.length});
}
let previous=null;
if(q30){
  const bytes=readFileSync(join(q30,'receipt.json'));
  const expected='b9e485cfebc1e3c6f98d7747a4fdb4fb98759edb7710b87ea84cc3798ed1ddb6';
  const sha=x=>createHash('sha256').update(x).digest('hex');
  assert.equal(sha(bytes),expected,'Original Q30 file digest mismatch');
  const {body,signature}=JSON.parse(bytes);
  const raw='e738248a3269e802eb82f0ed05733e9e5dbb8b91d830f91601dfec15918b2698';
  const key=createPublicKey({key:Buffer.from('302a300506032b6570032100'+raw,'hex'),format:'der',type:'spki'});
  assert(verify(null,Buffer.from('SAC-Q30-v1\0qualification\0'+JSON.stringify(body)),key,Buffer.from(signature,'hex')),'Q30 signature mismatch');
  assert.equal(body.production_qualified,false);
  previous={sha256:expected,decision:body.decision,trace_root:body.trace_root,scope:body.key_scope};
}
console.log(JSON.stringify({head,checks,previous,dispatch_authorized:false},null,2));
