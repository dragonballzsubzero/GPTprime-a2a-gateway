import { test } from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {makeClient,readReceipt,validateResult,validateStatus,verifyLedger} from '../operations.mjs';
import config from '../api/config.js';

const settings={url:'https://lhezpozllgszjbrnpqoi.supabase.co',publishableKey:'sb_publishable_test'};
const id='b201748e-0975-415e-aba2-ec332b1c25db';
const zero='0'.repeat(64);
const snapshot={observed_at:'2026-12-13T00:00:00Z',queue:{},resources:{},assessment:'BLOCKED',
  reasons:['FOUNDER_MFA'],grants_dispatch:false,registered_nodes:0,enabled_node_keys:0,
  enabled_owner_keys:0,unexpired_qualifications:0,targets:[]};
const coverage={from:'2026-11-01T00:00:00Z',until_exclusive:'2026-12-01T00:00:00Z',
  expected_minutes:43200,observed_minutes:0,max_missing_minutes:43200,sample_count:0,last_day_minutes:0,
  days:Array.from({length:30},(_,i)=>({observed:0,blocked:0,start_at:new Date(Date.UTC(2026,10,i+1)).toISOString()}))};
const plan={grants_dispatch:false,steps:[{key:'a',phase:0,state:'STAGED',action:'Verify',requires:[]},
  {key:'b',phase:1,state:'STAGED',action:'Review',requires:['a']}]};
const status={version:'1.4.0',snapshot,coverage,plan,head:{height:0,digest:zero},recent:[]};
const env=(override={})=>{
  const body=JSON.stringify({schema:'sac.diagnostic.v1',actor:zero,previous:zero,seq:1,
    operation:'preflight',request_id:id,recorded_at:snapshot.observed_at,result:snapshot,...override});
  return {body,digest:createHash('sha256').update(body).digest('hex')};
};
const a=env(), b=env({seq:2,previous:a.digest,operation:'coverage',result:coverage,request_id:crypto.randomUUID()});
const client=(fn)=>makeClient(settings,async()=>'local-test',fn);
test('browser config refuses a privileged key or different project',()=>{
  const res={setHeader(){},status(n){this.n=n;return this;},json(b){this.b=b;}};
  for(const [url,key] of [[settings.url,'sb_secret_fixture'],[settings.url,'ey.test.key'],['https://alternate.supabase.co',settings.publishableKey]]) {
    process.env.SAC_SUPABASE_URL=url;process.env.SAC_SUPABASE_PUBLISHABLE_KEY=key;
    config({method:'GET'},res);assert.equal(res.n,503);assert.equal(res.b.publishableKey,undefined);
  }
});
test('missing minutes remain unknown',()=>assert.equal(validateStatus(status).coverage.observed_minutes,0));
test('coverage cannot count a duplicate minute twice',()=>assert.throws(()=>validateStatus({...status,coverage:{...coverage,observed_minutes:1,sample_count:2}})));
test('unordered daily windows fail closed',()=>assert.throws(()=>validateResult('coverage',{...coverage,days:coverage.days.slice().reverse()})));
test('a grant embedded in a receipt is rejected',async()=>assert.rejects(readReceipt(env({result:{...snapshot,grants_dispatch:true}}))));
test('a blocked assessment cannot be silently upgraded',()=>assert.throws(()=>validateResult('preflight',{...snapshot,assessment:'READY'})));
test('plan cycles and missing dependencies are rejected',()=>{
  for(const k of ['b','missing'])assert.throws(()=>validateResult('commissioning',{...plan,steps:[{...plan.steps[0],requires:[k]},plan.steps[1]]}));
});
test('a valid pair verifies with a trusted pin',async()=>assert.deepEqual(await verifyLedger([a,b],b.digest),{valid:true,height:2,digest:b.digest}));
test('receipt bytes changed',async()=>assert.rejects(readReceipt({...a,body:a.body+' '}),/DIGEST/));
test('recomputed receipt fails the pinned chain',async()=>assert.rejects(verifyLedger([env({actor:'b'.repeat(64)})],a.digest),/PIN/));
test('reorder and truncation fail',async()=>{
  await assert.rejects(verifyLedger([b,a],b.digest));await assert.rejects(verifyLedger([a],b.digest));
});
test('duplicate request across receipts fails',async()=>{
  const x=env({seq:2,previous:a.digest});await assert.rejects(verifyLedger([a,x],x.digest),/REPEATED/);
});
test('cross-operation reply is rejected',async()=>{
  const api=client(async()=>Response.json(a));await assert.rejects(api('commissioning',id),/BINDING/);
});
test('unlisted operations rejected before network access',async()=>{
  let calls=0;const api=client(()=>{calls++;});
  for (const [op,key] of [['dispatch',id],['constructor',id],['status',id],['preflight',null],['coverage','wrong']])
    await assert.rejects(api(op,key),/INVALID_REQUEST/);
  assert.equal(calls,0);
});
test('fixed origin, no cookie, no redirect, ID only',async()=>{
  const api=client(async(url,o)=>{
    assert.equal(url,settings.url+'/rest/v1/rpc/sac_mainframe_operations_v140');
    assert.equal(o.redirect,'error');assert.equal(o.credentials,'omit');assert.equal(o.cache,'no-store');
    assert.deepEqual(JSON.parse(o.body),{p_operation:'preflight',p_request:id});return Response.json(a);
  });
  assert.deepEqual(await api('preflight',id),a);
  assert.throws(()=>makeClient({...settings,url:'https://alternate.supabase.co'},async()=>'')); 
});
test('a server denial and upstream error never leak raw details',async()=>{
  for(const [status,want] of [[403,/FOUNDER_MFA_REQUIRED/],[502,/SERVICE_UNAVAILABLE/]])
    await assert.rejects(client(async()=>Response.json({message:'private details'},{status}))('status'),want);
});
test('invalid database chain rejected',async()=>await assert.rejects(client(async()=>Response.json({valid:false}))('verify'),/LEDGER_CHECK_FAILED/));
test('a missing ledger entry is inconsistent',()=>assert.throws(()=>validateStatus({...status,head:{height:1,digest:a.digest}}),/HEAD/));
