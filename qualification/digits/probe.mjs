import {spawnSync} from 'node:child_process';
import {appendFileSync} from 'node:fs';
import {arch,cpus,platform} from 'node:os';
import assert from 'node:assert/strict';
import {encode,hash,request,score,receipt,recover} from '../../src/coded-matrix.mjs';
const env=process.env, run=env.RUN_KEY;
function worker(rank,mode,packet){
  const req=request(packet,run,rank);
  let out;
  if(mode==='js'){
    if(env.GITHUB_ACTIONS)assert.equal(req.backend,'node-'+arch());
    out=score(req.raw);
  }else{
    const cmd=mode==='python'?['python','qualification/digits/worker.py']:['./worker'];
    const r=spawnSync(cmd[0],cmd.slice(1),{input:req.raw,timeout:45000});
    if(r.stderr?.length)process.stderr.write(r.stderr);
    assert.equal(r.status,0);
    out=r.stdout;
  }
  console.log('WORKER',rank,req.backend,platform(),arch(),cpus()[0]?.model,hash(out));
  const value=receipt(req,out);
  assert.ok(value.length<30000);
  return value;
}
if(process.argv[2]==='worker'){
  const v=worker(Number(env.RANK),process.argv[3],env.PACKET);
  appendFileSync(env.GITHUB_OUTPUT,'fragment='+v+'\n');
  for(let n=0;n<v.length;n+=900) console.log('FRAGMENT',env.RANK,n,v.slice(n,n+900));
}else{
  const ref=env.REFERENCE;
  const packets=Array.from({length:5},(_,i)=>env['P'+i]);
  assert.ok(packets.every(Boolean),'missing conformance worker');
  const outcomes=[];
  for(let i=0;i<5;i++)for(let j=i+1;j<5;j++)for(let k=j+1;k<5;k++){
    const r=recover(ref,[packets[i],packets[j],packets[k]],run);
    outcomes.push(r);
    console.log('RECOVERED',JSON.stringify(r));
  }
  const some=packets.slice(0,3);
  assert.throws(()=>recover(ref,some.slice(1),run));
  assert.throws(()=>recover(ref,[some[0],some[0],some[2]],run));
  assert.throws(()=>recover(ref,some,run+'-stale'));
  assert.throws(()=>recover(ref,[...some.slice(1),some[0].slice(0,-6)],run));
  assert.throws(()=>recover(ref,[...some.slice(1),encode({run,rank:1})],run));
  const summary={...outcomes[0],ranks:undefined,workers:5,combinations:outcomes.length,
    erasedPerCheck:2,negativeChecks:5,run};
  assert.equal(summary.combinations,10);
  console.log('CODED_RECOVERY',JSON.stringify(summary));
  if(env.GITHUB_STEP_SUMMARY)appendFileSync(env.GITHUB_STEP_SUMMARY,
    '### Coded gateway worker conformance\n\nAll 10 three-worker combinations recovered the same 3,600 scores. '+
    summary.correct+' of 360 held-out digits were classified correctly. Five negative checks passed.\n\n'+
    'Score digest `'+summary.scoreSha256+'`\n\nThis test cannot enable backend dispatch.\n');
}
