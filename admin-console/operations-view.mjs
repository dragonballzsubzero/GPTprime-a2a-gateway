import {makeClient,readReceipt,labels} from './operations.mjs';

const when = t => t ? new Date(t).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'medium'}) : 'Unknown';
const value = (v,yes='Yes',no='No') => v===true ? yes : v===false ? no : 'Unknown';
const spaced = s => String(s).replaceAll('_',' ').toLowerCase();
const number = x => Number.isFinite(x) ? x.toLocaleString() : 'Unknown';
const colors = {true:'good',false:'bad',null:'dim'};
const reason = {
  FOUNDER_MFA:'Verify a founder authenticator',
  DUAL_OIDC:'Register both identity clients',
  OWNER_SESSION:'Bind an active owner session',
  OWNER_KEY:'Enroll the owner signing key',
  NODE_ENROLLMENT:'Attest three independent nodes',
  PROVIDER_PROOF:'Qualify each model provider',
  TELEMETRY_AGE:'Recover current telemetry',
  QUEUE_DISAGREE:'Reconcile the v7 and v8 queues',
  QUEUE_UNKNOWN:'Confirm both queue states',
  QUEUE_PAUSED:'Review the paused queue',
  QUEUE_SAMPLE_DRIFT:'Investigate the queue sample',
  WORKER_UNCONFIRMED:'Verify the latest worker result',
  SCHEDULER:'Check scheduler failures and freshness',
  MESH_LOCK:'Require separate dispatch authorization'
};
let pending=null, running=false;
export function renderOperations({main,settings,ensureToken,privilege,ui,openSecurity}) {
  const {el,append,intro,panel,kv,table}=ui;
  const root=el('div',{class:'ops'});
  main.append(root);
  const btn=(title,action,css='ghost')=>{
    const n=el('button',{type:'button',class:css},title);
    n.addEventListener('click',action);return n;
  };
  const badge=(v,yes,no)=>el('span',{class:'pill '+(colors[v]||'dim')},value(v,yes,no));
  const title=intro('MAINFRAME / OPERATIONS','Operations','Check the worker, trace missing observations and export verifiable results. These controls cannot start a model or change the queues.');
  const feedback=el('p',{class:'hint ops-feedback',role:'status'});
  const content=el('div');
  append(root,title,feedback,content);
  const authPrompt=()=>{
    content.replaceChildren(append(panel('Founder verification required'),
      el('p',{class:'hint'},'Sign in with the founder account and verify an authenticator to read live operations.'),
      btn('Security & access',openSecurity,'primary')));
  };
  if(privilege?.aal!=='aal2' || privilege?.role!=='founder'){authPrompt();return;}
  let request;
  try{request=makeClient(settings,ensureToken);}
  catch{feedback.textContent='Backend configuration unavailable.';return;}
  let status;
  const message=(text,err=false)=>{
    feedback.textContent=text;
    feedback.className='hint ops-feedback '+(err?'error':'');
  };
  const lock=()=>content.querySelectorAll('button').forEach(b=>{b.disabled=running;});
  async function task(label,action) {
    if(running)return;
    running=true;lock();message(label);
    try{await action();}
    catch(e){
      const known={
        DIAGNOSTIC_RATE_LIMIT:'Diagnostic limit reached. Retry in one minute.',
        REQUEST_CONFLICT:'The request ID is already bound to a different check. Refresh and inspect recent receipts.',
        FOUNDER_MFA_REQUIRED:'Verify your founder session again.',
        LEDGER_CHECK_FAILED:'The database could not verify the entire ledger. Pause review.',
        RECEIPT_DIGEST_MISMATCH:'Receipt digest mismatch. Export stopped.',
        RECEIPT_BINDING_MISMATCH:'The receipt does not match the selection.',
        RECEIPT_NOT_FOUND:'The selected receipt is unavailable.'
      };
      if(e.message==='FOUNDER_MFA_REQUIRED'){status=null;authPrompt();}
      if(['REQUEST_CONFLICT','FOUNDER_MFA_REQUIRED','DIAGNOSTIC_RATE_LIMIT'].includes(e.message))pending=null;
      message((known[e.message] || 'Unable to confirm the result. Check the connection and refresh.')+
        (pending?' Retry the same request to avoid duplicates.':''),true);
      if(status)paint();
    }finally{running=false;lock();}
  }
  async function load(){
    status=await request('status');
    paint();
  }
  async function run(op){
    if(pending && pending.op!==op)return;
    await task('Recording a diagnostic…',async()=>{
      pending??={op,id:crypto.randomUUID()};
      const r=await request(op,pending.id);
      const body=await readReceipt(r,{operation:op,request_id:pending.id});
      pending=null;
      await load();
      message(labels[op]+' receipt #'+body.seq+(r.replayed?' recovered.':' recorded.')+' SHA-256 verified.');
    });
  }
  async function verify(){
    await task('Checking every receipt from the first entry…',async()=>{
      const v=await request('verify');
      if(v.digest!==status.head.digest || v.height!==status.head.height){
        await load();message('Ledger changed. Check again against the latest head.',true);return;
      }
      message('Verified '+v.height+' linked receipts against the current database head.');
    });
  }
  async function download(row){
    await task('Checking selected receipt…',async()=>{
      const r=await request('receipt',row.request_id);
      const body=await readReceipt(r,{seq:row.seq,operation:row.operation,digest:row.digest,request_id:row.request_id});
      if(!root.isConnected)return;
      const url=URL.createObjectURL(new Blob([JSON.stringify(r,null,2)],{type:'application/json'}));
      const link=el('a',{href:url,download:'SAC-'+body.operation+'-'+body.seq+'.json'});
      link.click(); setTimeout(()=>URL.revokeObjectURL(url),1500);
      message('Verified receipt #'+row.seq+'. Download requested.');
    });
  }
  function paint(){
    const {snapshot:s,coverage:c,head,plan,recent}=status;
    const stamp=el('div',{class:'ops-state'});
    const stampText=el('div');
    append(stampText,el('span',{class:'eyebrow'},'MODEL DISPATCH'),
      el('h2',{},s.assessment==='BLOCKED'?'Blocked':'Review required'),
      el('p',{class:'hint'},'Read '+when(s.observed_at)+' · '+s.reasons.length+' open checks'));
    const actions=el('div',{class:'ops-actions'});
    for(const [key,label] of Object.entries(labels)){
      if(!pending || pending.op===key)actions.append(btn(pending?'Retry '+label.toLowerCase():'Record '+label.toLowerCase(),
        ()=>run(key),key==='preflight'?'primary':'ghost'));
    }
    append(stamp,stampText,actions);
    const metrics=el('div',{class:'metrics'});
    for(const [label,v,foot] of [
      ['Registered nodes',s.registered_nodes,s.quarantined+' quarantined identities'],
      ['Node keys',s.enabled_node_keys,s.enabled_owner_keys+' enabled owner keys'],
      ['Qualifications',s.unexpired_qualifications,'Current provider records'],
      ['Embedding jobs',s.embedding_pending,s.direct?'Pending at direct read':'Pending at last sample']]){
      metrics.append(append(el('section',{class:'panel metric'}),el('span',{class:'k'},label),
        el('strong',{},number(v)),el('span',{class:'sub'},foot)));
    }
    const split=el('div',{class:'ops-split'});
    const runtime=panel('Worker & queues');
    const q=s.queue, paused=v=>value(v,'Paused','Unpaused');
    append(runtime,kv('Legacy queue · v7',paused(q.v7_paused)),kv('Current queue · v8',paused(q.v8_paused)),
      kv('Worker · v14',value(q.worker_enabled,'Enabled','Disabled')),kv(s.direct?'Direct worker read':'Last recorded tick',q.latest_tick),
      kv(s.direct?'Worker tick at':'Telemetry time',when(s.direct?.worker_tick_at??s.sampled_at)),kv('Original telemetry feed',when(s.sampled_at)),
      kv('Scheduler failures · 15 min',s.failed_runs_15min??'Unknown'));
    if(s.scheduler_scope==='latest_512_run_ids')runtime.append(el('p',{class:'hint'},'Latest 512 scheduler records. '+value(s.window_spanned,
      'Records span the 15-minute window.','Coverage incomplete.')));
    if(q.state==='DISAGREE')runtime.append(el('p',{class:'note'},'The two queues disagree. Keep dispatch closed while the owner reviews the controls.'));
    if(s.reasons.includes('TELEMETRY_AGE'))runtime.append(el('p',{class:'hint error'},'The original feed is stale or missing. Review the timestamp for each reading.'));
    const history=panel('Telemetry coverage');
    const bar=el('div',{class:'ops-bars',role:'img','aria-label':'Observed minutes in each 24-hour period, oldest first'});
    for(const d of c.days){
      const meter=el('meter',{max:1440,min:0,value:d.observed,title:when(d.start_at)+' · '+number(d.observed)+' minutes observed'});
      bar.append(meter);
    }
    append(history,el('div',{class:'ops-percent'},(100*c.observed_minutes/43200).toFixed(2)+'%'),
      el('p',{class:'hint'},number(c.observed_minutes)+' of 43,200 completed minutes have samples.'),bar,
      append(el('div',{class:'ops-range'}),el('span',{},new Date(c.from).toLocaleDateString()),el('span',{},new Date(c.until_exclusive).toLocaleDateString())),
      kv('Last 24 hours',number(c.last_day_minutes)+' / 1,440 min'),kv('Largest gap, including window edges',number(c.max_missing_minutes)+' min'),
      el('p',{class:'hint'},'Each bar covers 24 hours. Coverage checks retain minute totals beyond the seven-day raw feed. Gaps can reflect retention or missing samples.'));
    append(split,runtime,history);
    const nodes=panel('Independent node checks');
    nodes.append(table([{title:'Node',value:r=>r.node_id},{title:'Identity',value:r=>badge(r.identity_quarantined==null?null:!r.identity_quarantined,'Clear','Quarantined')},
      {title:'Provider',value:r=>badge(r.provider_qualified,'Qualified','Pending')},{title:'Mesh',value:r=>badge(r.mesh_admitted,'Admitted','Closed')},
      {title:'Prior snapshot',value:r=>r.snapshot_date}],s.targets));
    const checks=panel('Outstanding checks');
    const list=el('ul',{class:'ops-list'});
    for(const r of s.reasons)list.append(el('li',{},reason[r] || spaced(r)));
    checks.append(list);
    const ledger=panel('Diagnostic receipts');
    append(ledger,append(el('div',{class:'ops-actions'}),btn('Verify chain',verify),
      el('span',{class:'hint'},'Head #'+head.height),el('code',{},head.digest)),
      table([{title:'#',value:r=>r.seq},{title:'Check',value:r=>labels[r.operation]},
        {title:'Recorded',value:r=>when(r.at)},{title:'Result',value:r=>btn('Export JSON',()=>download(r))}],recent));
    const roadmap=el('details',{class:'panel block'});
    append(roadmap,el('summary',{},'Commissioning requirements ('+plan.steps.length+')'),
      table([{title:'Phase',value:r=>r.phase},{title:'Action',value:r=>r.action},
        {title:'Authorization',value:r=>spaced(r.authority)},{title:'Status',value:r=>spaced(r.state)}],plan.steps));
    const resource=el('details',{class:'panel block'});
    append(resource,el('summary',{},'Resource measurements'),kv('Database size',s.resources.database_bytes==null?'Unknown':(s.resources.database_bytes/1048576).toFixed(1)+' MiB'),
      kv('Database connections',s.resources.connections));
    for(const [name,n] of [['CPU',s.resources.cpu_percent],['GPU',s.resources.gpu_percent],['Host memory',s.resources.memory_percent]])
      resource.append(kv(name,n==null?'Unmeasured':n+'%'));
    content.replaceChildren(stamp,metrics,split,nodes,checks,ledger,roadmap,resource);
    lock();
  }
  // Navigating during an operation cannot discard its retry ID.
  const initial=async()=>{
    if(!root.isConnected)return;
    if(running){setTimeout(initial,250);return;}
    await task('Reading current state…',async()=>{await load();message(pending?'An earlier request needs confirmation. Retry it to recover the receipt.':'');});
  };
  initial();
}
