// Browser / Node common receipt protocol. Keep the database's original UTF-8 bytes.
const hex64 = /^[0-9a-f]{64}$/;
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
export const labels = Object.freeze({
  preflight: 'Readiness', coverage: 'Coverage', commissioning: 'Commissioning'
});
const check = (ok, message) => { if (!ok) throw new Error(message); };
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const count = n => Number.isSafeInteger(n) && n >= 0;
const iso = x => typeof x === 'string' && Number.isFinite(Date.parse(x));

export function validateResult(op, value) {
  check(object(value), 'INVALID_RESULT');
  if (op === 'coverage') {
    const v = value;
    check(v.expected_minutes === 43200 && count(v.observed_minutes) &&
      v.observed_minutes <= 43200 && count(v.sample_count) && v.observed_minutes <= v.sample_count &&
      count(v.max_missing_minutes) && v.max_missing_minutes <= 43200 - v.observed_minutes &&
      iso(v.from) && iso(v.until_exclusive) && Date.parse(v.until_exclusive)-Date.parse(v.from)===2592000000 &&
      Array.isArray(v.days) && v.days.length === 30 && v.days.every((d,i) =>
        object(d) && count(d.observed) && d.observed<=1440 &&
        (d.blocked===null || (count(d.blocked) && d.blocked<=d.observed)) && Date.parse(d.start_at)===Date.parse(v.from)+86400000*i) &&
      v.days.reduce((s,d)=>s+d.observed,0) === v.observed_minutes &&
      v.days[29].observed === v.last_day_minutes, 'INVALID_COVERAGE');
  } else if (op === 'preflight') {
    const v=value;
    check(iso(v.observed_at) && v.grants_dispatch === false && object(v.queue) && object(v.resources) &&
      Array.isArray(v.reasons) && v.reasons.every(r=>typeof r==='string') &&
      v.assessment===(v.reasons.length?'BLOCKED':'INDEPENDENT_REVIEW') &&
      Array.isArray(v.targets) && v.targets.every(t=>object(t) && typeof t.node_id==='string') &&
      [v.registered_nodes,v.enabled_node_keys,v.enabled_owner_keys,v.unexpired_qualifications].every(count),
      'INVALID_PREFLIGHT');
  } else if (op === 'commissioning') {
    check(value.grants_dispatch === false && Array.isArray(value.steps) && value.steps.length>0,'INVALID_PLAN');
    const ids=new Map(value.steps.map(s=>[s.key,s.phase]));
    check(ids.size===value.steps.length && value.steps.every(s=>
      typeof s.key==='string' && typeof s.state==='string' && typeof s.action==='string' &&
      count(s.phase) && Array.isArray(s.requires) && s.requires.every(k=>ids.has(k) && ids.get(k)<s.phase)),
      'PLAN_DEPENDENCY_ERROR');
  } else throw new Error('INVALID_OPERATION');
  return value;
}
export function validateStatus(v) {
  check(v?.version==='1.4.0' && count(v.head?.height) && hex64.test(v.head.digest) &&
    Array.isArray(v.recent) && v.recent.length===Math.min(10,v.head.height) &&
    v.recent.every((r,i)=>r.seq===v.head.height-i && iso(r.at) && uuid.test(r.request_id) &&
      Object.hasOwn(labels,r.operation) && hex64.test(r.digest)) &&
    (v.head.height===0 ? v.head.digest==='0'.repeat(64) : v.head.digest===v.recent[0].digest),
    'INCONSISTENT_HEAD');
  validateResult('preflight',v.snapshot);
  validateResult('coverage',v.coverage);
  validateResult('commissioning',v.plan);
  return v;
}
export async function readReceipt(envelope, expected={}) {
  check(typeof envelope?.body==='string' && envelope.body.length<=131072 && hex64.test(envelope.digest),
    'INVALID_ENVELOPE');
  const bytes = new TextEncoder().encode(envelope.body);
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
  const hex = Array.from(hash,n=>n.toString(16).padStart(2,'0')).join('');
  check(hex===envelope.digest, 'RECEIPT_DIGEST_MISMATCH');
  const b = JSON.parse(envelope.body);
  check(b.schema==='sac.diagnostic.v1' && count(b.seq) && b.seq>0 && uuid.test(b.request_id) &&
    hex64.test(b.actor) && hex64.test(b.previous) && iso(b.recorded_at), 'INVALID_RECEIPT');
  for (const [k,v] of Object.entries(expected))
    check((k==='digest'?hex:b[k])===v, 'RECEIPT_BINDING_MISMATCH');
  validateResult(b.operation,b.result);
  return b;
}
export async function verifyLedger(rows, pin) {
  check(Array.isArray(rows) && rows.length>0 && hex64.test(pin), 'LEDGER_PIN_REQUIRED');
  const seen = new Set();
  let previous='0'.repeat(64), seq=1;
  for (const e of rows) {
    const b = await readReceipt(e,{seq,previous});
    check(!seen.has(b.request_id),'REPEATED_REQUEST');
    seen.add(b.request_id);
    previous=e.digest; seq++;
  }
  check(previous===pin,'LEDGER_PIN_MISMATCH');
  return {valid:true,height:rows.length,digest:previous};
}
export function makeClient(settings, ensureToken, send=fetch) {
  check(settings?.url==='https://lhezpozllgszjbrnpqoi.supabase.co' &&
        /^sb_publishable_[A-Za-z0-9_-]+$/.test(settings.publishableKey), 'BACKEND_NOT_CONFIGURED');
  return async (op, id=null) => {
    check((['status','verify'].includes(op) && id===null) ||
      ((op==='receipt'||Object.hasOwn(labels,op)) && uuid.test(id)), 'INVALID_REQUEST');
    const token=await ensureToken();
    check(token && typeof token==='string','SESSION_REQUIRED');
    const res=await send(settings.url+'/rest/v1/rpc/sac_mainframe_operations_v140', {
      method:'POST',redirect:'error',cache:'no-store',credentials:'omit',signal:AbortSignal.timeout(16000),
      headers:{'Content-Type':'application/json',apikey:settings.publishableKey,Authorization:'Bearer '+token},
      body:JSON.stringify({p_operation:op,p_request:id})
    });
    if (!res.ok) {
      if ([401,403].includes(res.status)) throw new Error('FOUNDER_MFA_REQUIRED');
      let reason;
      try {reason=(await res.json()).message;} catch {}
      throw new Error(['DIAGNOSTIC_RATE_LIMIT','REQUEST_CONFLICT','FOUNDER_MFA_REQUIRED','RECEIPT_NOT_FOUND']
        .includes(reason)?reason:'SERVICE_UNAVAILABLE');
    }
    const v=await res.json();
    if(op==='status') return validateStatus(v);
    if(op==='verify') {
      check(v?.valid===true && count(v.height) && hex64.test(v.digest),'LEDGER_CHECK_FAILED');
    } else {
      await readReceipt(v,op==='receipt'?{request_id:id}:{request_id:id,operation:op});
    }
    return v;
  };
}
