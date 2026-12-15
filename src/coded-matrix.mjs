// Fixed-size, non-dispatching gateway worker conformance. Public data only.
import {createHash} from 'node:crypto';
import {deflateSync,inflateSync} from 'node:zlib';

export const backends=['native','python','metal','node-x64','node-arm64'];
export const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const digest=/^[0-9a-f]{64}$/;
function requireValue(ok,message){ if(!ok) throw new Error(message); }
export function encode(obj){
  return deflateSync(Buffer.from(JSON.stringify(obj)),{level:9}).toString('base64');
}
function decode(text){
  requireValue(typeof text==='string' && text.length>0 && text.length<30000 &&
    /^[A-Za-z0-9+/]+={0,2}$/.test(text),'bad envelope');
  const bytes=Buffer.from(text,'base64');
  requireValue(bytes.toString('base64')===text,'noncanonical envelope');
  return JSON.parse(inflateSync(bytes,{maxOutputLength:80000}).toString('utf8'));
}
function identity(o,run,rank){
  requireValue(typeof run==='string' && run.length>0 && run.length<128 &&
    Number.isInteger(rank) && rank>=0 && rank<backends.length && o.run===run &&
    o.rank===rank && o.z===rank+1 && o.backend===backends[rank] && digest.test(o.input),
    'wrong run, rank or backend');
}
export function request(text,run,rank){
  const o=decode(text); identity(o,run,rank);
  const raw=Buffer.from(o.blob,'base64');
  requireValue(raw.length===11840*4 && hash(raw)===o.input,'input binding');
  for(let i=0;i<11840;i++){
    const v=raw.readInt32LE(4*i);
    requireValue(v>=0 && v<=(i<11520?1536:3072),'integer bound');
  }
  return {raw,run,rank,z:o.z,backend:o.backend,input:o.input};
}
export function score(raw){
  const result=Buffer.alloc(14400);
  for(let i=0;i<360;i++)for(let j=0;j<10;j++){
    let s=0;
    for(let k=0;k<32;k++)s+=raw.readInt32LE(4*(i*32+k))*raw.readInt32LE(4*(11520+j*32+k));
    result.writeInt32LE(s,4*(10*i+j));
  }
  return result;
}
export function receipt({run,rank,z,backend,input},bytes){
  requireValue(bytes.length===14400,'output size');
  return encode({run,rank,z,backend,input,output:hash(bytes),data:bytes.toString('base64')});
}
function part(text,ref,run){
  const p=decode(text); identity(p,run,p.rank);
  const raw=Buffer.from(p.data,'base64');
  requireValue(ref.requests[p.rank]===p.input && raw.length===14400 && hash(raw)===p.output,
    'receipt binding');
  return {...p,raw};
}
export function recover(reference,packets,run){
  const ref=decode(reference);
  requireValue(ref.run===run && ref.rows===360 && ref.classes===10 &&
    ref.bias.length===10 && ref.bias.every(x=>Number.isSafeInteger(x)&&x<=0&&x>=-4194304) &&
    ref.labels.length===360 && ref.labels.every(x=>Number.isInteger(x)&&x>=0&&x<=9) &&
    ref.requests.length===5 && ref.requests.every(x=>digest.test(x)) &&
    digest.test(ref.sha) && digest.test(ref.source),'reference');
  requireValue(Array.isArray(packets) && packets.length===3,'three distinct workers required');
  const [a,b,c]=packets.map(v=>part(v,ref,run)).sort((a,b)=>a.z-b.z);
  const x=a.z,y=b.z,z=c.z;
  requireValue(x<y && y<z,'duplicate rank');
  // Coefficient of t in the degree-two polynomial evaluated at x, y, z.
  const denominator=(x-y)*(x-z)*(y-z);
  const scores=Buffer.alloc(14400);
  for(let i=0;i<3600;i++){
    const pos=4*i;
    const numerator=-(y+z)*(y-z)*a.raw.readInt32LE(pos)
                   +(x+z)*(x-z)*b.raw.readInt32LE(pos)
                   -(x+y)*(x-y)*c.raw.readInt32LE(pos);
    requireValue(numerator%denominator===0,'non-integral result');
    scores.writeInt32LE(numerator/denominator+ref.bias[i%10],pos);
  }
  requireValue(hash(scores)===ref.sha,'different reconstructed scores');
  let correct=0;
  for(let i=0;i<360;i++){
    let best=0;
    for(let j=1;j<10;j++)if(scores.readInt32LE(i*40+4*j)>scores.readInt32LE(i*40+4*best))best=j;
    if(best===ref.labels[i])correct++;
  }
  requireValue(correct===ref.correct,'classifier mismatch');
  return {ranks:[a.rank,b.rank,c.rank],scoreSha256:hash(scores),correct,examples:360,
          scores:3600,dispatchAuthorized:false,productionQualified:false};
}
