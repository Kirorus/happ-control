import {createConnection} from 'node:net';
import {latencyKey,latencyRoute} from './latency-presentation.mjs';

// Fixed, typed broker operation. The web process never receives profile data.
export function streamLatency(onFrame,authorize=()=>true,socketPath){
 if(typeof socketPath!=='string'||!socketPath.startsWith('/'))throw Error('Explicit broker socket required');
 return new Promise((resolve,reject)=>{
  const sock=createConnection({path:socketPath});let buffer='',size=0,done=false;
  const finish=err=>{if(done)return;done=true;clearTimeout(timer);sock.destroy();err?reject(Error('Latency worker unavailable')):resolve();};
  const timer=setTimeout(()=>finish(true),240000);
  sock.on('connect',()=>{try{if(authorize()!==true)return finish(true);sock.end('{"op":"url-test-stream"}\n');}catch{finish(true);}});
  sock.on('error',()=>finish(true));sock.setEncoding('utf8');
  sock.on('data',chunk=>{try{size+=chunk.length;if(size>256*1024)throw Error();buffer+=chunk;let i;while((i=buffer.indexOf('\n'))>=0){const line=buffer.slice(0,i);buffer=buffer.slice(i+1);if(!line.length||line.length>2048)throw Error();onFrame(JSON.parse(line));}if(buffer.length>2048)throw Error();}catch{finish(true);}});
  sock.on('end',()=>finish(buffer.length!==0));sock.on('close',()=>finish(true));
 });
}
const valid=o=>latencyKey(o)&&/^[a-f0-9]{64}$/.test(o.catalogRevision)&&o.serverIds.length>=1&&o.serverIds.length<=128&&o.serverIds.every((id,i)=>id===`node-${i+1}`);
const exact=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));
const statusSet=new Set(['measured','no-reply','unavailable']);
const final=r=>r&&(r.status!=='no-reply'||r.attempt===2);
export function checkedLatencyFrame(frame,o,rows,complete){
 if(complete||frame?.ok!==true||frame.catalogRevision!==o.catalogRevision)throw Error('Invalid frame');
 if(frame.kind==='latency-complete'&&exact(frame,['ok','kind','catalogRevision'])){
  if(rows.size!==o.serverIds.length||[...rows.values()].some(r=>!final(r)))throw Error('Incomplete measurement');return null;
 }
 if(frame.kind!=='latency-row'||!exact(frame,['ok','kind','catalogRevision','row']))throw Error('Invalid frame');
 const r=frame.row,before=rows.get(r?.id);
 if(!exact(r,['id','status','ms','at','attempt'])||!o.serverIds.includes(r.id)||!statusSet.has(r.status)||!Number.isSafeInteger(r.at)||r.at<=0||
    (r.status==='measured'?(!Number.isFinite(r.ms)||r.ms<0||r.ms>7000):r.ms!==null)||
    (r.status==='unavailable'?(before||r.attempt!==0):(r.attempt!==(before?2:1)||(before&&(before.status!=='no-reply'||before.attempt!==1||r.at<before.at)))))throw Error('Invalid latency row');
 return {id:r.id,status:r.status,ms:r.ms,at:r.at,attempt:r.attempt};
}

export function createSubscriptionLatency({observe,stream=streamLatency,now=Date.now,kind='https-observatory-progress'}){
 if(!['https-observatory-progress','icmp-progress'].includes(kind))throw Error('Unknown latency type');
 let active=null;const history=new Map();
 const lookup=key=>history.get(key);
 const save=(key,job)=>{
  const old=lookup(key),rows=new Map();
  for(const r of job.rows.values()){
   const prior=old?.rows.get(r.id),sample={at:r.at,ms:r.ms,status:r.status,attempt:r.attempt};
   rows.set(r.id,{samples:[...(prior?.samples??[]),sample].slice(-8),lastSuccess:r.status==='measured'?{ms:r.ms,at:r.at}:prior?.lastSuccess??null});
  }
  history.delete(key);history.set(key,{at:now(),rows});while(history.size>16)history.delete(history.keys().next().value);
 };
 function project(o,key,job){
  const record=lookup(key),rows=o.serverIds.map(id=>{
   const r=job?.rows.get(id),prior=record?.rows.get(id),samples=prior?.samples??[],last=samples.at(-1);
   const status=job?.status==='failed'?'idle':job?.status==='running'?(r?(final(r)?r.status:'retrying'):'pending'):r?.status??last?.status??'idle';
   return {id,status,ms:r?.ms??(job?null:last?.ms??null),attempt:r?.attempt??(job?0:last?.attempt??0),at:r?.at??(job?null:last?.at??null),lastSuccess:prior?.lastSuccess??null,samples:samples.map(s=>({at:s.at,ms:s.ms,status:s.status,attempt:s.attempt}))};
  });
  return {kind,catalogRevision:o.catalogRevision,connection:latencyRoute(o),status:job?.status??(record?'complete':'idle'),at:job?.at??record?.at??null,done:job?[...job.rows.values()].filter(final).length:record?o.serverIds.length:0,total:o.serverIds.length,rows};
 }
 function invalidate(s){if(active&&(latencyKey(s?.observed)!==active.key||s.revision!==active.revision||s.lastOperation?.status==='pending'))active.invalid=true;}
 return async function serverPing(mode,authorize=()=>true){
  if(!['start','status'].includes(mode)||authorize()!==true)throw Error('Access denied');
  const s=await observe(),o=s?.observed,key=latencyKey(o);invalidate(s);
  if(!valid(o)||s.lastOperation?.status==='pending'||authorize()!==true)throw Error('Catalog unavailable');
  if(active?.pending&&active.invalid){if(mode==='start')throw Error('Previous measurement finishing');return project(o,key,null);}
  if(active?.key===key&&!active.invalid&&active.pending)return project(o,key,active);
  if(mode==='status')return project(o,key,active?.key===key&&!active.invalid?active:null);
  if(active?.key===key&&!active.invalid&&active.status==='complete'&&now()-active.at<10000)return project(o,key,active);
  const job={key,revision:s.revision,at:now(),status:'running',rows:new Map(),pending:true,invalid:false};active=job;
  let complete=false;
  void (async()=>{try{
   await stream(frame=>{const r=checkedLatencyFrame(frame,o,job.rows,complete);if(r)job.rows.set(r.id,r);else complete=true;},authorize);
   const fresh=await observe();invalidate(fresh);
   if(!complete||job.invalid)throw Error('Measurement invalidated');
   save(key,job);job.status='complete';
  }catch{job.status='failed';job.rows.clear();}finally{job.pending=false;job.at=now();}})();
  return project(o,key,job);
 };
}
