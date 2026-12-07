// Projection of pre-collected trusted local telemetry; no active network probes.
export function summarizeReachability(samples,{now=Date.now(),maxAgeMs=300000}={}){
 if(!Array.isArray(samples)||samples.length>4096||!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(maxAgeMs)||maxAgeMs<=0)throw Error('Invalid telemetry input');
 const seen=new Set();
 const rows=samples.map(s=>{
  if(!s||typeof s.id!=='string'||!/^[-a-zA-Z0-9_]{1,100}$/.test(s.id)||seen.has(s.id)||s.kind!=='tcp-connect'||!Number.isSafeInteger(s.at)||s.at<0||s.at>now||!(s.ms===null||Number.isFinite(s.ms)&&s.ms>=0&&s.ms<=60000))throw Error('Invalid telemetry sample');
  seen.add(s.id);return {id:s.id,kind:s.kind,ms:s.ms,at:s.at,status:s.ms===null?'unknown':now-s.at>maxAgeMs?'stale':'measured',endToEndVerified:false};
 });
 const order={measured:0,stale:1,unknown:2};
 return rows.sort((a,b)=>order[a.status]-order[b.status]||(a.ms??Infinity)-(b.ms??Infinity)||a.id.localeCompare(b.id));
}
