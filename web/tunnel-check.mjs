// One ordinary HTTPS request through the current host network, not a server scan.
const TARGET='https://www.google.com/generate_204';
const eligible=o=>o?.running===true&&o.route==='thapp'&&typeof o.selected==='string'&&/^node-[1-9]\d{0,3}$/.test(o.selected);
export function createTunnelCheck({observe,fetcher=globalThis.fetch,clock=()=>performance.now(),now=Date.now,generation=()=>undefined}={}){
 if(typeof observe!=='function'||typeof fetcher!=='function')throw Error('Missing tunnel observation');
 let pending=null,last=null,lastObservation=null,lastGeneration;
 async function measure(basis){
  let before;try{before=await observe();}catch{}
  const result=(status,ms=null)=>({kind:'https-204',status,ms,selected:eligible(before)?before.selected:null,at:now()});
  if(!eligible(before))return result('unavailable');
  if(generation()!==basis)return result('unknown');
  if(last&&lastGeneration===basis&&JSON.stringify(before)===lastObservation&&now()-last.at<15000)return {...last};
  try{
   const start=clock();const response=await fetcher(TARGET,{method:'GET',redirect:'error',credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(5000)});
   const ms=Math.round(clock()-start);await response.body?.cancel();const after=await observe();
   if(generation()!==basis||!eligible(after)||JSON.stringify(before)!==JSON.stringify(after))return result('unknown');
   last=response.status===204&&Number.isSafeInteger(ms)&&ms>=0?result('measured',ms):result('unknown');
   lastObservation=JSON.stringify(before);lastGeneration=basis;return {...last};
  }catch{return result('unknown');}
 }
 return ()=>{
  const basis=generation();
  if(!pending||pending.basis!==basis){
   const result=measure(basis).finally(()=>{if(pending?.result===result)pending=null;});
   pending={basis,result};
  }
  return pending.result;
 };
}
