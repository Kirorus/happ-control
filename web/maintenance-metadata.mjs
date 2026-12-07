// Public, read-only metadata. Fixed GitHub API origins; no asset download or execution.
const CLI_ENDPOINT='https://api.github.com/repos/GenkaOk/happ-cli/releases/latest';
const LIMIT=1024*1024;
async function latest(fetcher,url){
 const response=await fetcher(url,{method:'GET',redirect:'error',credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(10000),headers:{accept:'application/vnd.github+json'}});
 if(response.status!==200||response.redirected||(response.url&&response.url!==url)){await response.body?.cancel();throw Error('Release metadata unavailable');}
 const reader=response.body?.getReader();if(!reader)throw Error('Release metadata unavailable');
 let total=0,done=false;const chunks=[];
 try{
  for(;;){const entry=await reader.read();if(entry.done){done=true;break;}total+=entry.value.byteLength;if(total>LIMIT)throw Error('Metadata limit exceeded');chunks.push(entry.value);}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
 }finally{if(!done)await reader.cancel().catch(()=>{});reader.releaseLock();}
}
function cached(fetcher,url,now,ttl){
 let value,pending,expires=0;
 return async()=>{
  if(value!==undefined&&now()<expires)return structuredClone(value);
  if(!pending)pending=latest(fetcher,url).then(raw=>({raw,unavailable:false}),()=>({raw:null,unavailable:true})).then(result=>{value=result;expires=now()+ttl;return result;}).finally(()=>{pending=null;});
  return structuredClone(await pending);
 };
}
export function createMetadataProvider({controlRepository,observe,fetcher=globalThis.fetch,now=Date.now,ttlMs=300000}={}){
 if(typeof observe!=='function'||typeof fetcher!=='function'||typeof now!=='function'||!Number.isSafeInteger(ttlMs)||ttlMs<1000)throw Error('Invalid metadata provider');
 if(controlRepository!==undefined&&(typeof controlRepository!=='string'||! /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$/.test(controlRepository)))throw Error('Invalid GitHub repository');
 const cli=cached(fetcher,CLI_ENDPOINT,now,ttlMs);
 const control=controlRepository===undefined?async()=>({raw:null,unavailable:false}):cached(fetcher,`https://api.github.com/repos/${controlRepository}/releases/latest`,now,ttlMs);
 return async()=>{
  const local=await observe();const [a,b]=await Promise.all([control(),cli()]);
  return {control:local?.control,cli:local?.cli,arch:local?.arch,controlRelease:a.raw,cliRelease:b.raw,controlUnavailable:a.unavailable,cliUnavailable:b.unavailable};
 };
}
