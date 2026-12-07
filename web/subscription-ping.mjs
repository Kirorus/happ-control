// HTTPS URL-test projection. The web process only receives timing rows, never
// subscription links, credentials, endpoints or proxy settings.
export function checkedUrlTest(value,expected){
 if(value?.kind!=='https-204'||value.catalogRevision!==expected?.catalogRevision||!/^[a-f0-9]{64}$/.test(value.catalogRevision)||!Number.isSafeInteger(value.at)||!Array.isArray(value.rows)||value.rows.length!==expected.serverIds.length)throw Error('Invalid URL-test result');
 const rows=value.rows.map((r,i)=>{
  if(r?.id!==expected.serverIds[i]||!['measured','no-reply','unavailable'].includes(r.status)||(r.status==='measured'?(!Number.isFinite(r.ms)||r.ms<0||r.ms>4000):r.ms!==null))throw Error('Invalid URL-test row');
  return {id:r.id,status:r.status,ms:r.ms};
 });
 return {kind:'https-204',catalogRevision:value.catalogRevision,at:value.at,rows};
}
const identity=o=>o&&JSON.stringify([o.catalogRevision,o.running,o.connectionProfile,o.connectedNode,o.connectedLabel,o.serverIds]);
export function createSubscriptionPing({observe,request,now=Date.now}){
 let pending=null,previous=null;
 return async function serverPing(){
  const snapshot=await observe(),o=snapshot?.observed,key=identity(o);
  if(!o||snapshot.lastOperation?.status==='pending'||!o.catalogRevision||!o.serverIds.length)throw Error('Catalog unavailable');
  if(pending){if(pending.key!==key)throw Error('Another catalog is being checked');return pending.promise;}
  if(previous?.key===key&&now()-previous.result.at<10000)return previous.result;
  const promise=(async()=>{
   const result=checkedUrlTest(await request({op:'url-test'}),o);
   const fresh=await observe();if(identity(fresh?.observed)!==key||fresh.lastOperation?.status==='pending')throw Error('Connection or catalog changed');
   previous={key,result};return result;
  })();
  pending={key,promise};
  try{return await promise;}finally{pending=null;}
 };
}
