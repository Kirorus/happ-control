import {createConnection} from 'node:net';
import {projectServerRows} from './server-management.mjs';
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const caps=Object.freeze(['autostart','power','select','health-check','config-propose','config-apply','subscription-refresh','subscription-select']);
function membershipFields(obj,fields){
 return obj!==null&&typeof obj==='object'&&Object.getPrototypeOf(obj)===Object.prototype&&
  Reflect.ownKeys(obj).length===fields.length&&fields.every(k=>Object.hasOwn(obj,k));
}
function membershipUrl(url){
 if(typeof url!=='string'||url.length>4096||/[^A-Za-z0-9._~!$&'()*+,;=:@/?%-]/.test(url)||/%(?![0-9a-fA-F]{2})/.test(url))return false;
 const m=/^https:\/\/([^/?]+)(\/[^?]*)/.exec(url);if(!m||m[1].length>253||m[2].startsWith('//')||m[2].split('/').some(p=>p==='.'||p==='..'))return false;
 const labels=m[1].split('.'),tld=labels.at(-1);
 if(labels.length<2||!labels.every(s=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))||!/^[a-z]{2,63}$/.test(tld)||['localhost','local','internal','lan','home','onion','test'].includes(tld))return false;
 return !Array.from(url.matchAll(/%([a-f0-9]{2})/ig),m=>parseInt(m[1],16)).some(b=>b<=32||[127,35,37,46,47,63,64,92].includes(b));
}
function membershipValue(action,before){
 const add=action.type==='subscription-add',v=action.value;
 if(!membershipFields(action,['type','value'])||!membershipFields(v,add?['ticket','title','url']:['ticket','number'])||typeof v.ticket!=='string'||v.ticket.length!==64||/[^a-f0-9]/.test(v.ticket))throw Error('Operation rejected');
 if(v.ticket!==before.catalogRevision)throw Error('Stale revision');
 if(add){
  const s=v.title;
  if(typeof s!=='string'||s.length>80||s!==s.trim()||!/[\p{L}\p{N}]/u.test(s)||/[^\p{L}\p{N}\p{M}\p{So}\p{Zs}.,!&'()+_–—·-]/u.test(s)||/(?:\bwww\.|\b[a-f0-9]{20,}\b|[A-Za-z0-9_-]{24,}|secret|password|token)/i.test(s)||!membershipUrl(v.url))throw Error('Operation rejected');
  return {ticket:v.ticket,title:s,url:v.url};
 }
 if(!Number.isSafeInteger(v.number)||v.number<1||v.number>2000||[before.selectedProfile,before.connectionProfile].includes(v.number))throw Error('Operation rejected');
 return {ticket:v.ticket,number:v.number};
}
const membershipOps=['subscription-add','subscription-remove'];
const membershipCaps=o=>o?.membershipAvailable===true&&typeof o.catalogRevision==='string'&&o.catalogRevision.length===64&&/^[a-f0-9]{64}$/.test(o.catalogRevision)&&
 (o.running?Number.isSafeInteger(o.connectionProfile)&&o.connectionProfile>=1&&typeof o.connectedNode==='string':o.connectionProfile===null&&o.connectedNode===null&&o.connectedLabel===null&&!o.connectionPending)?[...caps,...membershipOps]:[...caps];
const membershipExpected=({membershipAvailable,profileNavigation,...raw})=>raw;
function profileValue(v,o,switching){
 if(!o?.profileNavigation||!membershipFields(v,switching?['number','ticket','id']:['number','ticket'])||
    !Number.isSafeInteger(v.number)||v.number<1||v.number>2000||typeof v.ticket!=='string'||v.ticket!==o.catalogRevision||
    (switching&&(typeof v.id!=='string'||!/^node-[1-9][0-9]{0,3}$/.test(v.id))))throw Error('Operation rejected');
 return {...v};
}
const issues=new Set(['external','network-pending','policy-busy','recovery','launch-failed']);
const locked=o=>o?.connectionIssue==='external'||o?.connectionIssue==='recovery';
function availableCaps(o){
 if(!o||locked(o))return [];
 if(!o.connectionMode)return membershipCaps(o);
 if(o.retryPending)return ['power'];
 const cross=o.profileNavigation&&o.selectedProfile>0?['profile-switch']:[];
 if(o.pendingApply===true)return [...cross,'power',...(o.autostart?['autostart']:[]),...(o.running?['subscription-refresh']:[])];
 const out=['health-check',...cross];
 if(o.selected!==null||o.running)out.push('power');
 if(o.selected!==null||o.autostart)out.push('autostart');
 if(o.serverIds.length)out.push('select');
 if(o.connectionMode==='tun')out.push('config-propose','config-apply');
 if(o.running&&o.pendingApply===false&&o.selectedProfile>0)out.push('subscription-refresh');
 if(!o.running){
  const membership=membershipCaps(o).includes('subscription-add');
  if(membership)out.push('subscription-add');
  if(o.selectedProfile>0){
   if(membership)out.push('subscription-remove');
   out.push('subscription-refresh');
   if(!o.autostart)out.push('subscription-select');
  }
 }
 return out;
}
const validRules=v=>Array.isArray(v)&&v.length<=1024&&new Set(v).size===v.length&&v.every(x=>typeof x==='string'&&x.length>0&&x.length<=253&&!/[\s\x00-\x1f]/.test(x));
function project(reply){
 if(reply?.ok!==undefined&&reply.ok!==true)throw Error('Broker rejected');
 const o=reply?.observed;
 if(!o||typeof o.running!=='boolean'||typeof o.autostart!=='boolean'||typeof o.healthCheck!=='boolean'||!Array.isArray(o.serverIds)||o.serverIds.length>4096||!o.serverIds.every(x=>typeof x==='string'&&/^node-[1-9]\d{0,3}$/.test(x))||new Set(o.serverIds).size!==o.serverIds.length||!(o.selected===null||o.serverIds.includes(o.selected))||!validRules(o.exclusions))throw Error('Invalid broker observation');
 const result={running:o.running,autostart:o.autostart,healthCheck:o.healthCheck,selected:o.selected,serverIds:[...o.serverIds],exclusions:[...o.exclusions]};
 if(o.serverLabels!==undefined){if(!Array.isArray(o.serverLabels)||o.serverLabels.length!==o.serverIds.length||!o.serverLabels.every(x=>typeof x==='string'&&x.length>0&&x.length<=240&&!/[\x00-\x1f]/.test(x)))throw Error('Invalid labels');result.serverLabels=[...o.serverLabels];}
 if(o.catalogRevision!==undefined){if(typeof o.catalogRevision!=='string'||!/^[a-f0-9]{64}$/.test(o.catalogRevision))throw Error('Invalid catalog revision');result.catalogRevision=o.catalogRevision;}
 if(!Number.isSafeInteger(o.selectedProfile)||o.selectedProfile<0||o.selectedProfile>2000||(o.selectedProfile===0&&(!['tun','proxy'].includes(o.connectionMode)||o.running||o.selected!==null||o.serverIds.length!==0))||typeof o.connectionPending!=='boolean'||!(o.connectionProfile===null||Number.isSafeInteger(o.connectionProfile)&&o.connectionProfile>=1&&o.connectionProfile<=2000)||!(o.connectedNode===null||typeof o.connectedNode==='string'&&/^node-[1-9]\d{0,3}$/.test(o.connectedNode))||!(o.connectedLabel===null||typeof o.connectedLabel==='string'&&o.connectedLabel.length>0&&o.connectedLabel.length<=120&&!/[\x00-\x1f]/.test(o.connectedLabel)))throw Error('Invalid profile observation');
 if(o.connectionMode!==undefined){if(!['tun','proxy'].includes(o.connectionMode))throw Error('Invalid mode');result.connectionMode=o.connectionMode;}
 Object.assign(result,{selectedProfile:o.selectedProfile,connectionProfile:o.connectionProfile,connectedNode:o.connectedNode,connectedLabel:o.connectedLabel,connectionPending:o.connectionPending});
 if(Object.hasOwn(o,'pendingApply')){if(!o.connectionMode||typeof o.pendingApply!=='boolean'||o.connectionPending||(o.pendingApply&&o.selected===null)||(o.running?(o.connectionProfile!==o.selectedProfile||o.connectedNode===null||o.connectedLabel===null||(!o.pendingApply&&o.connectedNode!==o.selected)):(o.connectionProfile!==null||o.connectedNode!==null||o.connectedLabel!==null)))throw Error('Invalid staged catalog observation');result.pendingApply=o.pendingApply;}
 if(Object.hasOwn(o,'retryPending')){
  if(o.retryPending!==true||!o.connectionMode||typeof o.pendingApply!=='boolean'||o.running||o.selected===null||reply.membershipAvailable!==false)throw Error('Invalid retry state');
  result.retryPending=true;
 }
 if(Object.hasOwn(o,'connectionIssue')){
  if(!issues.has(o.connectionIssue)||o.running||Object.hasOwn(o,'retryPending')||
     (locked(o)&&reply.membershipAvailable!==false))throw Error('Invalid connection state');
  result.connectionIssue=o.connectionIssue;
 }
 if(reply.profileNavigation===true&&o.connectionMode&&o.catalogRevision)result.profileNavigation=true;
 if(Object.hasOwn(reply,'membershipAvailable')){
  if(typeof reply.membershipAvailable!=='boolean')throw Error('Invalid broker observation');
  result.membershipAvailable=reply.membershipAvailable;
 }
 return result;
}
export function brokerRequest(request,authorize=()=>true,socketPath){if(typeof socketPath!=='string'||!socketPath.startsWith('/'))throw Error('Explicit broker socket required');
 return new Promise((resolve,reject)=>{
 const sock=createConnection({path:socketPath});let text='',done=false;
 const finish=(err,value)=>{if(done)return;done=true;sock.destroy();err?reject(err):resolve(value);};
 const deadline=setTimeout(()=>finish(Error('Broker timeout')),175000);sock.once('close',()=>clearTimeout(deadline));sock.on('error',()=>finish(Error('Broker unavailable')));
 sock.once('connect',()=>{try{if(authorize()!==true)throw Error();sock.end(JSON.stringify(request)+'\n');}catch{finish(Error('Operation rejected'));}});
 sock.setEncoding('utf8');sock.on('data',chunk=>{text+=chunk;if(text.length>512*1024)finish(Error('Broker response too large'));});
 sock.on('end',()=>{try{const result=JSON.parse(text);if(result.ok!==true)throw Error('Broker rejected');finish(null,result);}catch{finish(Error('Broker unavailable or rejected'));}});
});}
export function createLiveOwnerController(request=brokerRequest){
 let state={schema:1,revision:0,observed:null,lastKnownGood:null,proposal:null,lastOperation:null},tail=Promise.resolve();
 let flight=null,generation=0,offline=false;
 const invalidateReads=()=>{flight=null;generation++;};
 const readOnly=()=>locked(state.observed)||(!state.observed&&state.revision>0&&state.lastOperation?.status!=='pending');
 function snapshot(){
  const copy=structuredClone(state),o=copy.observed;
  copy.readOnly=readOnly();
  copy.capabilities=availableCaps(o);
  if(!o)return copy;
  delete o.membershipAvailable;
  const inventory={servers:o.serverIds.map((id,i)=>{
   const label=o.serverLabels?.[i]??id;
   const m=/^(.*) · ([a-z0-9-]{1,40})$/.exec(label),name=m?.[1]??label;
   return {id,selector:i+1,name:name.trim()&&name.length<=120&&!/[<>]|:\/\/|[\p{Cf}\p{Cc}]/u.test(name)?name:id,protocol:m?m[2]:'unknown',supported:!!m};
  })};
  copy.serverRows=projectServerRows(inventory).map(r=>({...r,supported:null,latency:r.protocol==='unknown'?{kind:null,ms:null,at:null,status:'unknown',endToEndVerified:false}:r.latency}));
  return copy;
 }
 const queue=fn=>{const result=tail.then(fn);tail=result.catch(()=>{});return result;};
 async function read(){
  offline=false;
  try{return project(await request({op:'read'}));}
  catch(e){offline=e?.code==='ENOENT';return null;}
 }
 function update(o){if(!same(o,state.observed))state={...state,observed:o,proposal:null,revision:state.revision+1};}
 // Share only the in-flight broker sample. Keep each caller's projection private.
 function refresh(scope){
  if(state.lastOperation?.status==='pending')return Promise.resolve(snapshot());
  if(flight&&flight.scope===scope)return flight.result.then(s=>structuredClone(s));
  const result=queue(async()=>{
   try{
    if(state.lastOperation?.status!=='pending')update(await read());
    return snapshot();
   }finally{if(flight?.result===result)flight=null;}
  });
  flight={scope,result};return result;
 }
 async function previewProfile(action,rev,authorize){
  const before=state.observed;
  if(!membershipFields(action,['type','value'])||action.type!=='profile-preview'||rev!==state.revision||state.lastOperation?.status==='pending')throw Error('Stale revision');
  const value=profileValue(action.value,before,false);
  const allowed=()=>authorize()===true&&state.revision===rev&&state.observed===before;
  const {preview:p}=await request({op:'profile-preview',value},allowed);
  if(!allowed()||p?.ticket!==value.ticket||p.number!==value.number||!Array.isArray(p.serverIds)||p.serverIds.length>4096||
     !Array.isArray(p.serverLabels)||p.serverLabels.length!==p.serverIds.length||!p.serverIds.every((id,i)=>id===`node-${i+1}`)||
     !p.serverLabels.every(l=>typeof l==='string'&&l.length>0&&l.length<=240&&!/[\p{Cc}\p{Cf}<>]|:\/\//u.test(l)))throw Error('Bad profile');
  return {...value,serverIds:p.serverIds,serverLabels:p.serverLabels};
 }
 function execute(action,rev,authorize=()=>true){
  // Split the queue at submission, not when a deferred writer finally runs.
  invalidateReads();
  return queue(async()=>{
  if(rev!==state.revision)throw Error('Stale revision');
  if(!action||Object.keys(action).length!==2||!availableCaps(state.observed).includes(action.type)||!state.observed||state.lastOperation?.status==='pending')throw Error('Operation rejected');
  const before=await read();if(!same(before,state.observed)){update(before);throw Error('Observation changed; reload revision');}
  if(authorize()!==true)throw Error('Operation rejected');
  if(before.retryPending&&(action.type!=='power'||action.value!==false))throw Error('Cancel retry first');
  const type=action.type,revision=state.revision+1;
  if(type==='profile-switch'){
   const value=profileValue(action.value,before,true);
   if(!before.pendingApply&&value.number===before.selectedProfile&&value.id===before.selected)throw Error('Already selected');
   const op={type,revision,desired:`${value.number} · ${value.id}`};
   state={...state,revision,observed:null,proposal:null,lastOperation:{...op,status:'pending'}};
   void (async()=>{
    let result=null,rolledBack=false;
    try{
     const reply=await request({op:type,value,expected:membershipExpected(before)},authorize);
     result=project(reply);rolledBack=reply.rolledBack===true;
    }catch{}
    const stable=result&&result.autostart===before.autostart&&result.running===before.running&&result.pendingApply===false&&
     result.connectionMode===before.connectionMode&&result.catalogRevision!==before.catalogRevision&&result.healthCheck===before.healthCheck&&
     same(result.exclusions,before.exclusions)&&!locked(result)&&!result.retryPending;
    const matches=(profile,id)=>stable&&result.selectedProfile===profile&&result.selected===id&&
     (!before.running||result.connectionProfile===profile&&result.connectedNode===id);
    const success=!rolledBack&&matches(value.number,value.id);
    state={...state,observed:result,lastOperation:{...op,status:success?'succeeded':result?'failed':'unknown',
     ...(rolledBack&&matches(before.selectedProfile,before.selected)?{rolledBack:true}:{})}};
   })();
   return snapshot();
  }
  if(membershipOps.includes(type)){
   const value=membershipValue(action,before),desired=type==='subscription-add'?'add':String(value.number);
   state={...state,revision,proposal:null,lastOperation:{revision,type,desired,status:'pending'}};
   let confirmed=null;
   try{
    const reply=await request({op:type,value,expected:membershipExpected(before)},authorize),result=project(reply),ticket=reply.membershipTicket;
    const shift=n=>value.number!==undefined&&n!==null&&n>value.number?n-1:n;
    if(reply.ok===true&&typeof ticket==='string'&&ticket.length===64&&!/[^a-f0-9]/.test(ticket)&&ticket!==before.catalogRevision&&
       same(result,{...before,catalogRevision:ticket,selectedProfile:before.connectionMode&&type==='subscription-add'&&before.selectedProfile===0?1:shift(before.selectedProfile),connectionProfile:shift(before.connectionProfile)}))confirmed=result;
   }catch{/* Uncertain completion. Only a fresh explicit action may dispatch again. */}
   state={...state,observed:confirmed,lastOperation:{revision,type,desired,status:confirmed?'succeeded':'unknown'}};
   return snapshot();
  }
  if(type==='config-propose'){
   if(!action.value||Object.keys(action.value).length!==1||!validRules(action.value.exclusions))throw Error('Operation rejected');
   const config={exclusions:[...action.value.exclusions]};state={...state,revision,proposal:{revision,config},lastOperation:{revision,type,status:'proposed',desired:config}};return snapshot();
  }
  let value=action.value,desired=value;
  if(type==='select'){value=desired=action.id;if(!before.serverIds.includes(value))throw Error('Operation rejected');}
  else if(type==='config-apply'){if(!state.proposal||action.proposalRevision!==state.proposal.revision)throw Error('Stale revision');desired=structuredClone(state.proposal.config);value=desired.exclusions;}
  else if(['subscription-refresh','subscription-select'].includes(type)){
   if(!value||Object.keys(value).length!==2||!Number.isSafeInteger(value.number)||value.number<1||value.number>2000||typeof value.ticket!=='string'||!/^[a-f0-9]{64}$/.test(value.ticket))throw Error('Operation rejected');
   if(before.connectionMode&&value.ticket!==before.catalogRevision)throw Error('Stale revision');
   desired=String(value.number);
  }else if(typeof value!=='boolean')throw Error('Operation rejected');
  const key={autostart:'autostart',power:'running',select:'selected','health-check':'healthCheck','config-apply':'exclusions'}[type];
  state={...state,revision,observed:['subscription-refresh','subscription-select'].includes(type)?before:null,proposal:null,lastOperation:{revision,type,status:'pending',desired}};
  const complete=async()=>{
   let result=null;try{result=project(await request({op:type,expected:membershipExpected(before),value},authorize));}catch{}
   const comparable=o=>{if(!o)return null;const {connectionProfile,connectedNode,connectedLabel,connectionPending,membershipAvailable,...rest}=o;if(o.connectionMode&&['power','select','health-check','config-apply'].includes(type))delete rest.catalogRevision;if(o.connectionMode&&type==='power')delete rest.pendingApply;return rest;};
   const stagedRefresh=type==='subscription-refresh'&&before.connectionMode&&before.pendingApply!==undefined;
   const stagedPower=type==='power'&&before.connectionMode&&before.pendingApply!==undefined;
   const verifiedStage=!stagedRefresh||(result?.pendingApply===before.running&&['connectionProfile','connectedNode','connectedLabel','connectionPending'].every(k=>result[k]===before[k]));
   const expected={...before,[key]:value};if(before.retryPending)delete expected.retryPending;
   if(type==='power'&&value===true)delete expected.connectionIssue;
   const verifiedPower=!stagedPower||(result?.pendingApply===(value&&!before.running?false:before.pendingApply)&&(!value||result.connectedNode===result.selected||before.running)&&(!value?result.connectedNode===null:true));
   const success=verifiedStage&&verifiedPower&&(['subscription-refresh','subscription-select'].includes(type)?result!==null&&result.running===before.running&&result.catalogRevision!==before.catalogRevision&&(type!=='subscription-select'||result.selectedProfile===value.number):same(comparable(result),comparable(expected))&&(type!=='select'||!result.connectionPending));
   state={...state,observed:result,lastKnownGood:success?{exclusions:result.exclusions}:state.lastKnownGood,lastOperation:{...state.lastOperation,status:!result?'unknown':success?'succeeded':'failed'}};
   return snapshot();
  };
  if(type==='autostart')return complete();
  void complete();return snapshot();
  });
 }
 // Auxiliary writers (mode, routing and updates) do not call execute().
 // Give them a fresh preflight too, never an older in-flight panel read.
 async function prepareWrite(revision,{libraryOnly=false}={}){
  if(readOnly()||state.lastOperation?.status==='pending')return false;
  const s=await refresh(Symbol());
  // A standalone routing library can be populated before the first socket
  // exists. A malformed sample or loss of a known broker is not that case.
  return (!!s.observed||(libraryOnly&&offline&&s.revision===0))&&!s.readOnly&&s.lastOperation?.status!=='pending'&&
   (revision===undefined||s.revision===revision)&&s.revision===state.revision;
 }
 return Object.freeze({snapshot,refresh,execute,previewProfile,invalidateReads,prepareWrite,
  get readGeneration(){return `${generation}:${state.revision}:${state.lastOperation?.status}`;},
  get readOnly(){return readOnly()||state.lastOperation?.status==='pending';}
 });
}
