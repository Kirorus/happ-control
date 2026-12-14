import {modeSettingsContract} from './instance-mode.mjs';
// Transport-independent, authenticated API contract. No listener, OIDC callback,
// shell access or live adapter. The eventual HTTPS transport must limit body
// size, parse JSON, reject duplicate headers and use only canonical exact paths.
import {projectDiagnostics} from './diagnostics-view.mjs';
function response(status,body,extra={}){return {status,headers:{'cache-control':'no-store','content-type':'application/json','x-content-type-options':'nosniff',...extra},body};}
function error(status,message){return response(status,{error:message});}
const validVersion=v=>typeof v==='string'&&/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/.test(v);
const validDigest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function exactBody(b){return b!==null&&typeof b==='object'&&!Array.isArray(b)&&Object.getPrototypeOf(b)===Object.prototype&&Reflect.ownKeys(b).length===2&&Object.hasOwn(b,'revision')&&Object.hasOwn(b,'action')&&Number.isSafeInteger(b.revision)&&b.revision>=0;}
function validFailover(action){
 const exact=(obj,fields)=>obj!==null&&typeof obj==='object'&&Object.getPrototypeOf(obj)===Object.prototype&&
  Reflect.ownKeys(obj).length===fields.length&&fields.every(k=>Object.hasOwn(obj,k));
 if(!exact(action,['type','value']))return false;
 const v=action.value,cmd=v?.command;
 if(typeof cmd!=='string')return false;
 if(cmd==='disable')return exact(v,['command']);
 const fields=['command'];
 // Older callers may omit the page to use the assigned profile.
 if(Object.hasOwn(v,'page')||cmd.startsWith('promote-')){
  if(!Number.isSafeInteger(v.page)||v.page<0||v.page>2000)return false;
  fields.push('page');
 }
 if(cmd==='read')return exact(v,fields);
 if(!validDigest(v.ticket)||!Number.isSafeInteger(v.revision)||v.revision<0)return false;
 fields.push('ticket','revision');
 if(['profile','favorite','promote-profile','promote-favorite'].includes(cmd)){
  if(!Number.isSafeInteger(v.number)||v.number<1||v.number>2000)return false;
  fields.push('number');
  if(cmd==='favorite'||cmd==='promote-favorite'){
   if(typeof v.id!=='string'||!/^node-[1-9]\d{0,3}$/.test(v.id)||Number(v.id.slice(5))>4096)return false;
   fields.push('id');
  }
 }else if(cmd==='strategy'){
  if(!['auto','reserve'].includes(v.strategy))return false;
  fields.push('strategy');
 }else if(!['enable','scan','cancel'].includes(cmd))return false;
 return exact(v,fields);
}
export function createOwnerApi({auth,modeSettings,controller,diagnostics,releaseCheck,releasePrepare,tunnelCheck,subscriptionFixture,serverPing,routingLibrary}){
 if(typeof auth?.authorize!=='function'||typeof auth?.logout!=='function'||typeof controller?.execute!=='function'||typeof controller?.snapshot!=='function')throw Error('Incomplete API dependencies');
 let sample=null,sessionToken;
 function diagnosticSample(){
  const generation=controller.readGeneration??controller.snapshot()?.revision;
  if(!sample||sample.generation!==generation){
   const result=Promise.resolve().then(()=>diagnostics()).finally(()=>{if(sample?.result===result)sample=null;});
   sample={generation,result};
  }
  return sample.result;
 }
 const writable=()=>!(controller.readOnly??controller.snapshot()?.readOnly);
 return async function handle(request){
  const authorization=auth.authorize(request);if(!authorization.ok)return error(authorization.status,'Access denied');
  if(sessionToken!==authorization.csrfToken){
   sessionToken=authorization.csrfToken;sample=null;controller.invalidateReads?.();
  }
  const {method,path,body}=request;
  if(path==='/api/routing-library'||path==='/api/routing-refresh'){
   if(method!==(path==='/api/routing-library'?'GET':'POST'))return error(405,'Method not allowed');
   if(body!==undefined)return error(400,'Body not allowed');
   if(!routingLibrary)return error(404,'Routing library not configured');
   if(!writable()||(method==='POST'&&controller.prepareWrite&&!await controller.prepareWrite(undefined,{libraryOnly:true})))return error(403,'Read-only console');
   try{const authorized=()=>auth.authorize(request).ok===true&&writable();const result=await (path==='/api/routing-library'?routingLibrary.observe(authorized):routingLibrary.refresh(authorized));if(!authorized())return error(401,'Access denied');return response(200,result);}catch(e){return error([400,401,409].includes(e?.status)?e.status:503,'Routing library unavailable');}
  }
  if(path==='/api/subscription-fixture'){
   if(method!=='GET')return error(405,'Method not allowed');
   if(!subscriptionFixture)return error(404,'Subscription fixture not configured');
   try{const result=await subscriptionFixture.observe();if(!auth.authorize(request).ok)return error(401,'Access denied');return response(200,result);}catch{return error(503,'Subscription fixture unavailable');}
  }
  if(path==='/api/server-ping'||path==='/api/server-ping-status'){
   if(method!=='POST')return error(405,'Method not allowed');
   if(body!==undefined)return error(400,'Body not allowed');
   if(typeof serverPing!=='function'||!writable())return error(404,'Server latency not configured');
   try{const r=await serverPing(path==='/api/server-ping'?'start':'status',()=>auth.authorize(request).ok===true&&writable());if(!auth.authorize(request).ok)return error(401,'Access denied');return response(200,r);}catch{return error(503,'Server latency unavailable');}
  }
  if(path==='/api/tunnel-check'){
   if(method!=='POST')return error(405,'Method not allowed');
   if(typeof tunnelCheck!=='function')return error(404,'Tunnel check not configured');
   try{const r=await tunnelCheck();if(!auth.authorize(request).ok)return error(401,'Access denied');return response(200,{kind:r.kind,status:r.status,ms:r.ms,selected:r.selected,at:r.at,...(validDigest(r.ticket)?{ticket:r.ticket}:{})});}catch{return error(503,'Tunnel check unavailable');}
  }
  if(path==='/api/release'){
   if(method!=='GET')return error(405,'Method not allowed');
   if(typeof releaseCheck!=='function')return error(404,'Release check not configured');
   try{const r=await releaseCheck();if(!auth.authorize(request).ok)return error(401,'Access denied');if(!validVersion(r.installed)||!validVersion(r.version)||!['update-available','up-to-date','installed-newer'].includes(r.status))return error(503,'Release check unavailable');return response(200,{installed:r.installed,version:r.version,status:r.status,applied:false});}catch{return error(503,'Release check unavailable');}
  }
  if(path==='/api/health'){
   if(method!=='GET')return error(405,'Method not allowed');
   if(body!==undefined)return error(400,'Body not allowed');
   if(typeof diagnostics!=='function')return error(404,'Diagnostics not configured');
   try{const d=projectDiagnostics(await diagnosticSample());if(!auth.authorize(request).ok)return error(401,'Access denied');
    const endpoint=p=>p?{listener:p.listener,https:p.https}:null;
    return response(200,{sampledAt:d.sampledAt,running:d.happ.running,autostart:d.happ.autostart,mode:d.connectionMode?.applied?.mode??null,desired:d.connectionMode?.desired?.mode??null,routeReady:d.connectionMode?.applied?.mode==='tun'&&d.routes.internet?d.routes.internet.dev==='thapp':null,proxy:d.proxyHealth?{process:d.proxyHealth.process,routingUnchanged:d.proxyHealth.routingUnchanged??null,http:endpoint(d.proxyHealth.http),socks:endpoint(d.proxyHealth.socks)}:null});
   }catch{return error(503,'Health unavailable');}
  }
  if(path==='/api/diagnostics'){
   if(method!=='GET')return error(405,'Method not allowed');
   if(typeof diagnostics!=='function')return error(404,'Diagnostics not configured');
   try{const result=projectDiagnostics(await diagnosticSample());if(!auth.authorize(request).ok)return error(401,'Access denied');return response(200,result);}catch{return error(503,'Diagnostics unavailable');}
  }
  if(path==='/api/control'){
   if(method!=='GET')return error(405,'Method not allowed');
   try{const state=typeof controller.refresh==='function'&&(controller.readGeneration!==undefined||controller.snapshot()?.capabilities)?await controller.refresh():controller.snapshot();if(!auth.authorize(request).ok)return error(401,'Access denied');return response(200,subscriptionFixture&&state?.readOnly!==true?{...state,subscriptionFixtureAvailable:true}:state);}catch{return error(503,'Controller unavailable');}
  }
  if(path==='/api/session'){
   if(method!=='GET')return error(405,'Method not allowed');
   return response(200,{csrfToken:authorization.csrfToken,expiresAt:authorization.expiresAt});
  }
  if(path==='/api/logout'){
   if(method!=='POST')return error(405,'Method not allowed');
   const result=auth.logout(request);
   if(result.ok){sessionToken=undefined;sample=null;controller.invalidateReads?.();}
   return result.ok?response(200,{ok:true},{'set-cookie':result.setCookie}):error(result.status,'Access denied');
  }
  if(path==='/api/action'){
   if(method!=='POST')return error(405,'Method not allowed');
   const snapshot=controller.snapshot();
   if(exactBody(body)&&body.action?.type==='failover'){
    const v=body.action.value,cmd=v?.command;
    if(typeof modeSettings!=='function')return error(404,'Unavailable');
    if(!validFailover(body.action))return error(400,'Invalid policy');
    const allowed=()=>{
     if(auth.authorize(request).ok!==true)return false;
     if(cmd==='disable')return true; // Cancellation never needs a fresh catalog.
     const current=controller.snapshot(),o=current?.observed;
     return current?.revision===body.revision&&!current.readOnly&&!controller.readOnly&&current.lastOperation?.status!=='pending'&&
      o?.profileNavigation===true&&['proxy','tun'].includes(o.connectionMode)&&!['external','recovery'].includes(o.connectionIssue)&&
      (cmd==='read'||(!o.pendingApply&&o.catalogRevision===v.ticket));
    };
    if(!allowed())return error(409,'State changed; reload');
    try{
     const r=await modeSettings({op:'failover',value:v},allowed);
     if(!allowed())return error(409,'State changed; reload');
     if(!r?.ok||typeof r.failover?.enabled!=='boolean'||!Number.isSafeInteger(r.failover.revision))throw Error();
     return response(200,r.failover);
    }catch{return error(409,'Cannot verify recovery policy');}
   }
   if(exactBody(body)&&body.action?.type==='profile-preview'&&typeof controller.previewProfile==='function'){
    const allowed=()=>auth.authorize(request).ok===true;
    try{const data=await controller.previewProfile(body.action,body.revision,allowed);
     return allowed()?response(200,data):error(401,'Access denied');
    }catch{return error(409,'Profile unavailable; reload');}
   }
   if(snapshot?.readOnly===true)return error(403,'Read-only console');
   if(!exactBody(body))return error(400,'Invalid operation');
   if(snapshot?.lastOperation?.status==='pending')return error(409,'State changed; reload');
   if(modeSettingsContract.types.includes(body.action?.type)){
    if(typeof modeSettings!=='function')return error(404,'Mode settings not configured');
    let req;try{req=modeSettingsContract.request(body.action);}catch{return error(400,'Invalid mode settings request');}
    if(snapshot?.revision!==body.revision)return error(409,'State changed; reload');
    if(controller.prepareWrite&&!await controller.prepareWrite(body.revision))return error(409,'State changed; reload');
    const authorized=()=>auth.authorize(request).ok===true&&writable()&&controller.snapshot()?.revision===body.revision;
    if(!authorized())return error(401,'Access denied');
    if(req.op==='mode-select')controller.invalidateReads?.();
    try{const reply=await modeSettings(req,authorized);if(!authorized())return error(401,'Access denied');return response(200,modeSettingsContract.result(reply,req));}
    catch{return error(!authorized()?401:503,!authorized()?'Access denied':'Mode settings rejected or unavailable; reload before retrying');}
    finally{if(req.op==='mode-select')controller.invalidateReads?.();}
   }
   if(['routing-library-put','routing-library-remove','routing-library-draft'].includes(body.action?.type)){
    if(!routingLibrary)return error(404,'Routing library not configured');
    if(snapshot?.revision!==body.revision||(controller.prepareWrite&&!await controller.prepareWrite(body.revision,{libraryOnly:true})))return error(409,'State changed; reload');
    try{const authorized=()=>auth.authorize(request).ok===true&&writable()&&controller.snapshot()?.revision===body.revision;const result=await routingLibrary.edit(body.action,authorized);if(!authorized())return error(401,'Access denied');return response(200,result);}catch(e){return error([400,401,409].includes(e?.status)?e.status:503,'Routing library unavailable');}
   }
   if(['subscription-prepare','subscription-publish','subscription-rollback'].includes(body.action?.type)){
    if(!subscriptionFixture)return error(404,'Subscription fixture not configured');
    const a=body.action;
    if(Object.getPrototypeOf(a)!==Object.prototype)return error(400,'Invalid fixture action');
    const fields=a.type==='subscription-prepare'?(a.operation==='import'?['type','operation']:['type','operation','number']):a.type==='subscription-publish'?['type','selector']:['type'];
    if(Reflect.ownKeys(a).length!==fields.length||!fields.every(k=>Object.hasOwn(a,k)))return error(400,'Invalid fixture action');
    try{const result=await subscriptionFixture.execute(a,body.revision,()=>auth.authorize(request).ok===true);if(!auth.authorize(request).ok)return error(401,'Access denied');return response(200,result);}catch(e){return error([400,401,409].includes(e?.status)?e.status:503,'Subscription fixture operation rejected');}
   }
   if(body.action?.type==='release-prepare'){
    const a=body.action;
    if(Object.getPrototypeOf(a)!==Object.prototype||Reflect.ownKeys(a).length!==2||typeof a.version!=='string'||!/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/.test(a.version))return error(400,'Invalid release preparation');
    if(typeof releasePrepare!=='function')return error(404,'Release preparation not configured');
    if(snapshot?.revision!==body.revision)return error(409,'State changed; reload');
    try{const r=await releasePrepare(a.version);if(!auth.authorize(request).ok)return error(401,'Access denied');if(r.version!==a.version||r.integrityVerified!==true||r.authenticityVerified!==false||r.applied!==false||!validDigest(r.sha256)||!validDigest(r.binarySha256))return error(503,'Release preparation unavailable');return response(200,{version:r.version,sha256:r.sha256,binarySha256:r.binarySha256,integrityVerified:true,authenticityVerified:false,applied:false});}catch{return error(503,'Release preparation unavailable');}
   }
   const caps=snapshot?.capabilities;
   if(Array.isArray(caps)&&!caps.includes(body.action?.type))return error(403,'Operation not available');
   try{
    const state=await controller.execute(body.action,body.revision,()=>auth.authorize(request).ok===true);
    if(!auth.authorize(request).ok)return error(401,'Access denied');
    const result=state.lastOperation?.status;
    return response(result==='failed'||result==='unknown'?422:200,state);
   }catch(e){
    // Do not expose raw downstream exceptions, paths or diagnostics.
    if(e?.message==='Stale revision'||e?.message==='Observation changed; reload revision')return error(409,'State changed; reload');
    return error(400,'Operation rejected');
   }
  }
  return error(404,'Not found');
 };
}
