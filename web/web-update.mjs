// Owner selection only. No installer, process execution, network, or service manager.
import {constants,closeSync,fsyncSync,fstatSync,linkSync,lstatSync,openSync,readSync,realpathSync,unlinkSync,writeFileSync} from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import {dirname,isAbsolute,join,resolve} from 'node:path';
const MAX=32*1024, MAX_RELEASES=32;
const VERSION=/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})(?![\s\S])/;
const DIGEST=/^[a-f0-9]{64}$/;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const exact=(v,keys)=>v!==null&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype&&Reflect.ownKeys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const digest=v=>typeof v==='string'&&DIGEST.test(v)&&v.length===64;
const id=v=>typeof v==='string'&&VERSION.test(v)&&!v.includes('\n');
const release=v=>exact(v,['id','sha256'])&&id(v.id)&&digest(v.sha256);
const same=(a,b)=>!!a&&!!b&&a.id===b.id&&a.sha256===b.sha256;
const operation=v=>v==='activate'||v==='rollback';
const uuid=v=>typeof v==='string'&&v.length===36&&UUID.test(v);
const invalid=()=>{throw Error('Invalid web update record');};
const conflict=()=>{throw Object.assign(Error('Selection changed or pending'),{status:409});};
const denied=()=>{throw Object.assign(Error('Access denied'),{status:401});};
const matches=(a,b)=>a.requestId===b.requestId&&a.operation===b.operation&&same(a.from,b.from)&&same(a.to,b.to);
function validResult(v){return exact(v,['requestId','operation','from','to','outcome'])&&uuid(v.requestId)&&operation(v.operation)&&release(v.from)&&release(v.to)&&!same(v.from,v.to)&&['applied','rejected','failed','unknown'].includes(v.outcome);}
function validRequest(v){return exact(v,['schema','requestId','operation','from','to','catalogRevision','createdAt'])&&v.schema===1&&uuid(v.requestId)&&operation(v.operation)&&release(v.from)&&release(v.to)&&!same(v.from,v.to)&&digest(v.catalogRevision)&&Number.isSafeInteger(v.createdAt)&&v.createdAt>0;}
export function validateWebCatalog(c){
 if(!exact(c,['schema','active','rollback','releases','lastResult'])||c.schema!==1||!release(c.active)||!(c.rollback===null||release(c.rollback))||!Array.isArray(c.releases)||!c.releases.length||c.releases.length>MAX_RELEASES||!Array.from(c.releases).every(release)||new Set(c.releases.map(r=>r.id)).size!==c.releases.length||new Set(c.releases.map(r=>r.sha256)).size!==c.releases.length)invalid();
 if(!c.releases.some(r=>same(r,c.active))||(c.rollback!==null&&(same(c.active,c.rollback)||!c.releases.some(r=>same(r,c.rollback)))))invalid();
 if(c.lastResult!==null&&(!validResult(c.lastResult)||(c.lastResult.outcome==='applied'&&(!same(c.active,c.lastResult.to)||!same(c.rollback,c.lastResult.from)))))invalid();
 return c;
}
function checkPath(path){if(typeof path!=='string'||!isAbsolute(path)||resolve(path)!==path||path==='/')invalid();}
// Every administrator path ancestor must be a real root-controlled directory.
// A root-owned file within a web-writable parent would not be a trust anchor.
function checkCatalogDirectory(path){
 checkPath(path);
 for(let p=path;;p=dirname(p)){
  const s=lstatSync(p);if(!s.isDirectory()||s.uid!==0||(s.mode&0o022))invalid();if(p==='/')break;
 }
}
function checkRuntime(path){checkPath(path);const s=lstatSync(path);if(realpathSync(path)!==path||!s.isDirectory()||s.uid!==process.getuid()||(s.mode&0o077))invalid();}
function record(path,{uid,privateFile=false,missing=false}={}){
 let fd;try{fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);}catch(e){if(missing&&e.code==='ENOENT')return null;throw e;}
 try{
  const s=fstatSync(fd);if(!s.isFile()||s.uid!==uid||s.nlink!==1||s.mode&(privateFile?0o077:0o022)||s.size<2||s.size>MAX)invalid();
  const data=Buffer.alloc(s.size+1);let n=0;while(n<data.length){const got=readSync(fd,data,n,data.length-n,null);if(!got)break;n+=got;}
  const t=fstatSync(fd);if(n!==s.size||t.size!==s.size||t.mtimeMs!==s.mtimeMs||t.ctimeMs!==s.ctimeMs)invalid();
  const bytes=data.subarray(0,n),value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));return {value,revision:createHash('sha256').update(bytes).digest('hex')};
 }finally{closeSync(fd);}
}
export function readAdministratorRecord(directory,name){
 if(!['catalog.json','instance.json','compatible.json','automatic.json','update-result.json'].includes(name))invalid();
 checkCatalogDirectory(directory);return record(join(directory,name),{uid:0});
}
export function readAdministratorCatalog(directory){
 return readAdministratorRecord(directory,'catalog.json');
}
export function automaticMaintenance(directory){
 try{const {value}=readAdministratorRecord(directory,'automatic.json');return exact(value,['schema','enabled'])&&value.schema===1&&value.enabled===true;}catch{return false;}
}
const cliEntry=v=>exact(v,['version','archiveSha256','binarySha256'])&&id(v.version)&&digest(v.archiveSha256)&&digest(v.binarySha256);
const cliSame=(a,b)=>!!a&&!!b&&a.version===b.version&&a.archiveSha256===b.archiveSha256&&a.binarySha256===b.binarySha256;
const newer=(a,b)=>{const x=a.slice(1).split('.').map(Number),y=b.slice(1).split('.').map(Number);for(let i=0;i<3;i++)if(x[i]!==y[i])return x[i]>y[i];return false;};
const cliTransition=r=>r&&uuid(r.requestId)&&cliEntry(r.from)&&cliEntry(r.to)&&newer(r.to.version,r.from.version);
const cliRequest=r=>exact(r,['schema','requestId','from','to','catalogRevision','createdAt'])&&r.schema===1&&cliTransition(r)&&digest(r.catalogRevision)&&Number.isSafeInteger(r.createdAt)&&r.createdAt>0;
const cliResult=r=>exact(r,['requestId','from','to','outcome'])&&cliTransition(r)&&['applied','failed','rejected','unknown'].includes(r.outcome);
export function createCliUpdateSelection({runtimeRoot,catalogDirectory,webCatalogDirectory}={}){
 checkPath(runtimeRoot);checkPath(catalogDirectory);checkPath(webCatalogDirectory);
 const path=join(runtimeRoot,'cli-update-request.json');
 function observe(){
  checkCatalogDirectory(catalogDirectory);checkRuntime(runtimeRoot);
  const {value:c,revision}=readAdministratorCatalog(catalogDirectory);
  if(!exact(c,['schema','selected','previous','releases'])||c.schema!==1||!Array.isArray(c.releases)||c.releases.length>MAX_RELEASES||!c.releases.every(cliEntry)||new Set(c.releases.map(r=>r.version)).size!==c.releases.length||new Set(c.releases.map(r=>r.archiveSha256)).size!==c.releases.length)invalid();
  for(const r of [c.selected,c.previous])if(r!==null&&(!cliEntry(r)||!c.releases.some(x=>cliSame(r,x))))invalid();
  if(c.previous!==null&&(c.selected===null||cliSame(c.selected,c.previous)))invalid();
  const policy=record(join(catalogDirectory,'compatible.json'),{uid:0,missing:true})?.value??{schema:1,releases:[]};
  if(!exact(policy,['schema','releases'])||policy.schema!==1||!Array.isArray(policy.releases)||policy.releases.length>MAX_RELEASES||!policy.releases.every(cliEntry)||new Set(policy.releases.map(r=>r.version)).size!==policy.releases.length)invalid();
  const approved=r=>r.version==='v0.4.1'&&r.binarySha256==='1dc79134576c66e0c566086c502d760bacdba801ef2ce6bb18da021c16e57bd4'||policy.releases.some(p=>cliSame(p,r));
  const pending=record(path,{uid:process.getuid(),privateFile:true,missing:true})?.value??null;
  if(pending!==null&&!cliRequest(pending))invalid();
  const lastResult=record(join(catalogDirectory,'update-result.json'),{uid:0,missing:true})?.value??null;
  if(lastResult!==null&&!cliResult(lastResult))invalid();
  const automatic=automaticMaintenance(webCatalogDirectory);
  const available=c.selected&&approved(c.selected)?c.releases.filter(r=>newer(r.version,c.selected.version)&&approved(r)).sort((a,b)=>newer(a.version,b.version)?-1:1):[];
  return {automatic,catalogRevision:revision,selected:c.selected,available,pending,lastResult};
 }
 function select(action,allowed){
  if(!exact(action,['type','catalogRevision','target'])||action.type!=='cli-update-select'||!digest(action.catalogRevision)||!cliEntry(action.target))throw Object.assign(Error('Invalid selection'),{status:400});
  const s=observe();const target=s.available.find(r=>cliSame(r,action.target));
  if(!s.automatic||!s.selected||s.pending!==null||s.lastResult?.outcome==='unknown'||s.catalogRevision!==action.catalogRevision||!target)conflict();
  const receipt={schema:1,requestId:randomUUID(),from:s.selected,to:target,catalogRevision:s.catalogRevision,createdAt:Date.now()};
  const temp=join(runtimeRoot,`.cli-update-${receipt.requestId}.tmp`);let fd,created=false;
  try{
   if(!allowed())denied();fd=openSync(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);created=true;
   writeFileSync(fd,JSON.stringify(receipt)+'\n');fsyncSync(fd);closeSync(fd);fd=undefined;
   const fresh=observe();if(!fresh.automatic||fresh.catalogRevision!==s.catalogRevision||fresh.pending!==null||!fresh.available.some(r=>cliSame(r,target)))conflict();
   if(!allowed())denied();try{linkSync(temp,path);}catch(e){if(e.code==='EEXIST')conflict();throw e;}
   unlinkSync(temp);created=false;
   const dir=openSync(runtimeRoot,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);try{fsyncSync(dir);}finally{closeSync(dir);}
   const readback=record(path,{uid:process.getuid(),privateFile:true});if(JSON.stringify(readback?.value)!==JSON.stringify(receipt))invalid();
   return {request:receipt};
  }finally{if(fd!==undefined)closeSync(fd);if(created)unlinkSync(temp);}
 }
 return Object.freeze({observe,select});
}
export function createWebUpdateSelection({runtimeRoot,catalogDirectory}={}){
 checkPath(runtimeRoot);checkPath(catalogDirectory);
 const catalogPath=join(catalogDirectory,'catalog.json'),requestPath=join(runtimeRoot,'web-update-request.json');
 function inspect(){
  checkCatalogDirectory(catalogDirectory);checkRuntime(runtimeRoot);
  const {value,revision}=record(catalogPath,{uid:0}),c=validateWebCatalog(value);
  const pending=record(requestPath,{uid:process.getuid(),privateFile:true,missing:true})?.value??null;
  if(pending!==null&&!validRequest(pending))invalid();
  let requestStatus='none';
  if(pending!==null){
   const last=c.lastResult;
   requestStatus=last&&matches(last,pending)?'recorded':pending.catalogRevision===revision?'pending':'needs-review';
  }
  return {mode:'administrator-handoff',activationAllowed:false,automatic:automaticMaintenance(catalogDirectory),catalogRevision:revision,active:c.active,rollback:c.rollback,releases:c.releases,lastResult:c.lastResult,pending,requestStatus};
 }
 function select(action,allowed){
  if(!exact(action,['type','operation','catalogRevision','target'])||action.type!=='web-update-select'||!operation(action.operation)||!digest(action.catalogRevision)||!release(action.target))throw Object.assign(Error('Invalid selection'),{status:400});
  const state=inspect();
  if(state.pending!==null||state.catalogRevision!==action.catalogRevision||state.lastResult?.outcome==='unknown')conflict();
  const target=state.releases.find(r=>same(r,action.target));
  if(!target||same(state.active,target)||(action.operation==='rollback'?!same(state.rollback,target):same(state.rollback,target)))conflict();
  const receipt={schema:1,requestId:randomUUID(),operation:action.operation,from:state.active,to:target,catalogRevision:state.catalogRevision,createdAt:Date.now()};
  const temp=join(runtimeRoot,`.web-update-${receipt.requestId}.tmp`);let fd,created=false;
  try{
   if(!allowed())denied();
   fd=openSync(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);created=true;
   writeFileSync(fd,JSON.stringify(receipt)+'\n');fsyncSync(fd);closeSync(fd);fd=undefined;
   const fresh=inspect();if(fresh.catalogRevision!==state.catalogRevision||fresh.pending!==null)conflict();
   if(!allowed())denied();
   // Single slot, no overwrite, atomic publication. Competing processes lose.
   try{linkSync(temp,requestPath);}catch(e){if(e.code==='EEXIST')conflict();throw e;}
   unlinkSync(temp);created=false;
   const dir=openSync(runtimeRoot,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);try{fsyncSync(dir);}finally{closeSync(dir);}
   const readback=record(requestPath,{uid:process.getuid(),privateFile:true});
   if(JSON.stringify(readback?.value)!==JSON.stringify(receipt))invalid();
   return {request:receipt,activationAllowed:false};
  }finally{if(fd!==undefined)closeSync(fd);if(created)unlinkSync(temp);}
 }
 return Object.freeze({observe:inspect,select});
}
function response(status,body){return {status,headers:{'cache-control':'no-store','content-type':'application/json','x-content-type-options':'nosniff'},body};}
export function withWebUpdateApi({next,authorize,selection,cliSelection,controller}={}){
 if(typeof next!=='function'||typeof authorize!=='function')throw Error('Incomplete web update API');
 return async request=>{
  const cli=request.path==='/api/cli-update'||request.path==='/api/action'&&request.body?.action?.type==='cli-update-select';
  const get=request.path==='/api/web-update'||request.path==='/api/cli-update',post=request.path==='/api/action'&&['web-update-select','cli-update-select'].includes(request.body?.action?.type);
  if(!get&&!post)return next(request);
  const access=authorize(request);if(!access.ok)return response(access.status,{error:'Access denied'});
  if(request.method!==(get?'GET':'POST'))return response(405,{error:'Method not allowed'});
  if(get?request.body!==undefined:!exact(request.body,['revision','action'])||request.body.revision!==0)return response(400,{error:'Invalid request'});
  const updates=cli?cliSelection:selection;
  if(!updates)return response(404,{error:'Update selection not configured'});
  const allowed=()=>authorize(request).ok===true&&(get||!(controller?.readOnly??controller?.snapshot()?.readOnly));
  try{
   if(post&&controller?.prepareWrite&&!await controller.prepareWrite())return response(403,{error:'Read-only console'});
   if(post&&!allowed())return response(authorize(request).ok?403:401,{error:'Access denied'});
   const result=get?updates.observe():updates.select(request.body.action,allowed);
   if(!allowed())return response(401,{error:'Access denied'});
   return response(get?200:202,result);
  }catch(e){const status=!allowed()?401:[400,401,409].includes(e?.status)?e.status:503;return response(status,{error:status===409?'Selection changed or pending; refresh':status===401?'Access denied':status===400?'Invalid selection':'Web update selection unavailable; refresh before retry'});}
 };
}
