// Private v21 runtime candidate. Explicit per-instance paths; no host probes,
// no installer, no implicit external providers. The privileged service layout
// must be reconciled separately before this listener can manage a real host.
import {lstat,realpath,open,readFile} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {loadReadOnlySettings} from './readonly-settings.mjs';
import {brokerRequest,createLiveOwnerController} from './live-owner.mjs';
import {createSubscriptionLatency,streamLatency} from './subscription-latency.mjs';
import {createRoutingLibrary} from './routing-library.mjs';
import {createAuthBoundary} from './auth-boundary.mjs';
import {createLocalIdentityVerifier} from './local-owner-credential.mjs';
import {createOwnerApi} from './owner-api.mjs';
import {withMaintenanceApi} from './maintenance-api.mjs';
import {createSecureTransport} from './secure-transport.mjs';
import {createMetadataProvider} from './maintenance-metadata.mjs';
import {createMaintenanceStage,observeCliVersion} from './maintenance-stage.mjs';
import {CONTROL_REPOSITORY,downloadCandidates} from './maintenance-download.mjs';
import {createWebUpdateSelection,createCliUpdateSelection,withWebUpdateApi} from './web-update.mjs';
import {observeCliCatalog} from './cli-catalog.mjs';
import {observeInstanceMode} from './instance-mode.mjs';
import {createTunnelCheck} from './tunnel-check.mjs';
import {spawn} from 'node:child_process';

// Run the existing bounded ICMP worker as the already unprivileged web UID.
// Private destinations are sent on stdin, never arguments, logs or HTTP.
function measureIcmp(targets){
 return new Promise((resolve,reject)=>{
  const child=spawn('/usr/bin/python3',['-I','-B','/opt/happ-control/managed-operator/happ-server-ping.py','--series'],{cwd:'/',env:{PATH:'/usr/bin:/bin',LC_ALL:'C.UTF-8'},stdio:['pipe','pipe','ignore']});
  let output='',done=false;const finish=(err,value)=>{if(done)return;done=true;clearTimeout(timer);if(err){child.kill();reject(Error('ICMP worker unavailable'));}else resolve(value);};
  const timer=setTimeout(()=>finish(true),85000);
  child.on('error',()=>finish(true));child.stdin.on('error',()=>finish(true));child.stdout.setEncoding('utf8');child.stdout.on('data',chunk=>{output+=chunk;if(output.length>65536)finish(true);});
  child.on('close',code=>{try{if(code!==0)throw Error();finish(false,JSON.parse(output));}catch{finish(true);}});
  child.stdin.end(JSON.stringify(targets));
 });
}

async function privateDirectory(path){
 if(typeof path!=='string'||!isAbsolute(path)||resolve(path)!==path||await realpath(path)!==path)throw Error('Explicit private directory required');
 const info=await lstat(path);
 if(!info.isDirectory()||info.uid!==process.getuid()||(info.mode&0o077)!==0)throw Error('Private owned directory required');
}

export async function startFullRuntime({settingsPath,runtimeRoot,identityFetch,metadataFetch,webUpdateCatalog,cliReleaseCatalog,managedSocket,controlRepository=CONTROL_REPOSITORY}={}){
 if(controlRepository!==CONTROL_REPOSITORY)throw Error('Unexpected control repository');
 await privateDirectory(runtimeRoot);
 const routing=join(runtimeRoot,'routing');await privateDirectory(routing);
 if(settingsPath!==join(runtimeRoot,'settings.json'))throw Error('Instance settings path required');
 const settings=await loadReadOnlySettings(settingsPath);
 const socketPath=managedSocket??join(runtimeRoot,'broker.sock');
 async function checkSocket(){
  await privateDirectory(runtimeRoot);
  const info=await lstat(socketPath);
  if(!info.isSocket()||info.uid!==(managedSocket===undefined?process.getuid():0))throw Error('Instance broker unavailable');
 }
 const request=async(req,authorize)=>{await checkSocket();return brokerRequest(req,authorize,socketPath);};
 const controller=createLiveOwnerController(request);
 const serverPing=createSubscriptionLatency({observe:()=>controller.refresh(),kind:managedSocket===undefined?'https-observatory-progress':'icmp-progress',stream:async(frame,authorize)=>{
  await checkSocket();if(managedSocket===undefined)return streamLatency(frame,authorize,socketPath);
  const {targets}=await request({op:'ping-targets'},authorize);
  if(authorize()!==true||!targets||!Array.isArray(targets.hosts)||targets.hosts.length>128)throw Error('ICMP catalog unavailable');
  const latency=await measureIcmp(targets);
  if(!latency||!Array.isArray(latency.rows)||latency.rows.length>256)throw Error('Invalid ICMP result');
  for(const row of latency.rows)frame({ok:true,kind:'latency-row',catalogRevision:latency.catalogRevision,row});
  frame({ok:true,kind:'latency-complete',catalogRevision:latency.catalogRevision});
 }});
 const routingLibrary=createRoutingLibrary({directory:routing});
 async function subscriptionSummary(){
  let f;try{
   await privateDirectory(runtimeRoot);
   f=await open(join(runtimeRoot,'subscription-summary.json'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
   const s=await f.stat(),limit=512*1024;
   if(!s.isFile()||s.uid!==process.getuid()||(s.mode&0o077)||s.nlink!==1||s.size>limit)return null;
   const buffer=Buffer.alloc(limit+1);const {bytesRead}=await f.read(buffer,0,buffer.length,0);
   if(bytesRead!==s.size)return null;
   return JSON.parse(buffer.subarray(0,bytesRead).toString('utf8'));
  }catch{return null;}finally{await f?.close();}
 }
 const diagnostics=async()=>{
  if(managedSocket!==undefined){try{const result=await request({op:'diagnostics'});return result.diagnostics;}catch{throw Error('Managed diagnostics unavailable');}}
  const {observed}=await controller.refresh();
  return {mode:'read-only',sampledAt:new Date().toISOString(),happ:{running:observed?.running,autostart:observed?.autostart},subscriptions:await subscriptionSummary(),connectionMode:observeInstanceMode(cliReleaseCatalog)};
 };
 const pkg=JSON.parse(await readFile(new URL('./package.json',import.meta.url),'utf8'));
 // CLI version is an explicit administrator observation, never a probe of a
 // host binary or an inference from the control package version.
 const maintenanceObserve=createMetadataProvider({controlRepository,fetcher:metadataFetch,observe:async()=>({control:{ownership:'external',installed:'v'+pkg.version},cli:cliReleaseCatalog===undefined?await observeCliVersion(runtimeRoot):observeCliCatalog(cliReleaseCatalog),arch:process.arch})});
 const maintenanceDownloads={...createMaintenanceStage({runtimeRoot}),candidates:downloadCandidates};
 const webUpdates=webUpdateCatalog===undefined?undefined:createWebUpdateSelection({runtimeRoot,catalogDirectory:webUpdateCatalog});
 const cliUpdates=webUpdateCatalog===undefined||cliReleaseCatalog===undefined?undefined:createCliUpdateSelection({runtimeRoot,catalogDirectory:cliReleaseCatalog,webCatalogDirectory:webUpdateCatalog});
 const legacyCheck=managedSocket===undefined?undefined:createTunnelCheck({generation:()=>controller.readGeneration,observe:async()=>{
  const observed=(await controller.refresh()).observed;if(observed?.connectionMode!=='tun'||!observed.running)return null;
  const d=await diagnostics();return {running:observed.running,selected:observed.connectedNode,route:d.connectionMode?.applied?.mode==='tun'?d.routes?.internet?.dev:null};
 }});
 let sample=null;
 const tunnelCheck=managedSocket===undefined?undefined:async()=>{
  const o=controller.snapshot().observed;
  if(!o?.profileNavigation)return legacyCheck();
  if(!o.running||o.connectionMode!=='tun')throw Error('Not connected');
  const ticket=o.catalogRevision;
  if(sample?.ticket===ticket&&Date.now()-sample.at<10000)return sample.task;
  const task=(async()=>{
   const result=await request({op:'tun-check',ticket});
   if(result.ticket!==ticket||controller.snapshot().observed?.catalogRevision!==ticket)throw Error('Connection changed');
   const ok=Number.isSafeInteger(result.ms)&&result.ms>=0;
   return {kind:'https-204',ticket,selected:o.connectedNode,status:ok?'measured':'unknown',ms:ok?result.ms:null,at:Date.now()};
  })();
  sample={task,ticket,at:Date.now()};
  try{return await task;}catch(err){if(sample?.task===task)sample=null;throw err;}
 };
 const services={controller,modeSettings:managedSocket===undefined?undefined:request,serverPing,routingLibrary,diagnostics,maintenanceObserve,maintenanceDownloads,webUpdates,cliUpdates,tunnelCheck};
 let server;
 if(settings.authMode==='local'){
  const {origin,localVerifier}=settings;
  const auth=createAuthBoundary({issuer:origin,origin,ownerSubject:'local-owner',verifyIdentity:createLocalIdentityVerifier({origin,localVerifier})});
  const ownerApi=withMaintenanceApi({controller,next:createOwnerApi({auth,...services}),authorize:auth.authorize,observe:maintenanceObserve,downloads:maintenanceDownloads});
  server=createSecureTransport({origin,ownerApi:withWebUpdateApi({controller,next:ownerApi,authorize:auth.authorize,selection:webUpdates,cliSelection:cliUpdates}),ownerConsole:true,loginFlow:{mode:'local',complete:auth.establishSession}});
 }else{
  const {composeOwnerTransport}=await import('./owner-transport.mjs');
  server=await composeOwnerTransport({...settings,...services,identityFetch});
 }
 await new Promise((resolve,reject)=>server.once('error',reject).listen(settings.port,settings.bind,resolve));
 return server;
}
async function main(){
 if(process.getuid()===0||process.argv.length!==3)throw Error('Unprivileged instance directory required');
 const runtimeRoot=process.argv[2];
 const systemInstance=runtimeRoot==='/var/lib/happ-control/web';
 const server=await startFullRuntime({runtimeRoot,settingsPath:join(runtimeRoot,'settings.json'),...(systemInstance?{webUpdateCatalog:'/opt/happ-control/web-update',cliReleaseCatalog:'/opt/happ-control/cli-release',managedSocket:'/run/happ-control-managed-broker.sock'}:{})});
 console.log('Happ Control runtime candidate listening on loopback');
 for(const signal of ['SIGTERM','SIGINT'])process.once(signal,()=>server.close());
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)main().catch(()=>{console.error('Runtime candidate startup rejected');process.exitCode=1;});
