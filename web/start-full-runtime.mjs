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

async function privateDirectory(path){
 if(typeof path!=='string'||!isAbsolute(path)||resolve(path)!==path||await realpath(path)!==path)throw Error('Explicit private directory required');
 const info=await lstat(path);
 if(!info.isDirectory()||info.uid!==process.getuid()||(info.mode&0o077)!==0)throw Error('Private owned directory required');
}

export async function startFullRuntime({settingsPath,runtimeRoot,identityFetch,metadataFetch,controlRepository=CONTROL_REPOSITORY}={}){
 if(controlRepository!==CONTROL_REPOSITORY)throw Error('Unexpected control repository');
 await privateDirectory(runtimeRoot);
 const routing=join(runtimeRoot,'routing');await privateDirectory(routing);
 if(settingsPath!==join(runtimeRoot,'settings.json'))throw Error('Instance settings path required');
 const settings=await loadReadOnlySettings(settingsPath);
 const socketPath=join(runtimeRoot,'broker.sock');
 async function checkSocket(){
  await privateDirectory(runtimeRoot);
  const info=await lstat(socketPath);
  if(!info.isSocket()||info.uid!==process.getuid())throw Error('Instance broker unavailable');
 }
 const request=async(req,authorize)=>{await checkSocket();return brokerRequest(req,authorize,socketPath);};
 const controller=createLiveOwnerController(request);
 const serverPing=createSubscriptionLatency({observe:()=>controller.refresh(),stream:async(frame,authorize)=>{await checkSocket();return streamLatency(frame,authorize,socketPath);}});
 const routingLibrary=createRoutingLibrary({directory:routing,fetchCatalog:async()=>{throw Error('External catalog provider not configured');}});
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
  const {observed}=await controller.refresh();
  return {mode:'read-only',sampledAt:new Date().toISOString(),happ:{running:observed?.running,autostart:observed?.autostart},subscriptions:await subscriptionSummary()};
 };
 const pkg=JSON.parse(await readFile(new URL('./package.json',import.meta.url),'utf8'));
 // CLI version is an explicit administrator observation, never a probe of a
 // host binary or an inference from the control package version.
 const maintenanceObserve=createMetadataProvider({controlRepository,fetcher:metadataFetch,observe:async()=>({control:{ownership:'external',installed:'v'+pkg.version},cli:await observeCliVersion(runtimeRoot),arch:process.arch})});
 const maintenanceDownloads={...createMaintenanceStage({runtimeRoot}),candidates:downloadCandidates};
 const services={controller,serverPing,routingLibrary,diagnostics,maintenanceObserve,maintenanceDownloads};
 let server;
 if(settings.authMode==='local'){
  const {origin,localVerifier}=settings;
  const auth=createAuthBoundary({issuer:origin,origin,ownerSubject:'local-owner',verifyIdentity:createLocalIdentityVerifier({origin,localVerifier})});
  const ownerApi=withMaintenanceApi({next:createOwnerApi({auth,...services}),authorize:auth.authorize,observe:maintenanceObserve,downloads:maintenanceDownloads});
  server=createSecureTransport({origin,ownerApi,ownerConsole:true,loginFlow:{mode:'local',complete:auth.establishSession}});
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
 const server=await startFullRuntime({runtimeRoot,settingsPath:join(runtimeRoot,'settings.json')});
 console.log('Happ Control runtime candidate listening on loopback');
 for(const signal of ['SIGTERM','SIGINT'])process.once(signal,()=>server.close());
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)main().catch(()=>{console.error('Runtime candidate startup rejected');process.exitCode=1;});
