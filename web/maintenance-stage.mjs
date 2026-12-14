// Unprivileged instance-local quarantine, at most one archive per channel.
import {lstat,realpath,mkdir,open,rename,unlink,rmdir} from 'node:fs/promises';
import {constants} from 'node:fs';
import {join,resolve} from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {checkedReceipt,channels,stableVersion} from './maintenance-download.mjs';

async function privateDir(path){
 const s=await lstat(path);if(!s.isDirectory()||s.uid!==process.getuid()||(s.mode&0o077)||await realpath(path)!==path)throw Error('Private directory required');
}
async function exists(path){try{await lstat(path);return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}}
async function readPrivateJson(path){
 let f;try{
  f=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);const s=await f.stat();
  if(!s.isFile()||s.uid!==process.getuid()||(s.mode&0o077)||s.nlink!==1||s.size>4096)throw Error('Private receipt required');
  const b=Buffer.alloc(4097);const {bytesRead}=await f.read(b,0,b.length,0);if(bytesRead!==s.size)throw Error('Receipt changed');return JSON.parse(b.subarray(0,bytesRead).toString('utf8'));
 }finally{await f?.close();}
}
async function syncDir(path){const f=await open(path,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);try{await f.sync();}finally{await f.close();}}
async function boundedWorker(channel,version,directory){
 const worker=fileURLToPath(new URL('./maintenance-stage-worker.mjs',import.meta.url));
 await promisify(execFile)('/usr/bin/prlimit',['--as=2147483648:2147483648','--cpu=20:20','--',process.execPath,'--disable-wasm-trap-handler','--max-old-space-size=128',worker,channel,version,directory],{timeout:150000,killSignal:'SIGKILL',maxBuffer:1024,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8',HOME:'/nonexistent'}});
}
export function createMaintenanceStage({runtimeRoot,run=boundedWorker,now=Date.now}={}){
 if(typeof runtimeRoot!=='string'||resolve(runtimeRoot)!==runtimeRoot||typeof run!=='function')throw Error('Explicit staging root required');
 const root=join(runtimeRoot,'maintenance-staging');let pending=false,cooldown=0;
 async function rootCheck(create=false){await privateDir(runtimeRoot);if(create){try{await mkdir(root,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}}if(!await exists(root))return false;await privateDir(root);return true;}
 async function readEntry(dir,channel){
  await privateDir(dir);const raw=await readPrivateJson(join(dir,'receipt.json'));const receipt=checkedReceipt(raw,channel,raw.version);
  const s=await lstat(join(dir,receipt.name));if(!s.isFile()||s.uid!==process.getuid()||(s.mode&0o177)||s.nlink!==1||s.size<1||s.size>(channel==='control'?8:100)*1024*1024)throw Error('Staged archive unavailable');
  return receipt;
 }
 return {
  async observe(){
   const result={control:null,cli:null};if(!await rootCheck())return result;
   for(const channel of channels){if(await exists(join(root,'.pending-'+channel)))throw Error('Local administrator must inspect pending stage');const dir=join(root,channel);if(await exists(dir))result[channel]=await readEntry(dir,channel);}
   return result;
  },
  async stage(channel,version,authorized){
   if(!channels.includes(channel)||!stableVersion(version)||typeof authorized!=='function'||authorized()!==true)throw Error('Invalid stage request');
   if(pending)throw Error('Staging busy');pending=true;
   const target=join(root,channel),temp=join(root,'.pending-'+channel);let own=false;
   try{
    await rootCheck(true);
    if(await exists(target)){const receipt=await readEntry(target,channel);if(receipt.version!==version)throw Error('Local administrator must retire previous stage');if(!authorized())throw Error('Access denied');return receipt;}
    if(now()<cooldown)throw Error('Staging cooling down');
    // Fixed pending slot bounds crash debris. Never remove somebody else's slot.
    await mkdir(temp,{mode:0o700});own=true;
    if(!authorized())throw Error('Access denied');
    await run(channel,version,temp);
    const receipt=await readEntry(temp,channel);if(receipt.version!==version||!authorized())throw Error('Stage changed or access denied');
    if(await exists(target))throw Error('Stage already exists');
    if(!authorized())throw Error('Access denied');
    await rename(temp,target);own=false;await syncDir(root);
    return await readEntry(target,channel);
   }finally{
    if(own){
     // Only exact worker output names are removed, not arbitrary trees.
     for(const n of ['receipt.json','full-runtime.tar.gz','happ-linux-amd64.tar.gz','happ-linux-arm64.tar.gz'])try{await unlink(join(temp,n));}catch(e){if(e.code!=='ENOENT')break;}
     await rmdir(temp).catch(()=>{});cooldown=now()+60000;
    }
    pending=false;
   }
  }
 };
}
// Optional explicit administrator version observation, not a host executable probe.
export async function observeCliVersion(runtimeRoot){
 try{await privateDir(runtimeRoot);const data=await readPrivateJson(join(runtimeRoot,'maintenance-cli-version.json'));if(Object.keys(data).length!==1||!stableVersion(data.version))throw Error('Invalid version');return {ownership:'external',installed:data.version};}catch{return {ownership:'unknown'};}
}
