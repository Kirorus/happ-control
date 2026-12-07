// Offline provisioning: only explicit new private files, no network or service actions.
import {writeFile,stat,realpath} from 'node:fs/promises';
import {dirname,isAbsolute,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {generateLocalCredential} from './local-owner-credential.mjs';

export async function provisionLocalOwner({origin,port,settingsPath,credentialPath}={}){
 const url=new URL(origin);
 if(url.protocol!=='https:'||url.origin!==origin||!Number.isInteger(port)||port<1024||port>65535||settingsPath===credentialPath)throw Error('Invalid provisioning configuration');
 for(const path of [settingsPath,credentialPath]){
  if(typeof path!=='string'||!isAbsolute(path)||resolve(path)!==path)throw Error('Explicit absolute new file paths required');
  const parent=dirname(path),s=await stat(parent);
  if(await realpath(parent)!==parent||!s.isDirectory()||s.uid!==process.getuid()||(s.mode&0o077)!==0)throw Error('Private owned directory required');
 }
 const {credential,localVerifier}=await generateLocalCredential();
 // Write the credential first. A failed second write cannot activate a new
 // verifier without its credential; never overwrite either existing file.
 await writeFile(credentialPath,credential+'\n',{flag:'wx',mode:0o600});
 await writeFile(settingsPath,JSON.stringify({authMode:'local',origin,port,localVerifier},null,2)+'\n',{flag:'wx',mode:0o600});
}

async function main(){
 if(process.getuid?.()===0||process.argv.length!==6)throw Error('Non-root account and explicit output paths required');
 const [, ,origin,port,settingsPath,credentialPath]=process.argv;
 if(!/^[0-9]+$/.test(port))throw Error('Invalid port');
 await provisionLocalOwner({origin,port:Number(port),settingsPath,credentialPath});
 console.log('Local owner files created; credential was not printed.');
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)main().catch(()=>{console.error('Local owner provisioning rejected; existing files were not overwritten. Check explicit output paths.');process.exitCode=1;});
