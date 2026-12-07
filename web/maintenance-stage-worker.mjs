// Fixed unprivileged staging worker. No extraction to filesystem, executable
// mode, activation or shell. Its parent owns the final publication decision.
import {lstat,realpath,open,readFile} from 'node:fs/promises';
import {constants} from 'node:fs';
import {join,resolve} from 'node:path';
import {downloadArtifact,checkedReceipt,digestBytes} from './maintenance-download.mjs';
async function writePrivate(path,bytes){const f=await open(path,'wx',0o600);try{await f.writeFile(bytes);await f.sync();}finally{await f.close();}}
try{
 if(process.argv.length!==5)throw Error('Invalid worker arguments');
 const [channel,version,dir]=process.argv.slice(2);const s=await lstat(dir);
 if(resolve(dir)!==dir||await realpath(dir)!==dir||!s.isDirectory()||s.uid!==process.getuid()||(s.mode&0o077))throw Error('Invalid staging directory');
 const {bytes,receipt}=await downloadArtifact(channel,version);const checked=checkedReceipt(receipt,channel,version);
 const archive=join(dir,checked.name);await writePrivate(archive,bytes);
 if(digestBytes(await readFile(archive))!==checked.sha256)throw Error('Archive readback mismatch');
 await writePrivate(join(dir,'receipt.json'),JSON.stringify(checked)+'\n');
 const f=await open(dir,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);try{await f.sync();}finally{await f.close();}
}catch{process.exitCode=1;}
