import {createHash} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import * as zlib from 'node:zlib';
import {reviewRelease,verifyReleaseBytes} from './release-review.mjs';
import {parseDomainCandidates,reviewCandidateDiff} from './routing-candidates.mjs';

const RELEASE_ENDPOINT='https://api.github.com/repos/GenkaOk/happ-cli/releases/latest';
const META_LIMIT=1024*1024;
const CHECKSUM_LIMIT=4096;
const ARCHIVE_LIMIT=100*1024*1024;
const EXPANDED_LIMIT=160*1024*1024;
const TIMEOUT_MS=60_000;
const utf8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const sha256=bytes=>createHash('sha256').update(bytes).digest('hex');

function cancelBody(response){try{response?.body?.cancel()?.catch(()=>{});}catch{/* already closed */}}
function assetRedirect(location){
 // GitHub's signed release asset response may redirect to its dedicated CDN.
 // No other destination, credentials, port, fragment, or redirect chain is allowed.
 let url;try{url=new URL(location);}catch{throw Error('Invalid release redirect');}
 if(url.protocol!=='https:'||url.username||url.password||url.port||url.hash||
   !['release-assets.githubusercontent.com','objects.githubusercontent.com'].includes(url.hostname)||
   !/^\/github-production-release-asset(?:-[a-z0-9]+)?\/\d+\/[a-zA-Z0-9-]+$/.test(url.pathname))throw Error('Invalid release redirect');
 return url.href;
}
async function request(fetcher,url,signal,accept,allowAssetRedirect){
 if(typeof fetcher!=='function')throw Error('Invalid release fetcher');
 const options={method:'GET',redirect:'manual',credentials:'omit',cache:'no-store',signal,headers:{accept,'accept-encoding':'identity'}};
 const get=async target=>{
  let response;try{response=await fetcher(target,options);}catch{throw Error('Release request failed');}
  if(!response||response.redirected||(response.url&&response.url!==target)){cancelBody(response);throw Error('Unexpected release redirect');}
  return response;
 };
 let response=await get(url);
 if(response.status>=300&&response.status<400){
  const location=response.headers?.get('location');cancelBody(response);
  if(!allowAssetRedirect||![301,302,303,307,308].includes(response.status))throw Error('Unexpected release redirect');
  response=await get(assetRedirect(location));
  if(response.status>=300&&response.status<400){cancelBody(response);throw Error('Unexpected release redirect chain');}
 }
 if(response.status!==200){cancelBody(response);throw Error('Release HTTP request unsuccessful');}
 return response;
}
async function readBounded(response,limit,expected){
 let reader,complete=false;
 try{
  const contentLength=response.headers?.get('content-length');
  if(contentLength!==null&&contentLength!==undefined){
   const n=Number(contentLength);
   if(!/^\d+$/.test(contentLength)||!Number.isSafeInteger(n)||n>limit||(expected!==undefined&&n!==expected))throw Error('Release content length mismatch or limit exceeded');
  }
  if(!response.body?.getReader)throw Error('Release response has no readable body');
  reader=response.body.getReader();let size=0;const bytes=Buffer.allocUnsafe(limit);
  for(;;){
   const {done,value}=await reader.read();if(done)break;
   if(!(value instanceof Uint8Array)||value.byteLength>limit-size)throw Error('Release download size limit exceeded');
   bytes.set(value,size);size+=value.byteLength;
  }
  if(!size||(expected!==undefined&&size!==expected)||(contentLength!=null&&size!==Number(contentLength)))throw Error('Release body length mismatch');
  complete=true;return size===limit?bytes:Buffer.from(bytes.subarray(0,size));
 }finally{
  if(reader){if(!complete){try{reader.cancel().catch(()=>{});}catch{/* closed */}}reader.releaseLock();}
  else if(!complete)cancelBody(response);
 }
}

/** Explicit, read-only check of stable metadata from the pinned upstream. */
export async function checkRelease({installed,arch,fetcher=globalThis.fetch}={}){
 const response=await request(fetcher,RELEASE_ENDPOINT,AbortSignal.timeout(TIMEOUT_MS),'application/vnd.github+json',false);
 const bytes=await readBounded(response,META_LIMIT);let raw;
 try{raw=JSON.parse(utf8.decode(bytes));}catch{throw Error('Invalid release metadata JSON');}
 return reviewRelease(raw,{installed,arch});
}
export function createReleaseCheck(options,{now=Date.now,ttlMs=300000}={}){
 let pending=null,cached=null,expires=0;
 return async()=>{
  if(cached&&now()<expires)return structuredClone(cached);
  if(!pending)pending=checkRelease(options).then(result=>{cached=result;expires=now()+ttlMs;return result;}).finally(()=>{pending=null;});
  return structuredClone(await pending);
 };
}

function canonicalReview(review){
 // A review may have crossed a serialization boundary: revalidate all URL,
 // architecture, version and size fields instead of trusting caller metadata.
 const arch=review?.archive?.name==='happ-linux-amd64.tar.gz'?'x64':review?.archive?.name==='happ-linux-arm64.tar.gz'?'arm64':undefined;
 const assets=[review?.archive,review?.checksum].map(a=>({name:a?.name,size:a?.size,browser_download_url:a?.url}));
 const checked=reviewRelease({tag_name:review?.version,draft:false,prerelease:false,assets},{installed:review?.installed,arch});
 if(review.status!=='update-available'||checked.status!=='update-available'||review.applied!==false)throw Error('No unapplied release update available');
 return checked;
}
function checksumText(bytes,name){
 let text;try{text=utf8.decode(bytes);}catch{throw Error('Invalid release checksum encoding');}
 // Upstream's build-release.yml emits one space via awk, whereas the
 // existing review helper expects sha256sum's two-space / binary syntax.
 const m=/^([a-fA-F0-9]{64}) (?:[ *])?([a-zA-Z0-9.-]+)(?:\r?\n)?$/.exec(text);
 if(!m||m[2]!==name||m[0]!==text)throw Error('Invalid release checksum entry');
 return `${m[1]}  ${m[2]}`;
}
const zero=bytes=>!bytes.some(b=>b!==0);
function octal(bytes){
 const text=bytes.toString('latin1');if(!/^[ ]*[0-7]+[\0 ]*$/.test(text))throw Error('Invalid tar octal field');
 const n=Number.parseInt(text,8);if(!Number.isSafeInteger(n))throw Error('Invalid tar octal field');return n;
}
function tarName(bytes){
 const end=bytes.indexOf(0);if(end===-1||!zero(bytes.subarray(end)))throw Error('Invalid tar member name');
 return bytes.subarray(0,end).toString('latin1');
}
function unpackGzip(archive){
 // The documented release workflow uses GNU tar czf. Accept its single,
 // simple gzip member only; don't ignore trailing or concatenated members.
 if(archive.length<18||archive[0]!==0x1f||archive[1]!==0x8b||archive[2]!==8||archive[3]!==0)throw Error('Invalid gzip archive header');
 const compressed=archive.subarray(10,-8);let data,consumed;
 try{const result=zlib.inflateRawSync(compressed,{maxOutputLength:EXPANDED_LIMIT,info:true});data=result.buffer;consumed=result.engine.bytesWritten;}catch{throw Error('Invalid or oversized gzip archive');}
 if(consumed!==compressed.length||data.length!==archive.readUInt32LE(archive.length-4))throw Error('Invalid gzip archive framing');
 if(typeof zlib.crc32==='function'){
  if(zlib.crc32(data)!==archive.readUInt32LE(archive.length-8))throw Error('Invalid gzip archive checksum');
 }else{
  // crc32 was added in Node 22.2; older Node 22 still validates the trailer
  // via gunzip. Raw inflation above already excludes additional members.
  try{zlib.gunzipSync(archive,{maxOutputLength:EXPANDED_LIMIT});}catch{throw Error('Invalid gzip archive checksum');}
 }
 return data;
}
function unpackArchive(archive,name){
 const data=unpackGzip(archive),root=name.slice(0,-7);let offset=0,binary=null;
 // The published workflow packages a directory named like the archive
 // containing exactly one regular executable named happ. No extraction to
 // disk, permissive tar extensions, links, or other members are necessary.
 for(const [path,type] of [[root+'/','5'],[root+'/happ','0']]){
  const h=data.subarray(offset,offset+512);if(h.length!==512)throw Error('Truncated tar archive');
  const magic=h.subarray(257,265).toString('latin1');
  if(!['ustar  \0','ustar\x0000'].includes(magic)||!zero(h.subarray(157,257))||!zero(h.subarray(345)))throw Error('Unsupported tar archive header');
  let sum=0;for(let i=0;i<512;i++)sum+=i>=148&&i<156?32:h[i];
  if(sum!==octal(h.subarray(148,156)))throw Error('Invalid tar header checksum');
  const actualType=h[156]===0?'0':String.fromCharCode(h[156]);
  if(tarName(h.subarray(0,100))!==path||actualType!==type)throw Error('Unexpected tar archive member');
  const size=octal(h.subarray(124,136)),mode=octal(h.subarray(100,108));
  if((mode&~0o777)!==0||(type==='5'&&size!==0)||(type==='0'&&(size<64||!(mode&0o100))))throw Error('Invalid tar archive member mode or size');
  offset+=512;const padded=Math.ceil(size/512)*512;
  if(padded>data.length-offset||!zero(data.subarray(offset+size,offset+padded)))throw Error('Invalid tar archive member framing');
  if(type==='0')binary=data.subarray(offset,offset+size);
  offset+=padded;
 }
 const tail=data.subarray(offset);
 if(tail.length<1024||tail.length>11264||tail.length%512||!zero(tail))throw Error('Invalid tar archive end or extra members');
 // Sanity check the ELF identification and machine header only. Not a full
 // executable audit, a signature, proof that it will run or permission to run.
 const machine=name==='happ-linux-amd64.tar.gz'?62:183;
 if(!binary||!binary.subarray(0,7).equals(Buffer.from([0x7f,69,76,70,2,1,1]))||
   ![2,3].includes(binary.readUInt16LE(16))||binary.readUInt16LE(18)!==machine||binary.readUInt32LE(20)!==1||binary.readUInt16LE(52)!==64)throw Error('Invalid release binary ELF header');
 return Buffer.from(binary);
}

/** Download and verify only; returns caller-owned bytes in memory, never installs. */
export async function stageRelease(review,{fetcher=globalThis.fetch}={}){
 const checked=canonicalReview(review),signal=AbortSignal.timeout(TIMEOUT_MS);
 // A caller-supplied review alone cannot establish that a tag was stable.
 // Recheck the fixed endpoint; if latest metadata changed, require a new review.
 const arch=checked.archive.name==='happ-linux-amd64.tar.gz'?'x64':'arm64';
 const latest=await checkRelease({installed:checked.installed,arch,fetcher});
 if(latest.version!==checked.version||latest.status!==checked.status||latest.archive.size!==checked.archive.size||latest.checksum.size!==checked.checksum.size)throw Error('Release metadata changed; review again');
 const checksumBytes=await readBounded(await request(fetcher,checked.checksum.url,signal,'application/octet-stream',true),Math.min(CHECKSUM_LIMIT,checked.checksum.size),checked.checksum.size);
 const checksum=checksumText(checksumBytes,checked.archive.name);
 const archiveBytes=await readBounded(await request(fetcher,checked.archive.url,signal,'application/octet-stream',true),Math.min(ARCHIVE_LIMIT,checked.archive.size),checked.archive.size);
 const integrity=verifyReleaseBytes(checked,archiveBytes,checksum);
 const binaryBytes=unpackArchive(archiveBytes,checked.archive.name);
 return {...integrity,archiveBytes,binaryBytes,binarySha256:sha256(binaryBytes),integrityVerified:true,authenticityVerified:false,verification:'upstream SHA-256 and archive structure only; no independent publisher signature'};
}

// Separate address-space, CPU and wall-time bounds; the web process never
// handles downloaded bytes. This entrypoint has no caller-supplied commands.
async function boundedReceipt(review){
 const worker=fileURLToPath(new URL('./release-receipt-worker.mjs',import.meta.url));
 const {stdout}=await promisify(execFile)('/usr/bin/prlimit',['--as=2147483648:2147483648','--cpu=20:20','--',process.execPath,'--disable-wasm-trap-handler','--max-old-space-size=128',worker,JSON.stringify(review)],{timeout:125000,killSignal:'SIGKILL',maxBuffer:4096,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8',HOME:'/nonexistent'}});
 return JSON.parse(stdout);
}

// Only the review receipt survives this request; no executable bytes are published or retained.
export function createReleasePrepare({releaseCheck,fetcher,now=Date.now}={}){
 let pending=null,version=null,cached=null,expires=0,cooldown=0;
 return async expected=>{
  if(cached&&cached.version===expected&&now()<expires)return structuredClone(cached);
  if(pending&&version!==expected)throw Error('Release preparation busy');
  if(!pending){version=expected;pending=(async()=>{
   const review=await releaseCheck();if(review.version!==expected||review.status!=='update-available')throw Error('Release changed; review again');
   if(now()<cooldown)throw Error('Release preparation cooling down');
   try{
    // Injected fetchers are solely for local deterministic tests; production
    // uses the fixed subprocess entrypoint and its resource limits.
    const {sha256,binarySha256,integrityVerified,authenticityVerified,applied}=fetcher?await stageRelease(review,{fetcher}):await boundedReceipt(review);
    cached={version:expected,sha256,binarySha256,integrityVerified,authenticityVerified,applied};expires=now()+300000;return cached;
   }finally{cooldown=now()+60000;}
  })().finally(()=>{pending=null;version=null;});}
  return structuredClone(await pending);
 };
}

/** Source ID and revision are operator-supplied provenance, not authenticated.
 * Only already obtained text is accepted; this path never fetches a list.
 * The caller must supply its protected destination inventory explicitly.
 * Neither local entries nor previous external entries are mutated or applied.
 */
export function reviewExternalExclusions({text,source,revision,previous=[],local=[],protectedDomains}={}){
 if(!Array.isArray(protectedDomains)||!protectedDomains.length)throw Error('Protected domain inventory required');
 const parsed=parseDomainCandidates(text,{source,revision});
 const diff=reviewCandidateDiff({parsed,previous,local,protectedDomains});
 const localProtectedConflicts=diff.local.filter(d=>protectedDomains.some(p=>{const protectedDomain=p.trim().toLowerCase();return d===protectedDomain||d.endsWith('.'+protectedDomain)||protectedDomain.endsWith('.'+d);}));
 return {...diff,duplicates:parsed.duplicates,unsupported:parsed.unsupported,provenance:'operator-provided',provenanceVerified:false,localProtectedConflicts};
}
