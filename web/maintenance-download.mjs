// Fixed public package channels. Only quarantined archive bytes are retained.
import {createHash} from 'node:crypto';
import {checkRelease,stageRelease} from './maintenance.mjs';
import {verifyReleaseBytes,reviewRelease} from './release-review.mjs';
import {createMetadataProvider} from './maintenance-metadata.mjs';

export const CONTROL_REPOSITORY='Kirorus/happ-control';
export const stableVersion=v=>typeof v==='string'&&/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/.test(v);
export const channels=['control','cli'];
// Match the local full-runtime preflight archive ceiling.
const MAX=8*1024*1024;
const NAME='full-runtime.tar.gz';
// The reference is only a lower bound for the old update-only CLI verifier;
// it is never emitted as, or used to infer, an installed version.
const reference='v0.0.0';
function controlReview(raw){
 if(raw?.draft!==false||raw.prerelease!==false||!stableVersion(raw.tag_name)||!Array.isArray(raw.assets))throw Error('Invalid control release');
 const version=raw.tag_name;
 const asset=(name,max)=>{
  const matches=raw.assets.filter(a=>a?.name===name),url=`https://github.com/${CONTROL_REPOSITORY}/releases/download/${version}/${name}`;
  if(matches.length!==1||matches[0].browser_download_url!==url||!Number.isSafeInteger(matches[0].size)||matches[0].size<1||matches[0].size>max)throw Error('Invalid control asset');
  return {name,url,size:matches[0].size};
 };
 return {version,archive:asset(NAME,MAX),checksum:asset(NAME+'.sha256',4096)};
}
export function downloadCandidates(data){
 const candidate=(fn)=>{try{return fn().version;}catch{return null;}};
 return {control:candidate(()=>controlReview(data?.controlRelease)),cli:candidate(()=>{const r=reviewRelease(data?.cliRelease,{arch:data?.arch,installed:reference});if(r.status!=='update-available')throw Error('Unsupported tag');return r;})};
}
async function assetBytes(fetcher,asset,signal){
 const options={method:'GET',redirect:'manual',credentials:'omit',cache:'no-store',signal,headers:{accept:'application/octet-stream','accept-encoding':'identity'}};
 const get=async url=>{const r=await fetcher(url,options);if(r.redirected||(r.url&&r.url!==url)){await r.body?.cancel();throw Error('Unexpected redirect');}return r;};
 let r=await get(asset.url);
 if([301,302,303,307,308].includes(r.status)){
  const location=r.headers.get('location');await r.body?.cancel();const u=new URL(location);
  if(u.protocol!=='https:'||u.username||u.password||u.port||u.hash||!['release-assets.githubusercontent.com','objects.githubusercontent.com'].includes(u.hostname)||!/^\/github-production-release-asset(?:-[a-z0-9]+)?\/\d+\/[a-zA-Z0-9-]+$/.test(u.pathname))throw Error('Invalid asset redirect');
  r=await get(u.href);
 }
 if(r.status!==200||!r.body){await r.body?.cancel();throw Error('Asset unavailable');}
 const reader=r.body.getReader();let complete=false;
 try{
  const length=r.headers.get('content-length');if(length!==null&&(!/^\d+$/.test(length)||Number(length)!==asset.size))throw Error('Asset size mismatch');
  const bytes=Buffer.allocUnsafe(asset.size);let offset=0;
  for(;;){const {done,value}=await reader.read();if(done)break;if(!(value instanceof Uint8Array)||value.byteLength>bytes.length-offset)throw Error('Asset limit exceeded');bytes.set(value,offset);offset+=value.byteLength;}
  if(offset!==bytes.length)throw Error('Asset size mismatch');complete=true;return bytes;
 }finally{if(!complete)reader.cancel().catch(()=>{});reader.releaseLock();}
}
export async function downloadArtifact(channel,expected,{arch=process.arch,fetcher=globalThis.fetch}={}){
 if(!channels.includes(channel)||!stableVersion(expected))throw Error('Invalid staging request');
 if(channel==='cli'){
  const review=await checkRelease({installed:reference,arch,fetcher});if(review.version!==expected||review.status!=='update-available')throw Error('Release changed');
  const r=await stageRelease(review,{fetcher});return {bytes:r.archiveBytes,receipt:{channel,version:expected,name:review.archive.name,sha256:r.sha256,binarySha256:r.binarySha256,integrityVerified:true,authenticityVerified:false,applied:false}};
 }
 const provider=createMetadataProvider({controlRepository:CONTROL_REPOSITORY,observe:async()=>({}),fetcher});
 const review=controlReview((await provider()).controlRelease);if(review.version!==expected)throw Error('Release changed');
 const signal=AbortSignal.timeout(60000);
 const checksum=new TextDecoder('utf-8',{fatal:true}).decode(await assetBytes(fetcher,review.checksum,signal));
 const match=/^([a-fA-F0-9]{64}) (?:[ *])?([a-zA-Z0-9.-]+)(?:\r?\n)?$/.exec(checksum);
 if(!match||match[0]!==checksum||match[2]!==NAME)throw Error('Invalid checksum');
 const bytes=await assetBytes(fetcher,review.archive,signal);
 const {sha256}=verifyReleaseBytes(review,bytes,`${match[1]}  ${NAME}`);
 // Content is opaque: no extraction, manifest trust, or execution here.
 return {bytes,receipt:{channel,version:expected,name:NAME,sha256,integrityVerified:true,authenticityVerified:false,applied:false}};
}
export function checkedReceipt(r,channel,version,arch=process.arch){
 const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
 const name=channel==='control'?NAME:arch==='x64'?'happ-linux-amd64.tar.gz':arch==='arm64'?'happ-linux-arm64.tar.gz':null;
 if(!channels.includes(channel)||!stableVersion(version)||r?.channel!==channel||r.version!==version||r.name!==name||!digest(r.sha256)||r.integrityVerified!==true||r.authenticityVerified!==false||r.applied!==false||(channel==='cli'&&!digest(r.binarySha256)))throw Error('Invalid receipt');
 return {channel,version,name,sha256:r.sha256,...(channel==='cli'?{binarySha256:r.binarySha256}:{}),integrityVerified:true,authenticityVerified:false,applied:false};
}
export const digestBytes=bytes=>createHash('sha256').update(bytes).digest('hex');
