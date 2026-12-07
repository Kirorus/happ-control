import {createHash,timingSafeEqual} from 'node:crypto';
const upstream='https://github.com/GenkaOk/happ-cli/releases/download/';
const architectures={x64:'amd64',arm64:'arm64'};
const MAX_ARCHIVE=100*1024*1024;
function version(value){if(typeof value!=='string'||!/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/.test(value))throw Error('Invalid stable version');return value.slice(1).split('.').map(Number)}
function compare(a,b){const x=version(a),y=version(b);for(let i=0;i<3;i++)if(x[i]!==y[i])return Math.sign(x[i]-y[i]);return 0}
function asset(list,name,tag,max){const matches=list.filter(a=>a?.name===name);if(matches.length!==1)throw Error('Missing or ambiguous release asset');const a=matches[0],url=`${upstream}${tag}/${name}`;if(a.browser_download_url!==url||!Number.isSafeInteger(a.size)||a.size<1||a.size>max)throw Error('Invalid release asset');return {name,url,size:a.size}}
// Review-only metadata: no downloads, extraction, installation, or service changes.
export function reviewRelease(raw,{installed,arch}={}){
 if(!raw||raw.draft!==false||raw.prerelease!==false||!Array.isArray(raw.assets)||!Object.hasOwn(architectures,arch))throw Error('Unsupported release metadata');
 const tag=raw.tag_name;const cmp=compare(tag,installed);const name=`happ-linux-${architectures[arch]}.tar.gz`;
 return {version:tag,installed,status:cmp>0?'update-available':cmp===0?'up-to-date':'installed-newer',archive:asset(raw.assets,name,tag,MAX_ARCHIVE),checksum:asset(raw.assets,name+'.sha256',tag,4096),applied:false};
}
export function verifyReleaseBytes(review,archive,checksum){
 if(!review||!Buffer.isBuffer(archive)||archive.length!==review.archive?.size||archive.length>MAX_ARCHIVE||typeof checksum!=='string'||Buffer.byteLength(checksum)>4096)throw Error('Invalid archive or checksum');
 const lines=checksum.trim().split(/\r?\n/);if(lines.length!==1)throw Error('Ambiguous checksum');
 const m=/^([a-fA-F0-9]{64}) [ *]([^\s]+)$/.exec(lines[0]);if(!m||m[2]!==review.archive.name)throw Error('Invalid checksum entry');
 const actual=createHash('sha256').update(archive).digest();if(!timingSafeEqual(actual,Buffer.from(m[1],'hex')))throw Error('Checksum mismatch');
 return {verified:true,sha256:actual.toString('hex'),version:review.version,applied:false};
}
