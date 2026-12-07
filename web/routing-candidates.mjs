import {createHash} from 'node:crypto';

function domain(value){
 if(typeof value!=='string')return null;
 const d=value.trim().toLowerCase();
 if(d.length>253||!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(d))return null;
 return d;
}
function metadata(v){return typeof v==='string'&&/^[a-zA-Z0-9_.-]{1,120}$/.test(v)}
export function parseDomainCandidates(text,{source,revision,maxBytes=2*1024*1024}={}){
 if(!metadata(source)||!metadata(revision))throw Error('Invalid source metadata');
 if(typeof text!=='string'||Buffer.byteLength(text,'utf8')>maxBytes)throw Error('Candidate size limit exceeded');
 const domains=new Set(), unsupported=[];let duplicates=0;
 for(const [i,raw] of text.split(/\r?\n/).entries()){
  const value=raw.split('#',1)[0].trim();if(!value)continue;
  // Only domain-suffix matches are portable. Never broaden full/keyword/regex/include.
  const candidate=value.startsWith('domain:')?value.slice(7):value;
  const d=domain(candidate);
  if(!d){unsupported.push({line:i+1,reason:'unsupported-or-invalid'});continue;}
  if(domains.has(d))duplicates++;else domains.add(d);
 }
 if(!domains.size)throw Error('Empty candidate set');
 return {source,revision,sha256:createHash('sha256').update(text).digest('hex'),domains:[...domains].sort(),duplicates,unsupported};
}
function normalized(values){if(!Array.isArray(values))throw Error('Expected domain array');return [...new Set(values.map(v=>{const d=domain(v);if(!d)throw Error('Invalid review domain');return d}))].sort()}
function intersects(a,b){return a===b||a.endsWith('.'+b)||b.endsWith('.'+a)}
export function reviewCandidateDiff({parsed,previous=[],local=[],protectedDomains=[]}){
 const candidates=normalized(parsed?.domains), prev=normalized(previous), localDomains=normalized(local), protectedList=normalized(protectedDomains);
 const blocked=candidates.filter(d=>protectedList.some(p=>intersects(d,p)));
 const allowed=candidates.filter(d=>!blocked.includes(d));
 const old=new Set(prev), next=new Set(allowed);
 return {source:parsed.source,revision:parsed.revision,sha256:parsed.sha256,added:allowed.filter(d=>!old.has(d)),removed:prev.filter(d=>!next.has(d)),unchanged:allowed.filter(d=>old.has(d)),blocked,local:localDomains,unsupportedCount:parsed.unsupported?.length??0,applied:false};
}
