// Root-controlled release selection; not a runtime or tunnel observation.
import {readAdministratorCatalog} from './web-update.mjs';
import {stableVersion} from './maintenance-download.mjs';

const exact=(v,keys)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const digest=v=>typeof v==='string'&&v.length===64&&/^[a-f0-9]{64}$/.test(v);
const entry=v=>exact(v,['version','archiveSha256','binarySha256'])&&stableVersion(v.version)&&!/\s/.test(v.version)&&digest(v.archiveSha256)&&digest(v.binarySha256);
const same=(a,b)=>!!a&&!!b&&a.version===b.version&&a.archiveSha256===b.archiveSha256&&a.binarySha256===b.binarySha256;
export function validateCliCatalog(value){
 const bad=()=>{throw Error('Invalid CLI installation catalog');};
 if(!exact(value,['schema','selected','previous','releases'])||value.schema!==1||!Array.isArray(value.releases)||value.releases.length>32||!Array.from(value.releases).every(entry))bad();
 const items=value.releases;
 if(new Set(items.map(r=>r.version)).size!==items.length||new Set(items.map(r=>r.archiveSha256)).size!==items.length)bad();
 for(const r of [value.selected,value.previous])if(r!==null&&(!entry(r)||!items.some(x=>same(x,r))))bad();
 if(value.previous!==null&&(value.selected===null||same(value.selected,value.previous)))bad();
 return value;
}
export function observeCliCatalog(directory){
 try{
  const {selected}=validateCliCatalog(readAdministratorCatalog(directory).value);
  return selected===null?{ownership:'absent'}:{ownership:'managed',installed:selected.version};
 }catch{return {ownership:'unknown'};}
}
