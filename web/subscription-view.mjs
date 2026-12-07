// Public view of GenkaOk/happ-cli v0.4.1 cached subscription metadata.
// Deliberately never returns URLs, share links, names of unsupported fields or raw objects.
const integer=v=>Number.isSafeInteger(v)&&v>=0?v:null;
function timestamp(v){if(typeof v!=='string'||!/^\d{4}-\d{2}-\d{2}T/.test(v)||v.startsWith('0001-'))return null;const ms=Date.parse(v);return Number.isFinite(ms)?new Date(ms).toISOString():null}
function displayName(v,i){return typeof v==='string'&&/^[\p{L}\p{N} _.-]{1,64}$/u.test(v)&&v.trim()?v:`Profile ${i+1}`}
export function projectSubscriptions(raw){
 if(!raw||typeof raw!=='object'||Array.isArray(raw))throw Error('Invalid subscription state');
 const list=raw.subscriptions??[];if(!Array.isArray(list)||list.length>2000)throw Error('Invalid subscription inventory');
 return list.map((s,i)=>{
  if(!s||typeof s!=='object'||Array.isArray(s))throw Error('Invalid subscription entry');
  const info=s.userInfo??{};const upload=integer(info.Upload),download=integer(info.Download),total=integer(info.Total);
  const used=upload!==null&&download!==null?integer(upload+download):null;
  return {name:displayName(s.name,i),active:typeof raw.active==='string'&&raw.active===s.name,cachedLinks:Array.isArray(s.links)?s.links.length:null,updateHours:integer(s.updateInterval)||null,updatedAt:timestamp(s.updatedAt),expiresAt:timestamp(info.Expire),traffic:{upload,download,total,used,remaining:total!==null&&used!==null&&total>0?Math.max(0,total-used):null}};
 });
}
