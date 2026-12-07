// Shared browser/server model. A library draft is never an applied VPN policy.
export const ROUTING_SOURCE='RoscomVPN Geosite';
export const GROUPS=Object.freeze([
 ['category-ru','Россия · сервисы','Сервисы','direct'],['whitelist','Основной список','Сервисы','direct'],['apple','Apple','Сервисы','direct'],['microsoft','Microsoft','Сервисы','direct'],['push','Push-уведомления','Сервисы','direct'],['twitch','Twitch','Сервисы','direct'],['pinterest','Pinterest','Сервисы','direct'],['steam','Steam','Игры','direct'],['epicgames','Epic Games','Игры','direct'],['riot','Riot Games','Игры','direct'],['escapefromtarkov','Escape from Tarkov','Игры','direct'],['faceit','FACEIT','Игры','direct'],['origin','Origin / EA','Игры','direct'],['private','Локальные имена','Сеть','direct'],['youtube','YouTube','Другие правила','proxy'],['telegram','Telegram','Другие правила','proxy'],['github','GitHub','Другие правила','proxy'],['google-play','Google Play','Другие правила','proxy'],['google-deepmind','Google AI','Другие правила','proxy'],['twitch-ads','Twitch · реклама','Другие правила','proxy'],['category-geoblock-ru','Региональные ограничения','Другие правила','proxy'],['category-ads','Реклама','Другие правила','block'],['win-spy','Телеметрия Windows','Другие правила','block'],['torrent','Торренты','Другие правила','block']
].map(([id,title,category,mode])=>Object.freeze({id,title,category,mode})));
export const MAX_RULES=1024, MAX_BODY=8192;
const domain=/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const ip=s=>/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(s)&&s.split('.').every(x=>Number(x)<=255);
export function routingRule(value){
 if(typeof value!=='string')return null;const s=value.trim().toLowerCase();if(!s||s.length>253)return null;
 if(domain.test(s)||ip(s))return s;
 const [addr,bits,...rest]=s.split('/');if(rest.length||!ip(addr)||!/^(?:[1-9]|[12]\d|3[0-2])$/.test(bits??''))return null;
 const n=addr.split('.').reduce((a,v)=>a*256+Number(v),0),block=2**(32-Number(bits));return n%block===0?s:null;
}
export function parseRoutingRules(text){
 if(typeof text!=='string'||new TextEncoder().encode(text).length>65536)throw Error('Список превышает 64 КиБ.');
 const rules=[];for(const [i,line] of text.split(/\r?\n/).entries()){
  const raw=line.split('#',1)[0].trim();if(!raw)continue;const rule=routingRule(raw.startsWith('domain:')?raw.slice(7):raw);
  if(!rule)throw Error(`Строка ${i+1}: нужен домен или корректная IPv4-сеть без /0.`);rules.push(rule);
 }
 if(rules.length>MAX_RULES)throw Error('Не более 1024 правил.');return [...new Set(rules)];
}
const exact=(v,ks)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===ks.length&&ks.every(k=>Object.hasOwn(v,k));
const ident=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const cname=v=>typeof v==='string'&&v===v.trim()&&v.length>=1&&v.length<=64&&!/[\p{C}<>]/u.test(v);
function normalized(v){if(!Array.isArray(v)||v.length>MAX_RULES||[...v].some(r=>typeof r!=='string'||routingRule(r)!==r)||new Set(v).size!==v.length)throw Error('Некорректные правила.');return [...v];}
export function checkedLibrary(v){
 if(!exact(v,['ticket','catalog','custom','draft'])||!ident(v.ticket)||!Array.isArray(v.custom)||v.custom.length>32)throw Error('Некорректная библиотека.');
 if(v.catalog!==null){const c=v.catalog;if(!exact(c,['revision','updatedAt','groups','changes'])||typeof c.revision!=='string'||!/^[a-f0-9]{40}$/.test(c.revision)||!Number.isSafeInteger(c.updatedAt)||c.updatedAt<=0||!Array.isArray(c.groups)||c.groups.length!==GROUPS.length||!Array.isArray(c.changes)||c.changes.length!==GROUPS.length)throw Error('Некорректный каталог.');
  c.groups.forEach((g,i)=>{if(!exact(g,['id','rules','unsupported'])||g.id!==GROUPS[i].id||!Number.isSafeInteger(g.unsupported)||g.unsupported<0||g.unsupported>65536)throw Error('Некорректная группа.');if(normalized(g.rules).some(r=>!domain.test(r)))throw Error('Некорректные домены.');});
  c.changes.forEach((r,i)=>{if(!exact(r,['id','added','removed'])||r.id!==GROUPS[i].id||![r.added,r.removed].every(x=>Number.isSafeInteger(x)&&x>=0&&x<=MAX_RULES))throw Error('Некорректное обновление.');});
 }
 const ids=new Set();for(const g of v.custom){if(!exact(g,['id','title','rules'])||typeof g.id!=='string'||!/^local-[a-f0-9]{32}$/.test(g.id)||ids.has(g.id)||!cname(g.title)||!g.rules.length)throw Error('Некорректная своя группа.');ids.add(g.id);normalized(g.rules);}
 if(v.draft!==null){if(!exact(v.draft,['selected','manual','baseline','target'])||!Array.isArray(v.draft.selected)||v.draft.selected.length>56||new Set(v.draft.selected).size!==v.draft.selected.length||v.draft.selected.some(id=>!ids.has(id)&&!(v.catalog&&GROUPS.some(g=>g.id===id&&g.mode==='direct'))))throw Error('Некорректный черновик.');normalized(v.draft.manual);normalized(v.draft.baseline);normalized(v.draft.target);}
 return v;
}
export function checkedCustomGroup(title,rules){const name=typeof title==='string'?title.trim():'';if(!cname(name))throw Error('Название: от 1 до 64 символов.');const list=normalized(rules);if(!list.length)throw Error('Добавь хотя бы одно правило.');return {title:name,rules:list};}
export function eligibleGroups(library){return [...(library.catalog?.groups??[]).map((g,i)=>({...GROUPS[i],...g})).filter(g=>g.mode==='direct'&&g.rules.length),...library.custom.map(g=>({...g,category:'Мои группы',mode:'direct',unsupported:0}))];}
export function composeRoutingDraft(library,selected,manual,revision=0){
 const base=normalized(manual),groups=new Map(eligibleGroups(library).map(g=>[g.id,g]));if(!Array.isArray(selected)||new Set(selected).size!==selected.length||selected.some(id=>!groups.has(id)))throw Error('Группа отсутствует или не поддерживается.');
 const all=[...new Set([...base,...selected.flatMap(id=>groups.get(id).rules)])];
 const bytes=new TextEncoder().encode(JSON.stringify({revision,action:{type:'config-propose',value:{exclusions:all}}})).length;
 return {rules:all,duplicates:base.length+selected.reduce((n,id)=>n+groups.get(id).rules.length,0)-all.length,bytes,valid:all.length<=MAX_RULES&&bytes<=MAX_BODY};
}
// Compare membership rather than ordering.
export function routingDraftDiff(previous,next){const before=new Set(previous),after=new Set(next);return {added:next.filter(r=>!before.has(r)),removed:previous.filter(r=>!after.has(r))};}
