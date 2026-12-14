// Browser-only same-origin owner console. No adapter access, persistence or credentials.
// Transport integration: authenticated GET /owner.html (or /) and /owner-ui.mjs;
// JS MIME text/javascript, HTML text/html, no-store; CSP script-src 'self',
// style-src hash of the static inline style (or narrowly allow inline styles),
// connect-src 'self'; preserve all other transport restrictions. Login callback -> /owner.html.
const API = Object.freeze({session:'/api/session',control:'/api/control',action:'/api/action',logout:'/api/logout',diagnostics:'/api/diagnostics',release:'/api/release',tunnelCheck:'/api/tunnel-check',serverPing:'/api/server-ping',serverPingStatus:'/api/server-ping-status',subscriptionFixture:'/api/subscription-fixture'});
const types = new Set(['profile-switch','power','autostart','health-check','select','config-propose','config-apply','exclude-add','exclude-remove','subscription-refresh','subscription-select','subscription-add','subscription-remove']);
const isMembership=t=>t==='subscription-add'||t==='subscription-remove';
const can=(s,type)=>s?.readOnly!==true&&(!Array.isArray(s?.capabilities)||s.capabilities.includes(type));
const statuses = new Set(['pending','unknown','failed','succeeded','proposed']);
const revision = n => Number.isSafeInteger(n)&&n>=0;
const strings = v => Array.isArray(v)&&v.every(x=>typeof x==='string');
const config = v => v&&strings(v.exclusions);
const connectionIssues=new Map([
 ['external',['Вручную','Обнаружен ручной запуск или сторонний туннель. Панель им не управляет. Только чтение.']],
 ['network-pending',['Сбой сети','При последнем запуске сеть ещё не была готова. Проверь сеть и повтори запуск.']],
 ['policy-busy',['Конфликт','При запуске правила маршрутизации были заняты. Проверь маршруты.']],
 ['recovery',['Сбой','Требуется восстановление. До проверки состояния доступно только чтение.']],
 ['launch-failed',['Ошибка','Последний запуск не удался. Проверь диагностику перед повтором.']]
]);
function connectionStatus(o){
 if(o?.connectionIssue)return connectionIssues.get(o.connectionIssue);
 if(o?.retryPending)return ['Повтор','Ожидание автоматического повтора подключения.'];
 if(o?.running)return ['Запущен',''];
 return [o?.running===false?'Выключено':'Неизвестно',''];
}
const observation = v => v&&['running','autostart','healthCheck'].every(k=>typeof v[k]==='boolean')&&strings(v.serverIds)&&strings(v.exclusions)&&(v.selected===null||v.serverIds.includes(v.selected));
function safeMembershipTitle(s) {
  return typeof s === 'string' && s === s.trim() && s.length <= 80 && /[\p{L}\p{N}]/u.test(s) &&
    !/[^\p{L}\p{N}\p{M}\p{So}\p{Zs}.,!&'()+_–—·-]/u.test(s) && !/(?:\bwww\.|\b[a-f0-9]{20,}\b|[A-Za-z0-9_-]{24,}|secret|password|token)/i.test(s);
}
function checkedSnapshot(v){
 const op=v?.lastOperation;
 const o=v?.observed;
 if(o&&Object.hasOwn(o,'connectionIssue')&&(!connectionIssues.has(o.connectionIssue)||o.running!==false||Object.hasOwn(o,'retryPending')||
    (['external','recovery'].includes(o.connectionIssue)&&(v.readOnly!==true||!Array.isArray(v.capabilities)||v.capabilities.length))))throw Error('Некорректное состояние подключения.');
 if(v?.schema!==1||!revision(v.revision)||!(v.observed===null||observation(v.observed))||!(v.lastKnownGood===null||config(v.lastKnownGood))||!(v.proposal===null||(config(v.proposal?.config)&&v.proposal.revision===v.revision))||!(op===null||(op&&revision(op.revision)&&op.revision<=v.revision&&types.has(op.type)&&statuses.has(op.status)&&Object.hasOwn(op,'desired'))))throw new Error('Некорректный ответ контроллера.');
 if(op&&!(op.type==='subscription-add'?op.desired==='add':op.type==='subscription-remove'?typeof op.desired==='string'&&/^[1-9]\d{0,3}$/.test(op.desired)&&Number(op.desired)<=2000:(op.type==='select'||op.type==='profile-switch'||op.type==='subscription-refresh'||op.type==='subscription-select')?typeof op.desired==='string':op.type==='power'||op.type==='autostart'||op.type==='health-check'?typeof op.desired==='boolean':config(op.desired)))throw new Error('Некорректный результат операции.');
 return v;
}
export function observationStatus(state){
 if(!state)return 'unavailable';
 if(state.lastOperation?.status==='pending')return 'pending';
 return state.observed?'observed':'unknown';
}
const messages={400:'Операция отклонена контроллером.',401:'Сеанс истёк. Войди снова.',403:'Доступ отклонён. Войди снова.',409:'Состояние изменилось. Обнови снимок и проверь изменения.'};
function requestError(status){return Object.assign(new Error(messages[status]||'Сервис недоступен. Обнови снимок.'),{status});}

// The CSRF token never leaves this closure except for the protected request header.
// Pure presentation helpers, bundled into the owner UI by the v15 assembler.
export const latencyRoute=o=>({running:o.running,profile:o.connectionProfile??null,node:o.connectedNode??null,label:o.connectedLabel??null,exclusions:[...o.exclusions]});
export const latencyKey=o=>o?.catalogRevision&&Array.isArray(o.serverIds)&&Array.isArray(o.exclusions)?JSON.stringify([o.catalogRevision,latencyRoute(o),o.serverIds]):null;
const timeValid=t=>Number.isSafeInteger(t)&&t>0;
const msValid=m=>Number.isFinite(m)&&m>=0&&m<=7000;
const sampleValid=s=>s&&timeValid(s.at)&&['measured','no-reply','unavailable'].includes(s.status)&&(s.status==='measured'?(msValid(s.ms)&&[1,2].includes(s.attempt)):s.ms===null&&(s.status==='unavailable'?s.attempt===0:s.attempt===2));
export function checkedLatencyView(p,o){
 if(!latencyKey(o)||!['https-observatory-progress','icmp-progress'].includes(p?.kind)||p.catalogRevision!==o.catalogRevision||JSON.stringify(p.connection)!==JSON.stringify(latencyRoute(o))||!['idle','running','complete','failed'].includes(p.status)||!(p.at===null||timeValid(p.at))||!Array.isArray(p.rows)||p.rows.length!==o.serverIds.length||p.total!==o.serverIds.length||!Number.isSafeInteger(p.done)||p.done<0||p.done>p.total||!p.rows.every((r,i)=>{
  if(r?.id!==o.serverIds[i]||!Array.isArray(r.samples)||r.samples.length>8||!r.samples.every(sampleValid)||!(r.lastSuccess===null||(msValid(r.lastSuccess?.ms)&&timeValid(r.lastSuccess?.at))))return false;
  if(['pending','idle'].includes(r.status))return r.ms===null&&r.at===null&&r.attempt===0;
  if(r.status==='retrying')return r.ms===null&&timeValid(r.at)&&r.attempt===1;
  return sampleValid(r);
 }))throw Error('Invalid latency projection');
 return p;
}
export function latencyBadge(r){
 const number=m=>m.toLocaleString('ru-RU',{maximumFractionDigits:1})+' мс';
 if(!r)return {label:'—',tone:'neutral',history:'',hint:'Нет измерений'};
 const label=r.status==='measured'?number(r.ms):r.status==='retrying'?'Повтор…':r.status==='pending'?'Ожидает…':r.status==='no-reply'?'Нет ответа':r.status==='unavailable'?'Недоступно':'—';
 const tone=r.status==='measured'?(r.ms<400?'good':r.ms<1000?'warn':'bad'):r.status==='no-reply'||r.status==='retrying'?'warn':'neutral';
 const samples=r.samples.filter(s=>s.status!=='unavailable'),success=samples.filter(s=>s.status==='measured').length;
 const history=samples.length?samples.map(s=>s.status==='no-reply'?'×':s.ms<250?'▂':s.ms<500?'▃':s.ms<1000?'▅':'▇').join('')+' '+success+'/'+samples.length:'';
 const past=r.lastSuccess&&r.status!=='measured'?' · последний успех: '+number(r.lastSuccess.ms)+' ('+new Date(r.lastSuccess.at).toLocaleString('ru-RU')+')':'';
 return {label:r.status!=='measured'&&r.lastSuccess?label+' · '+number(r.lastSuccess.ms)+' ранее':label,tone,history,hint:(samples.length?'Успешные серии: '+success+' из '+samples.length:'Нет завершённых замеров')+past};
}

const routingFeatures=(()=>{
// Shared browser/server model. A library draft is never an applied VPN policy.
const ROUTING_SOURCE='RoscomVPN Geosite';
const GROUPS=Object.freeze([
 ['category-ru','Россия · сервисы','Сервисы','direct'],['whitelist','Основной список','Сервисы','direct'],['apple','Apple','Сервисы','direct'],['microsoft','Microsoft','Сервисы','direct'],['push','Push-уведомления','Сервисы','direct'],['twitch','Twitch','Сервисы','direct'],['pinterest','Pinterest','Сервисы','direct'],['steam','Steam','Игры','direct'],['epicgames','Epic Games','Игры','direct'],['riot','Riot Games','Игры','direct'],['escapefromtarkov','Escape from Tarkov','Игры','direct'],['faceit','FACEIT','Игры','direct'],['origin','Origin / EA','Игры','direct'],['private','Локальные имена','Сеть','direct'],['youtube','YouTube','Другие правила','proxy'],['telegram','Telegram','Другие правила','proxy'],['github','GitHub','Другие правила','proxy'],['google-play','Google Play','Другие правила','proxy'],['google-deepmind','Google AI','Другие правила','proxy'],['twitch-ads','Twitch · реклама','Другие правила','proxy'],['category-geoblock-ru','Региональные ограничения','Другие правила','proxy'],['category-ads','Реклама','Другие правила','block'],['win-spy','Телеметрия Windows','Другие правила','block'],['torrent','Торренты','Другие правила','block']
].map(([id,title,category,mode])=>Object.freeze({id,title,category,mode})));
const MAX_RULES=1024, MAX_BODY=8192;
const domain=/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const ip=s=>/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(s)&&s.split('.').every(x=>Number(x)<=255);
function routingRule(value){
 if(typeof value!=='string')return null;const s=value.trim().toLowerCase();if(!s||s.length>253)return null;
 if(domain.test(s)||ip(s))return s;
 const [addr,bits,...rest]=s.split('/');if(rest.length||!ip(addr)||!/^(?:[1-9]|[12]\d|3[0-2])$/.test(bits??''))return null;
 const n=addr.split('.').reduce((a,v)=>a*256+Number(v),0),block=2**(32-Number(bits));return n%block===0?s:null;
}
function parseRoutingRules(text){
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
function checkedLibrary(v){
 if(!exact(v,['ticket','catalog','custom','draft'])||!ident(v.ticket)||!Array.isArray(v.custom)||v.custom.length>32)throw Error('Некорректная библиотека.');
 if(v.catalog!==null){const c=v.catalog;if(!exact(c,['revision','updatedAt','groups','changes'])||typeof c.revision!=='string'||!/^[a-f0-9]{40}$/.test(c.revision)||!Number.isSafeInteger(c.updatedAt)||c.updatedAt<=0||!Array.isArray(c.groups)||c.groups.length!==GROUPS.length||!Array.isArray(c.changes)||c.changes.length!==GROUPS.length)throw Error('Некорректный каталог.');
  c.groups.forEach((g,i)=>{if(!exact(g,['id','rules','unsupported'])||g.id!==GROUPS[i].id||!Number.isSafeInteger(g.unsupported)||g.unsupported<0||g.unsupported>65536)throw Error('Некорректная группа.');if(normalized(g.rules).some(r=>!domain.test(r)))throw Error('Некорректные домены.');});
  c.changes.forEach((r,i)=>{if(!exact(r,['id','added','removed'])||r.id!==GROUPS[i].id||![r.added,r.removed].every(x=>Number.isSafeInteger(x)&&x>=0&&x<=MAX_RULES))throw Error('Некорректное обновление.');});
 }
 const ids=new Set();for(const g of v.custom){if(!exact(g,['id','title','rules'])||typeof g.id!=='string'||!/^local-[a-f0-9]{32}$/.test(g.id)||ids.has(g.id)||!cname(g.title)||!g.rules.length)throw Error('Некорректная своя группа.');ids.add(g.id);normalized(g.rules);}
 if(v.draft!==null){if(!exact(v.draft,['selected','manual','baseline','target'])||!Array.isArray(v.draft.selected)||v.draft.selected.length>56||new Set(v.draft.selected).size!==v.draft.selected.length||v.draft.selected.some(id=>!ids.has(id)&&!(v.catalog&&GROUPS.some(g=>g.id===id&&g.mode==='direct'))))throw Error('Некорректный черновик.');normalized(v.draft.manual);normalized(v.draft.baseline);normalized(v.draft.target);}
 return v;
}
function checkedCustomGroup(title,rules){const name=typeof title==='string'?title.trim():'';if(!cname(name))throw Error('Название: от 1 до 64 символов.');const list=normalized(rules);if(!list.length)throw Error('Добавь хотя бы одно правило.');return {title:name,rules:list};}
function eligibleGroups(library){return [...(library.catalog?.groups??[]).map((g,i)=>({...GROUPS[i],...g})).filter(g=>g.mode==='direct'&&g.rules.length),...library.custom.map(g=>({...g,category:'Мои группы',mode:'direct',unsupported:0}))];}
function composeRoutingDraft(library,selected,manual,revision=0){
 const base=normalized(manual),groups=new Map(eligibleGroups(library).map(g=>[g.id,g]));if(!Array.isArray(selected)||new Set(selected).size!==selected.length||selected.some(id=>!groups.has(id)))throw Error('Группа отсутствует или не поддерживается.');
 const all=[...new Set([...base,...selected.flatMap(id=>groups.get(id).rules)])];
 const bytes=new TextEncoder().encode(JSON.stringify({revision,action:{type:'config-propose',value:{exclusions:all}}})).length;
 return {rules:all,duplicates:base.length+selected.reduce((n,id)=>n+groups.get(id).rules.length,0)-all.length,bytes,valid:all.length<=MAX_RULES&&bytes<=MAX_BODY};
}
// Compare membership rather than ordering.
function routingDraftDiff(previous,next){const before=new Set(previous),after=new Set(next);return {added:next.filter(r=>!before.has(r)),removed:previous.filter(r=>!after.has(r))};}

// Browser-only routing workspace. Same v17 library and review contracts.
function mountRoutingLibrary(doc,client,{notice,canEdit,openDraft,canLoad=()=>true,onBusyChange=()=>{}}){
 const $=id=>doc.getElementById(id),root=$('routing-library');if(!root)return {sync(){}};
 const make=(tag,value='',cls='')=>{const n=doc.createElement(tag);n.textContent=value;if(cls)n.className=cls;return n;};
 const buttons=(label,handler,cls='')=>{const b=make('button',label,cls);b.type='button';b.addEventListener('click',handler);return b;};
 const state={library:null,selected:new Set(),loaded:false,busy:false,editId:null,dirty:false,initialized:false,renderKey:null,baseline:null,pendingTarget:null,expanded:new Set()};
 const manual=$('routing-manual'),list=$('routing-group-list'),search=$('routing-group-search'),filter=$('routing-group-filter'),form=$('routing-custom-form');
 const tabs=[...root.querySelectorAll('[data-routing-filter]')];
 function message(value,tone='neutral'){const n=$('routing-library-message');n.textContent=value;n.hidden=!value;n.dataset.tone=tone;}
 function warning(value){const n=$('routing-draft-warning');n.textContent=value;n.hidden=!value;}
 function observed(){return client.snapshot?.observed?.exclusions;}
 function resetDraft(){state.selected=new Set();state.baseline=[...(observed()??[])];manual.value=state.baseline.join('\n');state.initialized=true;state.dirty=true;state.pendingTarget=null;}
 function initialize(){if(!state.library||state.initialized)return;const saved=state.library.draft;if(!saved&&!Array.isArray(observed()))return;state.selected=new Set(saved?.selected??[]);state.baseline=[...(saved?.baseline??observed())];manual.value=(saved?.manual??observed()).join('\n');state.initialized=true;state.dirty=false;state.pendingTarget=saved?.target??null;}
 function adopt(value,initial=false){let previous=state.pendingTarget;if(!initial&&!previous){try{previous=draft().rules;}catch{previous=state.library?.draft?.target??null;}}state.library=checkedLibrary(value);if(initial){state.initialized=false;initialize();}else state.pendingTarget=previous;const known=new Set([...value.custom.map(g=>g.id),...(value.catalog?.groups??[]).map(g=>g.id)]);state.selected=new Set([...state.selected].filter(id=>known.has(id)));for(const id of state.expanded)if(!known.has(id))state.expanded.delete(id);}
 function draft(){if(!state.library)throw Error('Загружаем библиотеку…');if(!state.initialized)throw Error('Нет действующих правил. Обнови состояние.');return composeRoutingDraft(state.library,[...state.selected],parseRoutingRules(manual.value),client.snapshot?.revision??0);}
 function summary(){
  $('routing-selected-count').textContent=String(state.selected.size);const badge=$('routing-draft-state');badge.dataset.state=state.dirty?'dirty':'saved';badge.textContent=!state.initialized?'—':state.dirty?'Не сохранён':state.library?.draft?'Сохранён':'Без изменений';
  let manualRules,candidate;try{manualRules=parseRoutingRules(manual.value);$('routing-manual-count').textContent=state.initialized?String(manualRules.length):'—';candidate=draft();}catch(e){$('routing-manual-count').textContent='—';$('routing-draft-count').textContent='—';$('routing-draft-diff').textContent='—';warning(e.message);$('routing-open-review').disabled=true;$('routing-save-draft').disabled=true;$('routing-accept-recomposition').disabled=true;return;}
  const change=state.pendingTarget===null?null:routingDraftDiff(state.pendingTarget,candidate.rules),pending=Boolean(change&&(change.added.length||change.removed.length));
  $('routing-source-review').hidden=!pending;$('routing-accept-recomposition').disabled=state.busy||!pending||!candidate.valid;
  if(pending){badge.textContent='Требует проверки';badge.dataset.state='dirty';$('routing-source-review-count').textContent=`+${change.added.length} / −${change.removed.length} правил`;const entries=$('routing-source-review-rules');entries.replaceChildren(...change.added.map(r=>make('li','+ '+r)),...change.removed.map(r=>make('li','− '+r)));}else state.pendingTarget=null;
  $('routing-draft-count').textContent=String(candidate.rules.length);const before=observed()??[],next=new Set(candidate.rules),prev=new Set(before),added=candidate.rules.filter(r=>!prev.has(r)).length,removed=before.filter(r=>!next.has(r)).length;
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  if(Array.isArray(observed())&&(same(before,candidate.rules)||same(before,state.library.draft?.target)))state.baseline=[...before];
  const stale=Array.isArray(observed())&&!same(before,state.baseline);
  $('routing-draft-diff').textContent=`+${added} / −${removed}`;$('routing-draft-diff').title=`${candidate.duplicates} дублей исключено`;
  const saveBytes=new TextEncoder().encode(JSON.stringify({revision:client.snapshot?.revision??0,action:{type:'routing-library-draft',ticket:state.library.ticket,selected:[...state.selected],manual:manualRules,baseline:state.baseline}})).length;
  warning(stale?'Правила изменились. Сбрось черновик в «Ручных правилах».':!candidate.valid?'Превышен лимит: 1024 правила или 8 КиБ.':saveBytes>8192?'Черновик превышает 8 КиБ.':'');
  $('routing-open-review').disabled=state.busy||!canEdit()||!candidate.valid||stale||pending||saveBytes>8192||(!added&&!removed);$('routing-save-draft').disabled=state.busy||!canLoad()||!client.sessionExpiresAt||!candidate.valid||stale||pending||saveBytes>8192;
 }
 function editor(g){state.editId=g?.id??null;$('routing-custom-heading').textContent=g?'Редактировать группу':'Своя группа';$('routing-custom-title').value=g?.title??'';$('routing-custom-rules').value=(g?.rules??[]).join('\n');form.hidden=false;$('routing-custom-title').focus();}
 async function operation(fn,success,initial=false){if(state.busy||!client.sessionExpiresAt||!canLoad())return;state.busy=true;message('Загрузка…');sync();onBusyChange();try{const value=await fn();if(!client.sessionExpiresAt)return;adopt(value,initial);state.loaded=true;message(success);return value;}catch(e){message(e.status===409?'Данные изменились. Перечитай черновик.':e.status===401||e.status===403?'Сеанс завершён.':'Операция не выполнена. Перечитай черновик.','bad');}finally{state.busy=false;sync();onBusyChange();}}
 function remove(g){if(!window.confirm(`Удалить группу «${g.title}»? Действующие правила не изменятся.`))return;void operation(()=>client.routingLibrary({type:'routing-library-remove',ticket:state.library.ticket,id:g.id}),'Группа удалена.');}
 function renderGroups(){
  for(const tab of tabs)tab.setAttribute('aria-pressed',String(tab.dataset.routingFilter===filter.value));
  const key=JSON.stringify([state.library?.ticket,search.value,filter.value,state.busy,canLoad(),[...state.selected]]);if(state.renderKey===key)return;state.renderKey=key;
  if(!state.library){list.replaceChildren(make('p',client.snapshot?.readOnly?'Только чтение':'Загрузка групп…','mini-note'));return;}
  const c=state.library.catalog,custom=state.library.custom.map(g=>({...g,category:'Мои группы',mode:'direct',unsupported:0})),upstream=(c?.groups??[]).map((g,i)=>({...GROUPS[i],...g}));
  const query=search.value.trim().toLowerCase(),f=filter.value;const groups=[...custom,...upstream].filter(g=>(f==='all'||f==='selected'&&state.selected.has(g.id)||f==='custom'&&g.id.startsWith('local-')||f==='direct'&&g.mode==='direct'&&(g.rules.length||state.selected.has(g.id)))&&(!query||`${g.title} ${g.id} ${g.category}`.toLowerCase().includes(query)||g.rules.some(r=>r.includes(query))));
  const sections=new Map();
  for(const g of groups){
   const category=g.mode==='direct'?g.category:g.mode==='proxy'?'Через VPN · справочно':'Блокировка · справочно';
   if(!sections.has(category)){const section=make('section','','routing-category');section.append(make('h3',category));sections.set(category,section);}
   const row=make('article','','routing-group'),top=make('div','','routing-group-top'),label=make('label','','routing-check'),box=doc.createElement('input');row.dataset.group=g.id;box.type='checkbox';box.checked=state.selected.has(g.id);const available=g.mode==='direct'&&(g.rules.length>0||box.checked);row.dataset.available=String(available);box.disabled=state.busy||!canLoad()||!available;
   box.addEventListener('change',()=>{if(box.checked)state.selected.add(g.id);else state.selected.delete(g.id);state.dirty=true;summary();if(filter.value==='selected')renderGroups();});
   label.append(box,make('strong',g.title));top.append(label,make('span',String(g.rules.length),'routing-meta'));
   const body=make('div','','routing-group-body'),toggle=buttons('Состав ›',()=>{body.hidden=!body.hidden;toggle.setAttribute('aria-expanded',String(!body.hidden));toggle.textContent=body.hidden?'Состав ›':'Свернуть ⌃';if(body.hidden)state.expanded.delete(g.id);else state.expanded.add(g.id);},'routing-group-toggle');
   body.hidden=!state.expanded.has(g.id);toggle.textContent=body.hidden?'Состав ›':'Свернуть ⌃';toggle.setAttribute('aria-expanded',String(!body.hidden));toggle.setAttribute('aria-label',`Состав группы ${g.title}`);top.append(toggle);row.append(top,body);
   if(g.mode!=='direct')body.append(make('p','Действие не поддерживается happ-cli.','mini-note'));else if(!g.rules.length)body.append(make('p','Нет доменных правил.','mini-note'));
   if(g.rules.length){const ul=make('ul','','bounded');for(const r of g.rules)ul.append(make('li',r,'mono'));body.append(ul);}
   if(g.unsupported)body.append(make('p',`${g.unsupported} неподдерживаемых записей`,'mini-note'));
   if(g.id.startsWith('local-')){const controls=make('div','','routing-group-actions'),edit=buttons('Редактировать',()=>editor(g),'ghost'),del=buttons('Удалить',()=>remove(g),'ghost');edit.disabled=del.disabled=state.busy||!canLoad();controls.append(edit,del);body.append(controls);}else{const change=c.changes.find(x=>x.id===g.id);if(change&&(change.added||change.removed))body.append(make('small',`Обновление: +${change.added} / −${change.removed}`,'mini-note'));}
   sections.get(category).append(row);
  }
  const scroll=list.scrollTop;list.replaceChildren(...(sections.size?[...sections.values()]:[make('p',query?'Ничего не найдено.':f==='selected'?'Нет выбранных групп.':f==='custom'?'Нет своих групп.':'Нет доступных групп.','mini-note')]));list.scrollTop=scroll;
 }
 function setFilter(value){filter.value=value;list.scrollTop=0;renderGroups();}
 function sync(){const session=Boolean(client.sessionExpiresAt);if(!session){state.library=null;state.loaded=false;state.initialized=false;state.renderKey=null;state.baseline=null;state.pendingTarget=null;state.selected.clear();state.expanded.clear();manual.value='';list.replaceChildren();form.hidden=true;$('routing-source-review').hidden=true;$('routing-source-review-rules').replaceChildren();$('routing-custom-title').value='';$('routing-custom-rules').value='';message('');warning('');root.hidden=true;return;}root.hidden=false;initialize();
  const c=state.library?.catalog;$('routing-source-meta').textContent=c?`${c.groups.length} групп · ${new Date(c.updatedAt).toLocaleString('ru-RU')} · ${c.revision.slice(0,8)}`:'Каталог не загружен';
  $('routing-refresh-library').disabled=state.busy||!canLoad();$('routing-reload-library').disabled=state.busy||!canLoad();$('routing-add-custom').disabled=state.busy||!state.library||!canLoad();$('routing-reset-draft').disabled=state.busy||!canLoad()||!observed();$('routing-custom-save').disabled=state.busy||!canLoad();manual.disabled=state.busy||!canLoad();renderGroups();summary();
  if(!canLoad())$('routing-accept-recomposition').disabled=true;
  if(!state.loaded&&!state.busy&&canLoad()&&doc.defaultView?.location.hash==='#routing'){state.loaded=true;void operation(()=>client.routingLibrary(),'',true);}
 }
 $('routing-reload-library').addEventListener('click',()=>{if(state.dirty&&!window.confirm('Заменить текущий черновик сохранённым?'))return;void operation(()=>client.routingLibrary(),'',true);});
 $('routing-refresh-library').addEventListener('click',()=>void operation(()=>client.routingLibrary('refresh'),'RoscomVPN обновлён.',!state.library));
 $('routing-add-custom').addEventListener('click',()=>editor(null));$('routing-custom-cancel').addEventListener('click',()=>{form.hidden=true;});
 form.addEventListener('submit',async e=>{e.preventDefault();if(!state.library||state.busy)return;try{const group=checkedCustomGroup($('routing-custom-title').value,parseRoutingRules($('routing-custom-rules').value));const result=await operation(()=>client.routingLibrary({type:'routing-library-put',ticket:state.library.ticket,id:state.editId,...group}),'Группа сохранена.');if(result){form.hidden=true;setFilter('custom');search.value='';state.renderKey=null;renderGroups();}}catch(e){message(e.message,'bad');}});
 $('routing-accept-recomposition').addEventListener('click',()=>{if($('routing-accept-recomposition').disabled)return;state.pendingTarget=null;state.dirty=true;summary();});
 $('routing-reset-draft').addEventListener('click',()=>{if((state.dirty||state.pendingTarget)&&!window.confirm('Заменить черновик действующими правилами?'))return;resetDraft();renderGroups();summary();});manual.addEventListener('input',()=>{state.dirty=true;summary();});search.addEventListener('input',()=>{list.scrollTop=0;renderGroups();});filter.addEventListener('change',()=>setFilter(filter.value));for(const tab of tabs)tab.addEventListener('click',()=>setFilter(tab.dataset.routingFilter));
 async function save(){try{const manualRules=parseRoutingRules(manual.value),candidate=draft();if($('routing-save-draft').disabled||!candidate.valid)throw Error('Черновик требует проверки.');const result=await operation(()=>client.routingLibrary({type:'routing-library-draft',ticket:state.library.ticket,selected:[...state.selected],manual:manualRules,baseline:state.baseline}),'');if(result){state.dirty=false;summary();}return result?candidate:null;}catch(e){message(e.message,'bad');return null;}}
 $('routing-save-draft').addEventListener('click',()=>void save());$('routing-open-review').addEventListener('click',async()=>{if(!canEdit()||$('routing-open-review').disabled)return;const revision=client.snapshot?.revision,candidate=await save();if(candidate&&canEdit()&&client.snapshot?.revision===revision)openDraft(candidate.rules);else if(candidate)message('Состояние изменилось. Проверь разницу.','bad');});
 doc.defaultView?.addEventListener('hashchange',()=>{if(doc.body.dataset.route==='routing'||doc.defaultView.location.hash==='#routing')sync();});
 return {sync,get busy(){return state.busy;}};
}

return {checkedLibrary,mountRoutingLibrary};
})();

export function createOwnerClient(fetcher=globalThis.fetch.bind(globalThis),now=Date.now){
 let session=null,state=null,busy=false,refreshing=null;
 const reads=new Map();
 const clear=()=>{state=null;session=null;reads.clear();};
 const expire=()=>{if(session&&now()>=session.expiresAt)clear();};
 async function request(path,method='GET',body){
  const headers={},owner=session;
  if(method==='POST'){
   const cancelFailover=path===API.action&&body?.action?.type==='failover'&&body.action.value?.command==='disable';
   if(path!==API.logout&&!cancelFailover&&(!state||(state.readOnly===true&&!(path===API.action&&body?.action?.type==='profile-preview'))||state.lastOperation?.status==='pending'))throw Error('Действия недоступны. Обнови снимок.');
   if(path===API.logout||path===API.action&&(types.has(body?.action?.type)||body?.action?.type==='mode-select'))reads.clear();
   if(['maintenance-stage','web-update-select','cli-update-select'].includes(body?.action?.type)){
    for(const key of ['/api/maintenance','/api/web-update','/api/cli-update'])reads.delete(key);
   }
   headers['x-csrf-token']=session.csrfToken;
   if(body!==undefined)headers['content-type']='application/json';
  }
  const res=await fetcher(path,{method,headers,credentials:'same-origin',cache:'no-store',redirect:'error',...(body===undefined?{}:{body:JSON.stringify(body)})});
  if(owner!==session)throw Error('Сеанс изменился.');
  if(!res.ok&&!(path===API.action&&res.status===422))throw requestError(res.status);
  const data=await res.json();
  if(owner!==session)throw Error('Сеанс изменился.');
  return {status:res.status,data};
 }
 // Section reads neither reserve the writer nor survive a new observation.
 async function section(path,validate,method='GET'){
  requireSession();
  if(busy)throw Error('Дождись ответа.');
  if(reads.has(path))return reads.get(path);
  const owner=session,basis=state;
  const result=request(path,method).then(({data,status})=>{
   requireSession();
   if(owner!==session||basis!==state||reads.get(path)!==result)throw Error('Снимок изменился.');
   return validate(data,status);
  }).catch(e=>{if(owner===session&&(e.status===401||e.status===403))clear();throw e;})
    .finally(()=>{if(reads.get(path)===result)reads.delete(path);});
  reads.set(path,result);return result;
 }
 async function exclusive(fn){
  if(busy)throw new Error('Дождись ответа.');
  busy=true;
  try{return await fn();}finally{busy=false;}
 }
 function requireSession(){expire();if(!session)throw requestError(401);}
 function handleFailure(error){state=null;if(error.status===401||error.status===403)clear();throw error;}
 return Object.freeze({
  get snapshot(){expire();return state;},get sessionExpiresAt(){expire();return session?.expiresAt??null;},
  async refresh(){
   if(refreshing)return refreshing;
   refreshing=exclusive(async()=>{
   const prior=session;
   clear();
   try{
    const {data}=await request(API.session);
    if(typeof data?.csrfToken!=='string'||!data.csrfToken||!Number.isSafeInteger(data.expiresAt)||data.expiresAt<=now())throw requestError(401);
    if(prior&&prior.csrfToken!==data.csrfToken)throw requestError(401);
    session={csrfToken:data.csrfToken,expiresAt:data.expiresAt};
    const result=checkedSnapshot((await request(API.control)).data);requireSession();state=result;return state;
   }catch(e){return handleFailure(e);}
   }).finally(()=>{refreshing=null;});
   return refreshing;
  },
  async previewProfile(number){return exclusive(async()=>{
   requireSession();const ticket=state?.observed?.catalogRevision;
   if(!state?.observed?.profileNavigation||!Number.isSafeInteger(number)||number<1||number>2000)throw Error('Недоступно');
   try{
    const {data}=await request(API.action,'POST',{revision:state.revision,action:{type:'profile-preview',value:{number,ticket}}});
    requireSession();
    if(data?.number!==number||data.ticket!==ticket||!strings(data.serverIds)||!strings(data.serverLabels)||
       data.serverIds.length!==data.serverLabels.length||!data.serverIds.every((v,i)=>v===`node-${i+1}`))throw Error('Список устарел');
    return data;
   }catch(e){if(e.status===401||e.status===403)clear();throw e;}
  });},
  async act(action,expectedRevision){return exclusive(async()=>{
   requireSession();
   if(state?.readOnly===true)throw new Error('Режим только чтения.');
   if(!state||observationStatus(state)!=='observed'||state.revision!==expectedRevision)throw new Error('Снимок устарел или не подтверждён.');
   if(!action||!types.has(action.type)||!can(state,action.type)||(isMembership(action.type)&&!(Array.isArray(state.capabilities)&&state.capabilities.includes(action.type))))throw new Error('Недопустимое действие.');
   if(action.type==='select'&&!state.observed.serverIds.includes(action.id))throw new Error('Сервера нет в списке.');
   if(action.type==='config-apply'&&(!state.proposal||state.proposal.revision!==action.proposalRevision))throw new Error('Предложение устарело.');
   if(new TextEncoder().encode(JSON.stringify({revision:expectedRevision,action})).length>8192)throw new Error('Запрос превышает 8 КиБ. Сократи список.');
   try{
    const {data,status}=await request(API.action,'POST',{revision:expectedRevision,action});
    const result=checkedSnapshot(data);
    if(isMembership(action.type)) {const op=result.lastOperation;
      if(op?.type!==action.type || !['succeeded','failed','unknown'].includes(op.status) || op.desired!==(action.type==='subscription-add'?'add':String(action.value.number)) || op.revision!==result.revision || result.revision<=expectedRevision) throw Error('Некорректный результат операции.');}
    if((status===422)!==['failed','unknown'].includes(result.lastOperation?.status))throw new Error('Некорректный результат операции.');
    requireSession();state=result;return state;
   }catch(e){return handleFailure(e);}
  });},
  async subscriptionFixture(action,expectedRevision){return exclusive(async()=>{
   requireSession();if(state?.subscriptionFixtureAvailable!==true||state.readOnly===true)throw Error('Fixture unavailable');
   if(action!==undefined&&(!['subscription-prepare','subscription-publish','subscription-rollback'].includes(action?.type)||!revision(expectedRevision)))throw Error('Invalid fixture action');
   try{const {data,status}=action===undefined?await request(API.subscriptionFixture):await request(API.action,'POST',{revision:expectedRevision,action});requireSession();
    const valid=v=>v&&Number.isSafeInteger(v.profiles)&&v.profiles>0&&Number.isSafeInteger(v.active)&&v.active>0&&v.active<=v.profiles&&Array.isArray(v.selectors)&&v.selectors.length>0&&v.usableServers===v.selectors.length&&v.selectors.every((n,i)=>Number.isSafeInteger(n)&&n>0&&(!i||n>v.selectors[i-1]));
    if(status!==200||data?.fixtureOnly!==true||!revision(data.revision)||!valid(data.current)||!data.current.selectors.includes(data.current.selector)||!(data.proposal===null||valid(data.proposal))||typeof data.rollbackAvailable!=='boolean')throw Error('Invalid fixture generation');return data;
   }catch(e){if(e.status===401||e.status===403)clear();throw e;}
  });},
  async failover(value){
   requireSession();if(!state||state.readOnly||!state.observed?.profileNavigation)throw Error('Недоступно');
   const {data,status}=await request(API.action,'POST',{revision:state.revision,action:{type:'failover',value}});
   requireSession();if(status!==200||typeof data?.enabled!=='boolean'||!revision(data.revision))throw Error('Нет подтверждения');
   if(value.command==='disable'&&data.disabled===true&&data.enabled===false)return data;
   if(!Array.isArray(data.rows)||!Array.isArray(data.profiles)||!Array.isArray(data.history)||typeof data.ticket!=='string'||!['reserve','auto'].includes(data.strategy))throw Error('Ответ устарел');
   return data;
  },
  async connectionModeSettings(action){return exclusive(async()=>{
   requireSession();if(!state||state.readOnly===true||observationStatus(state)!=='observed'||!['tun','proxy'].includes(state.observed?.connectionMode))throw Error('Mode settings unavailable');
   const contract=browserModeSettingsContract(),req=contract.request(action);
   try{const {data,status}=await request(API.action,'POST',{revision:state.revision,action});requireSession();if(status!==200)throw Error('Mode settings unavailable');return contract.result(data,req);}
   catch(e){if(e.status===401||e.status===403)clear();else if(req.op==='mode-select')state=null;throw e;}
  });},
  diagnostics:()=>section(API.diagnostics,data=>{
   if(data?.mode!=='read-only'||!Number.isFinite(Date.parse(data.sampledAt)))throw Error('Invalid diagnostics');return data;
  }),
  async stageMaintenance(channel,version){return exclusive(async()=>{requireSession();try{const {data,status}=await request(API.action,'POST',{revision:0,action:{type:'maintenance-stage',channel,version}});requireSession();if(status!==200)throw Error('Invalid stage response');checkedStageReceipt(data,channel,version);return data;}catch(e){if(e.status===401||e.status===403)clear();throw e;}});},
  async webUpdate(action,from){
   if(action===undefined)return section('/api/web-update',(data,status)=>{if(status!==200)throw Error('Invalid web update response');return checkedWebUpdateStatus(data);});
   return exclusive(async()=>{requireSession();try{const {data,status}=await request(API.action,'POST',{revision:0,action});requireSession();if(status!==202)throw Error('Invalid web update response');return checkedWebUpdateReceipt(data,action,from);}catch(e){if(e.status===401||e.status===403)clear();throw e;}});
  },
  async cliUpdate(action){
   if(action===undefined)return section('/api/cli-update',(data,status)=>{if(status!==200)throw Error('Update response rejected');return checkedCliUpdateStatus(data);});
   return exclusive(async()=>{requireSession();try{const {data,status}=await request(API.action,'POST',{revision:0,action});requireSession();if(status!==202)throw Error('Update response rejected');return checkedCliUpdateReceipt(data,action);}catch(e){if(e.status===401||e.status===403)clear();throw e;}});
  },
  maintenance:()=>section('/api/maintenance',data=>{maintenanceLabels(data);checkedMaintenanceDownloads(data.downloads);return data;}),
  release:()=>section(API.release,data=>{
   if(!/^v\d+\.\d+\.\d+$/.test(data?.installed)||!/^v\d+\.\d+\.\d+$/.test(data?.version)||!['up-to-date','update-available','installed-newer'].includes(data?.status)||data.applied!==false)throw Error('Некорректный ответ проверки версии.');return data;
  }),
  async prepareRelease(version){return exclusive(async()=>{
   requireSession();if(!state||state.readOnly===true||!/^v\d+\.\d+\.\d+$/.test(version))throw Error('Нет подтверждённой версии.');
   try{const {data,status}=await request(API.action,'POST',{revision:state.revision,action:{type:'release-prepare',version}});requireSession();if(status!==200||data?.version!==version||data.integrityVerified!==true||data.authenticityVerified!==false||data.applied!==false||!/^[a-f0-9]{64}$/.test(data.sha256)||!/^[a-f0-9]{64}$/.test(data.binarySha256))throw Error('Некорректная проверка релиза.');return data;}catch(e){if(e.status===401||e.status===403)clear();throw e;}
  });},
  async routingLibrary(action){return exclusive(async()=>{requireSession();try{const result=action===undefined?await request('/api/routing-library'):action==='refresh'?await request('/api/routing-refresh','POST'):await request(API.action,'POST',{revision:state?.revision??0,action});requireSession();return routingFeatures.checkedLibrary(result.data);}catch(e){if(e.status===401||e.status===403)clear();throw e;}});},
  async serverPing(mode='start'){
   requireSession();const o=state?.observed,key=latencyKey(o);if(!key)throw Error('Catalog unavailable');
   try{const {data}=await request(mode==='start'?API.serverPing:API.serverPingStatus,'POST');requireSession();if(latencyKey(state?.observed)!==key)throw Error('Catalog changed');return checkedLatencyView(data,o);}catch(e){if(e.status===401||e.status===403)clear();throw e;}
  },
  tunnelCheck:()=>section(API.tunnelCheck,data=>{
   const o=state?.observed;
   if(data?.kind!=='https-204'||(o?.profileNavigation&&data.ticket!==o.catalogRevision)||!['measured','unknown','unavailable'].includes(data.status)||!Number.isSafeInteger(data.at)||
      (data.status==='measured'?(!o?.running||!Number.isSafeInteger(data.ms)||data.ms<0||typeof data.selected!=='string'||data.selected!==(o.connectedNode??o.selected)):data.ms!==null))throw Error('Invalid measurement');
   return data;
  },'POST'),
  async logout(){return exclusive(async()=>{
   requireSession();
   try{const {data}=await request(API.logout,'POST');if(data?.ok!==true)throw new Error('Выход не подтверждён.');clear();}
   catch(e){return handleFailure(e);}
  });}
 });
}
const ipv4=s=>/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(s)&&s.split('.').every(x=>Number(x)<=255);
export function parseExclusions(text){
 const list=text.split(/\r?\n/).map(v=>v.trim().toLowerCase()).filter(Boolean);
 if(list.length>1024||new Set(list).size!==list.length)throw new Error('Не более 1024 уникальных правил.');
 for(const [i,rule] of list.entries()){
  const cidr=rule.split('/');
  const valid=cidr.length===2?ipv4(cidr[0])&&/^(?:0|[1-9]\d?)$/.test(cidr[1])&&Number(cidr[1])<=32:ipv4(rule)||/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(rule);
  if(rule.length>253||!valid)throw new Error(`Правило №${i+1}: нужен домен, IPv4 или IPv4/CIDR.`);
 }
 return list;
}
// Import only a plain list; merge into a local draft and never apply on import.
export function mergeRuleImport(draft,text){
 if(typeof text!=='string'||new TextEncoder().encode(text).length>65536)throw Error('Файл превышает 64 КиБ.');
 const entries=text.split(/\r?\n/).map(v=>v.split('#',1)[0].trim()).filter(Boolean).map(v=>v.startsWith('domain:')?v.slice(7):v);
 if(!entries.length)throw Error('Файл не содержит правил.');
 const existing=parseExclusions(draft),incoming=parseExclusions([...new Set(entries.map(v=>v.toLowerCase()))].join('\n'));
 const merged=parseExclusions([...new Set([...existing,...incoming])].join('\n'));
 if(merged.some(v=>v.endsWith('/0')))throw Error('Маршрут по умолчанию не допускается.');
 if(new TextEncoder().encode(JSON.stringify({revision:0,action:{type:'config-propose',value:{exclusions:merged}}})).length>8100)throw Error('Список слишком большой для одного предложения.');
 return {rules:merged,added:merged.length-existing.length};
}
export const exclusionDiff=(before,after)=>({added:after.filter(v=>!before.includes(v)),removed:before.filter(v=>!after.includes(v))});
// Historical observations of the active connection only. Numeric selectors
// are not persistent endpoint identities and never drive selection.
export function recordTunnelHistory(previous,result){
 if(!Array.isArray(previous)||result?.kind!=='https-204'||result.status!=='measured'||!Number.isSafeInteger(result.ms)||result.ms<0||!Number.isSafeInteger(result.at)||typeof result.selected!=='string'||!/^node-[a-zA-Z0-9_-]{1,90}$/.test(result.selected))return previous;
 const sample={selected:result.selected,at:result.at,ms:result.ms};
 return [sample,...previous.filter(v=>v.selected!==sample.selected||v.at!==sample.at)].sort((a,b)=>b.at-a.at).slice(0,60);
}
export function displayServerRows(observed,{query='',protocol='',country='',sort='index',metadata=[]}={}){
 const byId=new Map(metadata.map(r=>[r.id,r]));
 const rows=(observed?.serverIds??[]).map((id,i)=>{const label=observed?.serverLabels?.[i]??id;const proto=/ · ([a-z0-9-]+)$/.exec(label)?.[1]??'';return {id,label,protocol:proto,index:i,countryHint:byId.get(id)?.countryHint??null};});
 const names=['ru','en'].map(locale=>new Intl.DisplayNames([locale],{type:'region',fallback:'none'}));
 const q=query.trim().toLocaleLowerCase();return rows.filter(r=>(!protocol||r.protocol===protocol)&&(!country||(country==='unknown'?r.countryHint===null:r.countryHint===country))&&(!q||`${r.id} ${r.label} ${r.countryHint??''} ${r.countryHint?names.map(n=>n.of(r.countryHint)??'').join(' '):''}`.toLocaleLowerCase().includes(q))).sort((a,b)=>sort==='name'?a.label.localeCompare(b.label)||a.index-b.index:a.index-b.index);
}
const labels={'profile-switch':'Смена сервера',power:'Клиент VPN',autostart:'Автозапуск','health-check':'Health check',select:'Сервер','config-propose':'Предложение правил','config-apply':'Применение правил','exclude-add':'Добавление правила','exclude-remove':'Удаление правила','subscription-refresh':'Обновление подписки','subscription-select':'Выбор подписки','subscription-add':'Добавление подписки','subscription-remove':'Удаление подписки'};
const statusLabels={pending:'В процессе',unknown:'Результат неизвестен',failed:'Не подтверждено',succeeded:'Подтверждено',proposed:'Предложено · не применено'};
const boolLabel=v=>v===true?'Включено':v===false?'Выключено':'Неизвестно';
const formatTime=ms=>new Date(ms).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit',second:'2-digit'});

// Old HTTPS-only samples must not qualify a server for the two-API filter.
const foPair=r=>timeValid(r?.at)&&typeof r.api==='boolean'&&typeof r.telegram==='boolean';
const foWorking=r=>foPair(r)&&r.status==='ok'&&r.api&&r.telegram;
const foRank=r=>Number.isSafeInteger(r?.priority)&&r.priority>0?r.priority:null;
const foTime=at=>new Date(at*1000).toLocaleString('ru-RU');
const foApis=r=>`OpenAI ${r.api?'✓':'×'} · Telegram ${r.telegram?'✓':'×'}`;
function foMeasurement(r){
 if(!r)return '';
 if(r.status==='unsupported')return 'Проверка не поддерживается';
 if(!foPair(r)||!['ok','failed'].includes(r.status))return 'Нет данных по двум API';
 if(!foWorking(r))return foApis(r)+' · сбой';
 return foApis(r)+(Number.isFinite(r.ms)&&r.ms>=0?` · ${r.ms} мс`:'');
}
const foReasons=new Map([
 ['openai','Сбой проверки OpenAI'],['telegram','Сбой проверки Telegram'],['both','Сбой проверок OpenAI и Telegram'],
 ['https','Не прошла проверка HTTPS'],['retry','Повторные сбои запуска']
]);
function foEndpoint(pair){
 if(!Array.isArray(pair)||!Number.isSafeInteger(pair[0])||!/^node-[1-9]\d{0,3}$/.test(pair[1]))return '—';
 return `Подписка ${pair[0]} · сервер ${pair[1].slice(5)}`;
}
function foHint(f,o){
 if(f.enabled&&f.limited===true)return 'Пауза для защиты от циклов: 3 переключения за 30 минут, включая откаты.';
 if(o.pendingApply)return 'Автосмена приостановлена до применения списка серверов.';
 const automatic=f.strategy==='auto';
 if(!f.selectable)return 'Нет резерва. '+(automatic?'Отметь подписку с другими серверами.':'Добавь другой сервер в избранное.');
 if(!f.enabled)return 'Ручной режим. Сервер не сменится без тебя.';
 if(!o.running)return o.retryPending?'Ожидаем повторного запуска.':'Клиент остановлен. Автосмена его не запустит.';
 return (automatic?'Разрешённые подписки':'Только избранные')+(f.misses?' · сбоев подряд: '+f.misses+'/3':' · при сбое проверим замену');
}

export function mountOwnerUi(doc,client=createOwnerClient()){
 const $=id=>doc.getElementById(id), text=(id,v)=>{$(id).textContent=v;};
 let preview=null,checkedBasis=null,checkedAt=0,verified=false;
 let fo=null,foReading=false,foWriting=false,foEpoch=0,foWhen=0,foSign='',foError=false;
 function foPage(){return browsing()?.number||client.snapshot?.observed?.selectedProfile||0;}
 function foCurrent(){const o=client.snapshot?.observed;return fo&&foEligible()&&fo.ticket===o.catalogRevision&&fo.number===foPage()?fo:null;}
 function foEligible(){const s=client.snapshot;return !s?.readOnly&&['proxy','tun'].includes(s?.observed?.connectionMode)&&s.observed.profileNavigation===true&&typeof client.failover==='function';}
 function foButtons(){
  if(!$('fo-card'))return;
  const ok=foEligible(),f=foCurrent(),sw=$('fo-switch'),o=client.snapshot?.observed;
  $('fo-card').hidden=!ok;$('fo-tools').hidden=!ok||!f;
  $('fo-health').hidden=$('fo-settings').hidden=!f;
  if(!ok)return;
  text('fo-title','Автосмена · '+(o.connectionMode==='proxy'?'Proxy':'TUN'));
  const frozen=busy||foWriting||foError||!!o.pendingApply;
  sw.disabled=foWriting||(!foError&&!f?.enabled&&(frozen||!f?.selectable));
  if(foError||!f){
   sw.removeAttribute('role');sw.removeAttribute('aria-checked');sw.removeAttribute('aria-labelledby');
   sw.setAttribute('aria-label',foError?'Выключить автосмену сервера':'Автосмена сервера: нет данных');
  }else{
   sw.removeAttribute('aria-label');sw.setAttribute('role','switch');sw.setAttribute('aria-labelledby','fo-title');
   sw.setAttribute('aria-checked',String(f.enabled));
  }
  sw.textContent=foWriting?'Сохраняю…':foError?'Выключить':!f?'—':f.enabled?'Вкл.':'Выкл.';
  $('fo-strategy').disabled=!f||frozen;
  for(const control of $('fo-profiles').querySelectorAll('input,button'))control.disabled=frozen;
  const hit=f?.rows.find(r=>r.id===$('node-select').value);
  $('fo-favorite').disabled=!hit||frozen;$('fo-favorite').setAttribute('aria-pressed',String(!!hit?.favorite));
  text('fo-favorite',hit?.favorite?'★ Убрать из избранного':'☆ В избранное');
  const promote=$('fo-promote');promote.hidden=!hit?.favorite||!(foRank(hit)>1);promote.disabled=promote.hidden||frozen;
  $('fo-scan').disabled=frozen||!f||!o.running||!f.rows.length;
  text('fo-scan',f?.scan?.active?'Остановить проверку':'Проверить API');
 }
 function foProfiles(f){
  const list=$('fo-profiles'),labels=diagnostic?.subscriptions?.refreshTicket===f.ticket?diagnostic.subscriptions.profiles:[];
  const key=JSON.stringify([f.profiles,labels.map(p=>p.title)]);
  if(list.dataset.basis===key)return;
  const titles=new Map(labels.map(p=>[p.number,p.title]));
  const ordered=[...f.profiles].sort((a,b)=>(foRank(a)??Infinity)-(foRank(b)??Infinity));
  list.dataset.basis=key;list.replaceChildren();
  for(const p of ordered){
   const row=make('div','','fo-profile'),label=make('label',''),input=make('input','');
   const title=titles.get(p.number)||'Подписка '+p.number,rank=p.allowed&&foRank(p);
   row.dataset.number=p.number;input.type='checkbox';input.checked=p.allowed;
   input.addEventListener('change',()=>{input.checked=p.allowed;void foSet('profile',{number:p.number});});
   label.append(input);if(rank)label.append(make('strong',rank+'.'));
   label.append(make('span',title));row.append(label);
   if(rank>1){
    const first=make('button','↑ Первой');first.type='button';
    first.setAttribute('aria-label','Поставить первой подписку «'+title+'»');
    first.addEventListener('click',()=>void foSet('promote-profile',{number:p.number}));row.append(first);
   }
   list.append(row);
  }
 }
 function foShow(){
  const f=foCurrent();
  if(f?.strategy==='auto')foProfiles(f);
  foButtons();if(!foEligible())return;
  if(foError){text('fo-hint','Состояние неизвестно. Можно отправить команду выключения.');return;}
  if(!f){text('fo-hint','Читаем настройку…');return;}
  const automatic=f.strategy==='auto',o=client.snapshot.observed;
  const h=f.health,health=$('fo-health');
  if(foPair(h)){
   const pair=make('strong',foApis(h));pair.dataset.tone=h.api&&h.telegram?'good':'warn';
   health.replaceChildren(pair,make('span','Последняя проверка · '+foTime(h.at)));
  }else health.textContent='OpenAI и Telegram · нет данных';
  text('fo-hint',foHint(f,o));
  $('fo-strategy').value=f.strategy;$('fo-profiles').hidden=!automatic;
  const order=automatic?'Подписки — в порядке выбора. В каждой сначала избранные по приоритету, затем остальные по скорости.':'Только избранные из всех подписок, в порядке ★ 1, ★ 2 и далее.';
  text('fo-order',order+(f.enabled?' Смена способа подбора выключит автосмену.':''));
  const last=f.lastGood?' · Последний рабочий: '+foEndpoint([f.lastGood.number,f.lastGood.id]):'';
  text('fo-pool','Избранных во всех подписках: '+f.favorites+last);
  const history=$('fo-history');history.replaceChildren();
  if(!f.history.length)history.textContent='Автоматических переключений пока нет.';
  for(const it of f.history){
   const rollback=it.reason==='rollback',line=make('div',''),from=foEndpoint(it.source),to=foEndpoint(it.target);
   const why=foReasons.get(rollback?it.cause:it.reason);
   const status=make('strong',rollback?'Откат':why?'Переключено':'Статус неизвестен');
   status.dataset.tone=rollback?'warn':'neutral';
   line.append(make('time',foTime(it.at)),status,make('span',why||'Причина не указана'),
    make('span',rollback?`Попытка: ${to}. Возврат: ${from}.`:`${from} → ${to}`));
   history.append(line);
  }
  text('fo-results',(f.scan?.active?'Проверено '+f.scan.done+' / '+f.scan.total+' · ':'')+'Доступны OpenAI и Telegram: '+f.rows.filter(x=>foWorking(x.result)).length+' из '+f.rows.length+' за 30 мин.');
 }
 function applyFo(result){
  const o=client.snapshot?.observed;
  if(result.ticket!==o?.catalogRevision){if(!busy&&!dialog.open&&o)void refresh();return;}
  if(result.number!==foPage())return;fo=result;foError=false;foWhen=Date.now();
  const sig=JSON.stringify([result.ticket,result.number,result.rows]);foShow();
  if(sig!==foSign){foSign=sig;renderServers(o);syncControls();}
 }
 function foUnavailable(){
  const stale=!!fo;fo=null;foSign='';foError=true;
  if(stale&&foEligible()){renderServers(client.snapshot.observed);syncControls();}
  else foShow();
 }
 async function readFo(force=false){
  if(!foEligible()||foWriting||foReading||doc.hidden||busy||!client.sessionExpiresAt)return;
  if(!force&&Date.now()-foWhen<(fo?.scan?.active?4000:15000))return;
  const epoch=foEpoch;foReading=true;foWhen=Date.now();
  try{const r=await client.failover({command:'read',page:foPage()});if(epoch===foEpoch&&foEligible())applyFo(r);}
  catch{if(epoch===foEpoch)foUnavailable();}
  finally{foReading=false;}
 }
 async function foSet(command,extra={}){
  const f=foCurrent();if((command!=='disable'&&(!f||foError))||foWriting||!foEligible())return;
  foEpoch++;foWriting=true;foButtons();
  try{
   const r=await client.failover(command==='disable'?{command}:{command,page:foPage(),revision:f.revision,ticket:f.ticket,...extra});
   if(command==='disable'){if(r.enabled!==false)throw Error();fo=f?{...f,revision:r.revision,enabled:false,misses:0,health:null}:null;foError=false;foWhen=0;notice('Автосмена выключена. Текущий VPN и автозапуск не изменены.','good');}
   else{applyFo(r);notice(command==='enable'?'Автосмена включена.':command==='scan'?'Проверяем OpenAI и Telegram без смены сервера.':command==='cancel'?'Очередь остановлена.':r.enabled?'Резерв обновлён.':'Настройки сохранены. Автосмена выключена.','good');}
  }catch{foWhen=0;foUnavailable();notice('Настройка не подтверждена. Сверь состояние перед повтором.','warn');}
  finally{foWriting=false;foShow();if(!foWhen)void readFo(true);}
 }
 $('fo-switch')?.addEventListener('click',()=>void foSet(foError||foCurrent()?.enabled?'disable':'enable'));
 $('fo-strategy')?.addEventListener('change',e=>void foSet('strategy',{strategy:e.target.value}));
 $('fo-favorite')?.addEventListener('click',()=>void foSet('favorite',{id:$('node-select').value,number:foPage()}));
 $('fo-promote')?.addEventListener('click',()=>void foSet('promote-favorite',{id:$('node-select').value,number:foPage()}));
 $('fo-scan')?.addEventListener('click',()=>void foSet(foCurrent()?.scan?.active?'cancel':'scan'));
 $('fo-only')?.addEventListener('change',()=>{renderServers(client.snapshot?.observed);syncControls();});
 function resetFilters(){
  if($('fo-only'))$('fo-only').checked=false;
  $('server-search').value='';$('server-protocol').value='';$('server-country').value='';$('server-sort').value='index';$('node-select').value='';
 }
 function browsing(){return preview&&preview.ticket===client.snapshot?.observed?.catalogRevision?preview:null;}
 doc.defaultView?.addEventListener('hashchange',()=>{
  if(preview&&doc.defaultView.location.hash!=='#inventory'){
   preview=null;resetFilters();renderServers(client.snapshot?.observed,true);syncControls();
  }
 });
 let routingUi=null,draftBasis=null,tunnelRevision=null,tunnelBasis=null,diagnosticBasis=null,maintenanceBasis=null;
 let busy=false,confirmation=null,loadedAt=null,sessionWasActive=false,diagnostic=null,reviewVersion=null,fixtureState=null,tunnelHistory=[],pingResult=null,pingRoute=null,pingLoading=false,pingLoadedKey=null;
 const diagnosticIds=['diagnostics-happ','diagnostics-autostart','diagnostics-tailnet','diagnostics-exit','diagnostics-warnings','diagnostics-internet','diagnostics-lan','diagnostics-route'];
 const dialog=$('confirm-dialog');
 const notice=(message,tone='neutral')=>{text('notice',message);$('notice').dataset.tone=tone;$('notice').hidden=!message;};
 const make=(tag,value,cls)=>{const node=doc.createElement(tag);node.textContent=value;if(cls)node.className=cls;return node;};
 const bytes=v=>Number.isSafeInteger(v)&&v>=0?`${(v/1073741824).toLocaleString('ru-RU',{maximumFractionDigits:2})} ГиБ`:'Неизвестно';
 const date=v=>typeof v==='string'&&Number.isFinite(Date.parse(v))?new Date(v).toLocaleString('ru-RU'):'Неизвестно';
 const modeEditor=mountModeSettings({doc,$,client,locked:()=>busy||routingUi?.busy,run,readDiagnostics,notice});
 const membership=(function mountMembership({doc, $, client, subscriptions, locked, run, readDiagnostics, notice}) {
  const dialog = $('membership-dialog'), add = $('membership-add'), name = $('membership-title'), url = $('membership-url');
  const submit = $('membership-submit'), cancel = $('membership-cancel');
  let opened = null, verified = null;
  const has = (s,type) => s?.readOnly !== true && Array.isArray(s?.capabilities) && s.capabilities.includes(type);
  const id = n => Number.isSafeInteger(n) && n > 0;
  // Ignore capture time and ordinal: survivors renumber, but their public metadata
  // must survive unchanged (titles alone can collide, including unnamed profiles).
  const signature = rows => JSON.stringify(rows.map(p=>[p.title??null,p.active,p.cachedLinks,p.updatedAt,p.expiresAt,
    p.traffic?.used,p.traffic?.total,p.traffic?.remaining]));
  // A card number is a position, not an identifier. Use it only within this exact observation.
  function inventory(s) {
    const d = subscriptions(), o = s?.observed, rows = d?.profiles;
    if (!o || !/^[a-f0-9]{64}$/.test(o.catalogRevision ?? '') || d?.refreshTicket !== o.catalogRevision ||
        !Array.isArray(rows) || rows.length > 2000 || (rows.length?(!id(o.selectedProfile)||o.selectedProfile>rows.length):o.selectedProfile!==0) ||
        !rows.every((p,i)=>p?.number === i+1 && p.active === (p.number === o.selectedProfile) && (p.title == null || typeof p.title === 'string'))) return null;
    return rows;
  }
  function allowed(s,rows,type,number) {
    if (!rows || !has(s,type) || s.lastOperation?.status === 'pending' || s.observed.subscriptionApprovalPending === true) return false;
    if (type === 'subscription-add') return rows.length < 2000;
    const o = s.observed;
    return rows.length > 1 && id(number) && number <= rows.length && number !== o.selectedProfile &&
      (!o.running || (id(o.connectionProfile) && o.connectionProfile <= rows.length && number !== o.connectionProfile));
  }
  function current(d,s,rows) {
    return allowed(s,rows,d.type,d.number) && d.revision === s.revision && d.ticket === s.observed.catalogRevision && d.signature === signature(rows);
  }
  function clear() {
    url.value = ''; name.value = ''; opened = null;
    if (dialog.open) dialog.close();
  }
  function sync() {
    const s = client.snapshot, rows = inventory(s);
    if (!client.sessionExpiresAt) verified = null;
    add.hidden = !has(s,'subscription-add'); add.disabled = !!locked() || !allowed(s,rows,'subscription-add');
    for (const b of $('subscription-list').querySelectorAll('.membership-remove')) {
      b.hidden = !has(s,'subscription-remove'); b.disabled = !!locked() || !allowed(s,rows,'subscription-remove',Number(b.dataset.number));
    }
    if (opened && !current(opened,s,rows)) {
      clear(); notice('Список изменился. Открой действие заново.','warn');
    }
    submit.disabled = !!locked() || !opened;
  }
  function open(type, number, cardTicket) {
    const s = client.snapshot, rows = inventory(s), adding = type === 'subscription-add';
    if (locked() || dialog.open || !allowed(s,rows,type,number) || (!adding && cardTicket !== s.observed.catalogRevision)) return;
    clear();
    opened = {type,number,ticket:s.observed.catalogRevision,revision:s.revision,signature:signature(rows)};
    $('membership-heading').textContent = adding ? 'Добавить подписку' : 'Удалить подписку?';
    $('membership-detail').textContent = adding ? (doc.querySelector('[data-workbench-return]') ? 'В демо используй ссылку с домена demo.example.' : 'Ссылка разрешённого поставщика.') : `№ ${number} · ${rows[number-1].title || 'Профиль '+number}. Профиль и кэш будут удалены.`;
    $('membership-fields').hidden = !adding; submit.textContent = adding ? 'Добавить' : 'Удалить';
    submit.className = adding ? 'primary' : 'warning'; submit.disabled = false;
    dialog.showModal(); (adding ? name : cancel).focus();
  }
  function removeButton(actions,p,ticket) {
    const b = doc.createElement('button'); b.type='button'; b.className='membership-remove'; b.textContent='Удалить'; b.disabled=true;
    b.dataset.number=String(p.number); b.setAttribute('aria-label',`Удалить подписку № ${p.number}`);
    b.addEventListener('click',()=>{if (!b.disabled) open('subscription-remove',p.number,ticket);}); actions.append(b);
  }
  function validInput(title,raw) {
    if (!safeMembershipTitle(title) || raw.length > 4096 || !/^https:\/\//i.test(raw) || /[\s\\\p{Cc}]/u.test(raw)) return false;
    try {const u = new URL(raw); return u.protocol === 'https:' && !!u.hostname && !u.username && !u.password && !u.hash;} catch {return false;}
  }
  async function reconcile() {
    if (client.sessionExpiresAt) {try {await client.refresh();} catch { /* no write retry */ }}
    await readDiagnostics();
  }
  function submitForm(e) {
    e.preventDefault(); const d = opened;
    if (!d) return;
    const s = client.snapshot, rows = inventory(s), adding = d.type === 'subscription-add', title = name.value.trim();
    if (locked() || !current(d,s,rows)) {clear(); notice('Список изменился. Обнови и открой действие заново.','warn'); return;}
    if (adding && !validInput(title,url.value)) {clear(); notice('Проверь название и HTTPS-ссылку. Не отправлено.','warn'); return;}
    const expected = signature(adding ? rows : rows.filter(p=>p.number!==d.number));
    const action = {type:d.type,value:adding ? {ticket:d.ticket,title,url:url.value} : {ticket:d.ticket,number:d.number}};
    const uncertain = adding ? 'Добавление не подтверждено. Сверь список перед повтором. Домен может требовать разрешения оператора.' : 'Удаление не подтверждено. Сверь список перед повтором.';
    clear(); verified = null;
    void run(async()=>{
      let result;
      try {result = await client.act(action,d.revision);}
      catch { /* Uncertain completion; never resubmit. */ }
      finally {if (adding) delete action.value.url;}
      if (!result) {await reconcile(); notice(uncertain,'warn'); return;}
      const op = result.lastOperation;
      let read = await readDiagnostics();
      // Diagnostics are cached for five seconds. Retry a *read* only for the known old ticket.
      if (op?.status === 'succeeded' && read && subscriptions()?.refreshTicket === d.ticket) {
        await new Promise(resolve=>setTimeout(resolve,5200)); read = await readDiagnostics();
      }
      const fresh = read && inventory(client.snapshot);
      if (!fresh || op?.status !== 'succeeded' || op.type !== d.type || op.desired !== (adding?'add':String(d.number)) ||
          op.revision !== result.revision || result.revision <= d.revision || result.observed?.catalogRevision === d.ticket ||
          client.snapshot !== result || signature(adding ? fresh.slice(0,-1) : fresh) !== expected ||
          (adding && (fresh.at(-1).title !== title || fresh.at(-1).active !== (fresh.length===1&&!!result.observed?.connectionMode) || fresh.at(-1).cachedLinks !== 0))) {
        notice(uncertain,'warn'); return;
      }
      verified = {revision:result.revision,ticket:result.observed.catalogRevision,signature:signature(fresh),type:d.type};
      notice(adding?'Подписка добавлена. Обнови её, чтобы загрузить серверы.':'Подписка удалена.','good');
    },'Проверяем подписки…');
  }
  function confirmed(s) {
    const rows = inventory(s);
    return !!(verified && rows && verified.revision === s.revision && verified.ticket === s.observed.catalogRevision && verified.type === s.lastOperation?.type && verified.signature === signature(rows));
  }
  add.addEventListener('click',()=>open('subscription-add'));
  cancel.addEventListener('click',clear); dialog.addEventListener('cancel',e=>{e.preventDefault(); clear();});
  dialog.addEventListener('close',()=>{if (!dialog.open) clear();});
  $('membership-form').addEventListener('submit',submitForm);
  doc.defaultView?.addEventListener('pagehide',clear); doc.defaultView?.addEventListener('hashchange',clear);
  return {sync,removeButton,confirmed};
})({doc,$,client,subscriptions:()=>diagnostic?.subscriptions,locked:()=>busy||routingUi?.busy,run,readDiagnostics,notice});
 function renderSubscriptions({value,revision}){
  const o=client.snapshot?.observed;if(o?.connectionMode&&o.pendingApply!==undefined&&value?.refreshTicket!==o.catalogRevision)value=null;
  const profiles=Array.isArray(value?.profiles)?value.profiles:[];
  text('subscription-count',value?String(profiles.length):'—');
  text('subscription-status',o?.pendingApply===true?'Список готов · будет применён при следующем запуске.':value?(value.pendingApply?(client.snapshot?.observed?.connectionMode?'Список готов · будет применён при следующем запуске.':'Список готов · туннель не менялся.'):revision!==null?'Локальный кэш Happ':`Локальный кэш · ${date(value.capturedAt)}`):'Подписки недоступны.');
  const known=v=>Number.isSafeInteger(v)&&v>=0;
  const formatDay=v=>new Date(v).toLocaleDateString('ru-RU',{day:'numeric',month:'short',year:'numeric'});
  $('subscription-list').replaceChildren(...profiles.map((p,i)=>{
   const card=make('article','','subscription-card'),head=make('div','','subscription-head');
   card.dataset.active=String(p.active===true);
   const title=make('h3',typeof p.title==='string'&&p.title.trim()?p.title:`Профиль ${i+1}`);
   head.append(title);if(p.active)head.append(make('span','Выбрана','subscription-badge'));card.append(head);
   const {used,total,remaining}=p.traffic??{},traffic=make('div','','subscription-traffic');
   traffic.append(make('small','Трафик'));
   traffic.append(make('strong',known(used)?`${bytes(used)}${known(total)&&total>0?` из ${bytes(total)}`:''}`:'Нет данных'));
   if(known(total)&&total>0&&known(used)){
    const bar=make('progress','');bar.max=total;bar.value=Math.min(used,total);bar.setAttribute('aria-label','Использованный трафик');traffic.append(bar);
    if(known(remaining))traffic.append(make('small',`Осталось ${bytes(remaining)}`));
   }else if(total===0)traffic.append(make('small','Без лимита'));
   card.append(traffic);
   const info=make('dl','','subscription-meta');
   const item=(label,v)=>{info.append(make('dt',label),make('dd',v));};
   if(known(p.cachedLinks))item('Серверы в кэше',String(p.cachedLinks));
   if(typeof p.expiresAt==='string'&&Number.isFinite(Date.parse(p.expiresAt)))item(Date.parse(p.expiresAt)<Date.now()?'Истекла':'Действует до',formatDay(p.expiresAt));
   if(typeof p.updatedAt==='string'&&Number.isFinite(Date.parse(p.updatedAt)))item('Обновлена',date(p.updatedAt));
   if(info.children.length)card.append(info);
   const update=make('button','↻ Обновить подписку','subscription-update');update.type='button';
   update.disabled=busy||!client.snapshot?.capabilities?.includes('subscription-refresh')||observationStatus(client.snapshot)!=='observed'||(o?.connectionMode&&value?.refreshTicket!==o.catalogRevision)||!/^[a-f0-9]{64}$/.test(value?.refreshTicket??'');
   update.title=update.disabled?'Обнови снимок панели':'Обновить у поставщика';
   update.addEventListener('click',()=>{const s=client.snapshot;if(update.disabled||busy||observationStatus(s)!=='observed')return;const action={type:'subscription-refresh',value:{number:p.number,ticket:value.refreshTicket}};
    submitSubscriptionRefresh(action,s.revision);
   });
   const actions=make('div','','subscription-card-actions'),choose=make('button',p.active?'Выбрана':p.cachedLinks>0?'Выбрать':'Сначала обновить','subscription-choose'+(p.active||!p.cachedLinks?'':' primary'));
   choose.type='button';choose.dataset.number=String(p.number);choose.dataset.available=String(!p.active&&known(p.cachedLinks)&&p.cachedLinks>0);
   choose.disabled=true;choose.title=p.active?'Эта подписка выбрана':p.cachedLinks>0?'Показать серверы этой подписки':'Сначала обнови подписку';
   if(o?.profileNavigation&&p.cachedLinks>0){
    choose.dataset.available='true';choose.textContent='Серверы';choose.title='Посмотреть серверы без смены подключения';
    choose.setAttribute('aria-label','Серверы · '+title.textContent);
   }
   choose.addEventListener('click',()=>{
    const s=client.snapshot;if(choose.disabled||busy||observationStatus(s)!=='observed')return;
    if(!o?.profileNavigation)return submitSubscriptionRefresh({type:'subscription-select',value:{number:p.number,ticket:value.refreshTicket}},s.revision);
    run(async()=>{
     const next=p.active?null:await client.previewProfile(p.number);
     if(s!==client.snapshot||s.observed.catalogRevision!==value.refreshTicket)throw Error('Список изменился');
     preview=next?{...next,title:title.textContent}:null;resetFilters();
     doc.defaultView.location.hash='inventory';
     notice(s.readOnly?'Только просмотр. Панель не управляет этим подключением.':next?'Просмотр подписки. Подключение не менялось.':'');
    },'Открываем список…');
   });actions.append(choose,update);membership.removeButton(actions,p,value.refreshTicket);card.append(actions);
   return card;
  }));
 }
 function renderList(id,values,empty='Нет правил'){
  $(id).replaceChildren(...(values.length?values.map(v=>make('li',v,'mono')):[make('li',empty,'muted')]));
 }
 function renderTunnelHistory(){
  const rows=[...tunnelHistory];if($('tunnel-history-sort').value==='latency')rows.sort((a,b)=>a.ms-b.ms||b.at-a.at);
  renderList('tunnel-history',rows.map(r=>`${r.selected} · ${r.ms} мс · ${new Date(r.at).toLocaleString('ru-RU')}`),'Нет успешных замеров.');
 }
 function showDiff(prefix,before,after){
  const {added,removed}=exclusionDiff(before,after);
  text(`${prefix}-add-count`,`Добавить · ${added.length}`);text(`${prefix}-remove-count`,`Удалить · ${removed.length}`);
  renderList(`${prefix}-add`,added,'Без добавлений');renderList(`${prefix}-remove`,removed,'Без удалений');
  return added.length||removed.length||JSON.stringify(before)!==JSON.stringify(after);
 }
 function renderFixture(){
  const enabled=client.snapshot?.subscriptionFixtureAvailable===true&&Boolean(client.sessionExpiresAt);
  $('subscription-fixture').hidden=!enabled;if(!enabled){fixtureState=null;text('fixture-result','—');}
  const f=fixtureState,c=f?.current,p=f?.proposal;
  text('fixture-current',c?`REV ${f.revision} · профилей: ${c.profiles} · активный: ${c.active} · доступных серверов: ${c.usableServers} · селектор: ${c.selector}`:'Снимок не получен.');
  text('fixture-proposal',p?`Не применено: профилей ${p.profiles}, активный ${p.active}, серверов ${p.usableServers}. Выбери селектор для тестовой публикации.`:'Нет предложения.');
  function options(id,values){const select=$(id),prior=select.value;const placeholder=make('option','Выбери номер');placeholder.value='';select.replaceChildren(placeholder,...values.map(v=>{const n=make('option',String(v));n.value=String(v);return n;}));select.value=values.includes(Number(prior))?prior:'';}
  options('fixture-profile',c?Array.from({length:c.profiles},(_,i)=>i+1):[]);options('fixture-selector',p?.selectors??[]);
 }
 let maintenanceDownloadReport=null,maintenanceReport=null,maintenanceSeen=false,cliUpdateReport=null,updatePoll=null,webAccepted=null,cliAccepted=null,updatePollUntil=0;
 function showMaintenance(report,message){maintenanceReport=report;maintenanceDownloadReport=report?.downloads??null;const labels=maintenanceLabels(report);for(const key of ['control','cli'])for(const field of ['installed','available','state'])text('maintenance-'+key+'-'+field,labels[key][field]);text('maintenance-message',message);$('maintenance-message').hidden=!message;for(const key of ['control','cli'])text('maintenance-'+key+'-download',maintenanceDownloadText(maintenanceDownloadReport,key));}
 let webUpdateReport=null;
 function showWebUpdate(report){
  webUpdateReport=report;const target=$('web-update-target'),prior=target.value,choices=compactApprovedUpdates(report,maintenanceReport?.control?.installed);const placeholder=make('option','Выберите версию');placeholder.value='';target.replaceChildren(placeholder,...choices.map(r=>{const n=make('option',r.id);n.value=r.id;return n;}));target.value=choices.some(r=>r.id===prior)?prior:(choices[0]?.id??'');
  text('web-update-active',report?.active.id??'—');text('web-update-rollback-version',report?.rollback?.id??'—');text('web-update-status',webUpdateSummary(report));
 }
 function submitWebUpdate(operation){if($('web-update-'+operation).disabled||webUpdateReport?.automatic!==true)return;const r=webUpdateReport,target=operation==='rollback'?webRollbackChoice(r):compactApprovedUpdates(r,maintenanceReport?.control?.installed).find(v=>v.id===$('web-update-target').value);if(!target||busy||routingUi?.busy||r.active.id!==maintenanceReport?.control?.installed)return;const title=operation==='rollback'?'Откатить':'Обновить';if(!doc.defaultView.confirm(`${title} Happ Control: ${r.active.id} → ${target.id}? Панель кратковременно перезапустится.`))return;
  const action={type:'web-update-select',operation,catalogRevision:r.catalogRevision,target};return run(async()=>{const receipt=await client.webUpdate(action,r.active);webAccepted=receipt.request;showWebUpdate({...r,pending:receipt.request,requestStatus:'pending'});notice('Обновление…');scheduleUpdatePoll(true);},'Запуск обновления…');
 }
 function updateStatus(report){
  if(!report)return '';
  if(report.pending)return 'Обновление…';
  return {applied:'Обновлено',failed:'Ошибка · прежняя версия восстановлена',rejected:'Обновление отклонено',unknown:'Требуется восстановление'}[report.lastResult?.outcome]??'';
 }
 function syncCompactMaintenance(){
  const installed=maintenanceReport?.control?.installed,approved=compactApprovedUpdates(webUpdateReport,installed),w=webUpdateReport,c=cliUpdateReport;
  const s=client.snapshot;
  if(maintenanceBasis&&maintenanceBasis!==s){maintenanceBasis=null;maintenanceSeen=false;}
  const ready=!busy&&!routingUi?.busy&&!!client.sessionExpiresAt&&!!s&&!maintenanceBasis;
  $('maintenance-check').disabled=$('web-update-check').disabled=!ready;
  const auto=w?.automatic===true,cliAuto=c?.automatic===true;
  const changing=s?.readOnly||s?.lastOperation?.status==='pending'||(!s?.observed&&Array.isArray(s?.capabilities))||!!w?.pending||!!c?.pending||!!webAccepted||!!cliAccepted;
  const current=client.snapshot?.observed;
  const availableCli=c?.available?.[0],cliStopped=current?.running===false&&current?.autostart===false&&!current?.retryPending;
  $('maintenance-control-stage').hidden=true;$('maintenance-control-stage').disabled=true;
  $('web-update-activate').hidden=false;$('web-update-activate').disabled=!ready||!auto||changing||!approved.some(r=>r.id===$('web-update-target').value);
  $('web-update-target').disabled=!ready||!auto||changing||!approved.length;
  $('web-update-rollback').disabled=!ready||!auto||changing||w?.active.id!==installed||!webRollbackChoice(w);
  $('maintenance-cli-stage').disabled=!ready||!cliAuto||changing||!availableCli||!cliStopped||c?.lastResult?.outcome==='unknown';
  if(approved.length)text('maintenance-control-available',approved[0].id);
  // A selected binary during a durable transition is not a completed update.
  if(c?.pending)text('maintenance-cli-installed',c.pending.from.version);
  else if(c?.lastResult?.outcome==='unknown')text('maintenance-cli-installed','—');
  else if(c?.selected)text('maintenance-cli-installed',c.selected.version);
  if(availableCli)text('maintenance-cli-available',availableCli.version);
  for(const key of ['control','cli'])$('maintenance-'+key+'-details').hidden=true;
  const webStatus=w?(w.active.id!==installed&&!w.pending?'Проверяем версию…':updateStatus(w)):'Не проверено';
  const cliStatus=updateStatus(c);
  const noApproved=(key)=>maintenanceReport?.[key]?.available&&newerMaintenanceVersion(maintenanceReport[key].available,maintenanceReport[key].installed)?'Новая версия ещё не проверена':maintenanceReport?.[key]?.available===maintenanceReport?.[key]?.installed&&!!maintenanceReport?.[key]?.installed?'Актуальная версия':'Нет проверенных обновлений';
  text('maintenance-control-state',!ready&&!w?'Проверяем…':!auto?'Модуль обновления недоступен':webStatus|| (approved.length?'Доступно обновление':noApproved('control')));
  text('maintenance-cli-state',!ready&&!c?'Проверяем…':!cliAuto?'Модуль обновления недоступен':cliStatus||(availableCli?(cliStopped?'Доступно обновление':'Останови подключение и автозапуск'):noApproved('cli')));
  text('web-update-status',w?.pending?'Обновление…':webStatus);
  if(!maintenanceSeen&&ready&&doc.defaultView.location.hash==='#capabilities/releases'){
   maintenanceSeen=true;queueMicrotask(()=>{if(!busy&&!!client.sessionExpiresAt&&doc.defaultView.location.hash==='#capabilities/releases')void refreshMaintenanceSection();else maintenanceSeen=false;});
  }
 }
 async function refreshMaintenanceSection(poll=false){
  const basis=client.snapshot;
  if(!basis||!client.sessionExpiresAt||maintenanceBasis||busy||routingUi?.busy)return;
  maintenanceSeen=true;maintenanceBasis=basis;
  if(!poll){showMaintenance(null,'Проверяем версии…');showWebUpdate(null);cliUpdateReport=null;}
  syncCompactMaintenance();
  // The local catalogs need not wait for remote metadata. Enable actions only
  // after reconciling all applicable reports against the same panel state.
  async function load(read,apply){
   let value=null;
   try{value=await read();}catch{/* Only the failed card is unavailable. */}
   if(!client.sessionExpiresAt){if(!busy){dismiss();render();}return;}
   if(maintenanceBasis!==basis||client.snapshot!==basis)return;
   if(value||!poll)apply(value);
   syncCompactMaintenance();
  }
  try{
   await Promise.all([
    load(()=>client.webUpdate(),showWebUpdate),
    load(()=>client.cliUpdate(),v=>{cliUpdateReport=v;}),
    !poll&&load(()=>client.maintenance(),v=>{showMaintenance(v,v?'':'Не удалось проверить версии');showWebUpdate(webUpdateReport);})
   ]);
   if(maintenanceBasis!==basis||client.snapshot!==basis)return;
   if(!poll&&(webUpdateReport?.pending||cliUpdateReport?.pending)){
    webAccepted??=webUpdateReport?.pending;cliAccepted??=cliUpdateReport?.pending;scheduleUpdatePoll(true);
   }
  }finally{
   if(maintenanceBasis===basis){maintenanceBasis=null;syncCompactMaintenance();}
  }
 }
 function scheduleUpdatePoll(reset=false){
  if(reset)updatePollUntil=Date.now()+120000;
  if(updatePoll!==null)return;
  updatePoll=doc.defaultView.setTimeout(async()=>{
   updatePoll=null;
   if(busy||routingUi?.busy||maintenanceBasis){scheduleUpdatePoll();return;}
   if(!client.sessionExpiresAt){if(webAccepted){webAccepted=null;doc.defaultView.location.reload();}return;}
   const basis=client.snapshot,waiting=webAccepted;
   await refreshMaintenanceSection(true);
   if(!client.sessionExpiresAt&&waiting&&webAccepted===waiting){webAccepted=null;doc.defaultView.location.reload();return;}
   if(!client.sessionExpiresAt)return;
   if(!basis||basis!==client.snapshot){scheduleUpdatePoll();return;}
    if(webAccepted&&webUpdateReport?.lastResult?.requestId===webAccepted.requestId&&webUpdateReport.lastResult.outcome!=='unknown'){
     const applied=webUpdateReport.lastResult.outcome==='applied';webAccepted=null;if(applied){doc.defaultView.location.reload();return;}
    }
    if(cliAccepted&&cliUpdateReport?.lastResult?.requestId===cliAccepted.requestId&&cliUpdateReport.lastResult.outcome!=='unknown')cliAccepted=null;
   syncCompactMaintenance();
   if(webAccepted||cliAccepted||webUpdateReport?.pending||cliUpdateReport?.pending){
    if(Date.now()<updatePollUntil)scheduleUpdatePoll();else notice('Не удалось подтвердить завершение обновления. Проверь версии.','warn');
   }
  },3000);
 }
 function submitCliUpdate(){
  if($('maintenance-cli-stage').disabled)return;
  const r=cliUpdateReport,target=r?.available?.[0],o=client.snapshot?.observed;
  if(!r?.automatic||!target||r.pending||webUpdateReport?.pending||r.lastResult?.outcome==='unknown'||o?.running!==false||o?.autostart!==false||o?.retryPending||busy||routingUi?.busy)return;
  if(!doc.defaultView.confirm(`Обновить happ-cli: ${r.selected.version} → ${target.version}? Подключение останется выключенным.`))return;
  return run(async()=>{const receipt=await client.cliUpdate({type:'cli-update-select',catalogRevision:r.catalogRevision,target});cliAccepted=receipt.request;cliUpdateReport={...r,pending:receipt.request};notice('Обновление…');scheduleUpdatePoll(true);},'Запуск обновления…');
 }
 function syncControls(){
  modeEditor.sync();
  syncCompactMaintenance();
  membership.sync();
  const s=client.snapshot,ready=!busy&&!routingUi?.busy&&s?.readOnly!==true&&observationStatus(s)==='observed';
  $('diagnostics-refresh').disabled=busy||!client.sessionExpiresAt||diagnosticBasis===s;
  const fixtureReady=!busy&&s?.subscriptionFixtureAvailable===true&&Boolean(client.sessionExpiresAt),f=fixtureState,number=Number($('fixture-profile').value),selector=Number($('fixture-selector').value),prepare=fixtureReady&&f&&!f.proposal&&!f.rollbackAvailable;
  $('fixture-refresh').disabled=!fixtureReady;$('fixture-profile').disabled=!prepare;$('fixture-use').disabled=!prepare||!number||number===f?.current.active;$('fixture-remove').disabled=!prepare||!number||f?.current.profiles===1;$('fixture-import').disabled=!prepare;
  $('fixture-selector').disabled=!fixtureReady||!f?.proposal;$('fixture-publish').disabled=!fixtureReady||!f?.proposal?.selectors.includes(selector);$('fixture-rollback').disabled=!fixtureReady||!f?.rollbackAvailable;
  for(const button of $('subscription-list').querySelectorAll('.subscription-update'))button.disabled=!ready||!s?.capabilities?.includes('subscription-refresh')||(s?.observed?.connectionMode&&diagnostic?.subscriptions?.refreshTicket!==s.observed.catalogRevision)||!/^[a-f0-9]{64}$/.test(diagnostic?.subscriptions?.refreshTicket??'');
  const nav=s?.observed?.profileNavigation===true;
  for(const b of $('subscription-list').querySelectorAll('.subscription-choose')){
   const browse=nav&&!busy&&!routingUi?.busy&&observationStatus(s)==='observed';
   b.disabled=!(browse||ready&&can(s,'subscription-select'))||b.dataset.available!=='true'||diagnostic?.subscriptions?.refreshTicket!==s?.observed?.catalogRevision;
  }
  $('refresh').disabled=busy||!!routingUi?.busy;$('logout').disabled=busy||!!routingUi?.busy||!client.sessionExpiresAt;$('release-check').disabled=busy||!client.sessionExpiresAt;
  $('tunnel-check').disabled=!ready||tunnelBasis===s||s?.observed?.connectionMode==='proxy'||!client.sessionExpiresAt||!s?.observed?.running;
  $('server-ping').disabled=!!browsing()||(s?.observed?.serverIds?.length>128)||!ready||pingLoading||pingResult?.status==='running'||!s?.observed?.catalogRevision||!s?.observed?.serverIds.length;
  $('release-prepare').disabled=!ready||!client.sessionExpiresAt||!reviewVersion;
  for(const [id,type] of [['power','power'],['autostart','autostart'],['health','health-check'],['node-select','select'],['rule-draft','config-propose'],['propose','config-propose']])$(id).disabled=!ready||!can(s,type);
  const other=browsing();
  if(nav)$('node-select').disabled=!ready||!can(s,'profile-switch');
  $('select-node').disabled=$('node-select').disabled||!$('node-select').value||(!other&&$('node-select').value===s?.observed?.selected&&!s?.observed?.connectionPending);
  $('apply-proposal').disabled=!ready||!can(s,'config-apply')||!s.proposal||!showDiff('review',s.observed.exclusions,s.proposal.config.exclusions);
  foButtons();
  $('rule-import').disabled=!ready||!can(s,'config-propose');routingUi?.sync();
 }
 function renderServers(o,reset=false){
  const live=o,other=browsing();
  if(other)o={...o,serverIds:other.serverIds,serverLabels:other.serverLabels,selected:null,connectedNode:null};
  const select=$('node-select'),previous=reset?o?.selected:select.value;
  const protocol=$('server-protocol'),old=protocol.value;
  const metadata=other?[]:client.snapshot?.serverRows??[];
  const all=displayServerRows(o,{metadata}),protocols=[...new Set(all.map(r=>r.protocol).filter(Boolean))].sort();
  const options=[make('option','Все протоколы'),...protocols.map(p=>{const n=make('option',p);n.value=p;return n;})];options[0].value='';protocol.replaceChildren(...options);protocol.value=protocols.includes(old)?old:'';
  const country=$('server-country'),oldCountry=country.value,displayCountry=new Intl.DisplayNames(['ru'],{type:'region',fallback:'none'}),countries=[...new Set(all.map(r=>r.countryHint).filter(Boolean))].sort();
  const countryOptions=[make('option','Все страны'),...countries.map(c=>{const n=make('option',displayCountry.of(c)??c);n.value=c;return n;}),make('option','Неизвестно')];countryOptions[0].value='';countryOptions.at(-1).value='unknown';country.replaceChildren(...countryOptions);country.value=countries.includes(oldCountry)||oldCountry==='unknown'?oldCountry:'';
  const key=client.snapshot?.readOnly?null:latencyKey(o);text('server-ping-path',o?.connectionMode?'ICMP RTT до сервера по маршруту хоста, не HTTPS через сервер.':'Xray: HTTPS GET (любой HTTP-ответ, до 5 с); публичные IPv4. '+(o?.running?'Маршрут может проходить через VPN.':'Текущий маршрут хоста.'));
  if(pingRoute!==key){pingResult=null;pingRoute=key;pingLoadedKey=null;}
  const p=pingResult,progress=$('server-ping-progress');progress.hidden=!p||p.status==='idle';progress.max=p?.total||1;progress.value=p?.done||0;
  text('server-ping',p?.status==='running'?'Проверяем…':foEligible()?'↻ Пинг (ICMP)':'↻ Проверить все');
  text('server-ping-status',!p||p.status==='idle'?(o?.connectionMode?'Нет замеров · ICMP (RTT)':'Нет замеров · Xray Observatory'):p.status==='running'?p.done+' / '+p.total+' · проверяем':p.status==='failed'?'Серия не завершена · история сохранена':p.rows.filter(r=>r.status==='measured').length+' / '+p.total+' ответили · '+formatTime(p.at));
  if(other){text('server-ping-status',foEligible()?'Пинг ICMP доступен для назначенной подписки.':'Замеры доступны для назначенной подписки.');progress.hidden=true;}
  const measured=new Map((other?[]:pingResult?.rows??[]).map(r=>[r.id,r]));
  let rows=displayServerRows(o,{query:$('server-search').value,protocol:protocol.value,country:country.value,sort:$('server-sort').value,metadata});
  if($('server-sort').value==='ping')rows.sort((a,b)=>(measured.get(a.id)?.ms??Infinity)-(measured.get(b.id)?.ms??Infinity)||a.index-b.index);
  const stats=new Map((foCurrent()?.rows||[]).map(r=>[r.id,r]));
  if(foCurrent()&&$('fo-only')?.checked)rows=rows.filter(r=>foWorking(stats.get(r.id)?.result));
  if($('server-sort').value==='https'){
   const delay=r=>foWorking(r)?r.ms??Number.MAX_SAFE_INTEGER:Infinity;
   rows.sort((a,b)=>delay(stats.get(a.id)?.result)-delay(stats.get(b.id)?.result));
  }
  if($('server-sort').value==='favorites'){
   const rank=r=>r?.favorite?foRank(r)??Number.MAX_SAFE_INTEGER:Infinity;
   rows.sort((a,b)=>rank(stats.get(a.id))-rank(stats.get(b.id)));
  }
  text('inventory-count',o?`${rows.length} / ${all.length}`:'—');
  const placeholder=make('option',o?'Выбрать сервер':'Нет списка серверов');placeholder.value='';
  select.replaceChildren(placeholder,...rows.map(r=>{const n=make('option',r.label===r.id?r.id:`${r.id.replace(/^node-/,'')} · ${r.label}`);n.value=r.id;return n;}));select.value=rows.some(r=>r.id===previous)?previous:'';
  const focused=$('server-list').contains(doc.activeElement)?doc.activeElement.dataset.selector:null;
  if(focused)requestAnimationFrame(()=>{if(doc.activeElement===doc.body)[...$('server-list').querySelectorAll('button')].find(b=>b.dataset.selector===focused)?.focus({preventScroll:true});});
  renderList('server-list',rows.map(r=>`${r.id.replace(/^node-/,'')} · ${r.label}${r.countryHint?` · ${displayCountry.of(r.countryHint)??r.countryHint}`:''}${r.id===o?.selected&&!o?.connectionPending?' · выбран':''}`),o?'Нет совпадений':'Список серверов недоступен');
  if(rows.length)[...$('server-list').children].forEach((item,i)=>{
   const row=rows[i],view=latencyBadge(measured.get(row.id)),stat=stats.get(row.id),m=stat?.result;
   Object.assign(item.dataset,{selector:row.id,name:row.label,protocol:row.protocol||'',country:row.countryHint||'',
    configured:String(row.id===o?.selected&&!o?.connectionPending),connected:String(!!o?.running&&row.id===o?.connectedNode&&!o?.connectionPending&&!o?.pendingApply),
    ping:view.label,pingTone:view.tone,pingHistory:view.history,pingHint:view.hint,
    foRank:stat?.favorite?('★ '+(foRank(stat)??'')).trim():'',
    fo:foMeasurement(m),foTone:foWorking(m)?'good':foPair(m)&&m.status!=='unsupported'?'warn':'neutral',
    foTime:timeValid(m?.at)?foTime(m.at):''});
  });
  renderEndpoint(live);
  foShow();if(foEligible()&&!foError&&!foCurrent())queueMicrotask(()=>void readFo(true));
 }
 function renderEndpoint(o){
  const profiles=o?.catalogRevision&&diagnostic?.subscriptions?.refreshTicket!==o.catalogRevision?null:diagnostic?.subscriptions?.profiles;
  const profile=profiles?.find(p=>p.number===o?.selectedProfile);
  const title=profile?.title??(o?.selectedProfile?'Подписка '+o.selectedProfile:'—');text('inventory-profile',title+(o?.pendingApply?' · список для следующего запуска':o?.connectionPending?' · VPN другой подписки':''));
  const connected=o?.running===true,stopped=o?.running===false&&!['external','recovery'].includes(o.connectionIssue);
  const number=connected?o.connectionProfile:stopped?o.selectedProfile:null;
  const profileTitle=Number.isSafeInteger(number)&&number>0?(profiles?.find(p=>p.number===number)?.title??('Подписка '+number)):'—';
  text('endpoint-caption',connected?'Текущий сервер':stopped?'Выбранный сервер':'Сервер');
  text('active-node',connected&&o.connectedNode?(o.connectedLabel||o.connectedNode):stopped?(o.serverLabels?.[o.serverIds.indexOf(o.selected)]??o.selected??'Не выбран'):'Неизвестно');
  text('connection-profile',profileTitle);
  const other=browsing();
  if(other)text('inventory-profile',other.title+' · просмотр'+(client.snapshot?.readOnly?' · только чтение':connected?' · сейчас подключён: '+profileTitle:''));
  text('select-node',client.snapshot?.readOnly?'Только чтение':o?.profileNavigation?(connected?'Переключиться':'Назначить сервер'):o?.connectionPending?'Подключить':'Выбрать сервер');
 }
 function renderInstanceMode(value){
  const s=client.snapshot,o=s?.observed,managed=['tun','proxy'].includes(o?.connectionMode),bound=managed&&diagnostic?.subscriptions?.refreshTicket===o.catalogRevision&&value?.desired?.mode===o.connectionMode;
  const unsettled=!managed&&value?.activationAllowed===true&&s?.readOnly!==true;
  const source=managed?(modeEditor.current??(bound?value:null)):value;
  const desired=source?.desired,mode=managed?o.connectionMode:desired?.mode,ports=!unsettled&&desired?.mode==='proxy'?desired.proxy:null,applied=managed?(o.running?mode:null):unsettled?null:value?.applied?.mode;
  $('instance-mode-card').hidden=!mode;$('instance-proxy').hidden=!ports;for(const id of ['diagnostics-internet','diagnostics-lan','diagnostics-route']){$(id).hidden=mode==='proxy';$(id).previousElementSibling.hidden=mode==='proxy';}
  text('instance-desired',mode==='tun'?'TUN':mode==='proxy'?'Proxy':'—');
  text('instance-applied',applied==='tun'?'TUN':applied==='proxy'?'Proxy':managed&&!o.running&&!s.readOnly?'Не применён (остановлен)':'Не подтверждён');
  $('instance-http').value=ports?'http://127.0.0.1:'+ports.httpPort:'';
  $('instance-socks').value=ports?'socks5h://127.0.0.1:'+ports.socksPort:'';
  const health=client.sessionExpiresAt&&(!managed||(bound&&o.running&&diagnostic?.happ?.running===true))?diagnostic?.proxyHealth:null;
  for(const key of ['http','socks']){
   const p=health?.[key];
   const listener=p?.listener==='listening'?'Порт открыт':p?.listener==='unavailable'?'Порт недоступен':'Порт не проверен';
   const https=p?.https==='verified'?'ответ получен':p?.https==='failed'?'ошибка проверки':'нет подтверждения';
   text('instance-'+key+'-health',p?`${listener} · HTTPS: ${https}${p.exitIp?' · '+p.exitIp:''}${p.country?' · '+p.country:''}`:'—');
  }
  text('instance-policy',health?.routingUnchanged===true?'Маршруты совпадают со снимком при запуске':health?.routingUnchanged===false?'Маршруты отличаются от снимка при запуске':'Маршруты: нет подтверждения');
 }
 function render(){
  const s=client.snapshot,expires=client.sessionExpiresAt,o=s?.observed,op=s?.lastOperation;
  if(!expires){fo=null;foEpoch++;foSign='';foWhen=0;foError=false;}
  sessionWasActive=Boolean(expires);text('session-state',expires?`Сеанс до ${formatTime(expires)}`:'Нет сеанса');$('login').hidden=Boolean(expires);
  $('dashboard').hidden=!s;$('empty').hidden=Boolean(s);text('empty-title',expires?'Снимок недоступен':'Требуется вход');
  $('diagnostics').hidden=!expires;$('diagnostics-refresh').disabled=busy||!expires;if(!expires){maintenanceSeen=false;cliUpdateReport=null;showWebUpdate(null);showMaintenance(null,'');reviewVersion=null;text('release-prepare-result','Проверка файлов не выполнена.');text('release-result','Проверка не выполнена.');text('tunnel-result','Нет замера');}
  renderInstanceMode(expires?diagnostic?.connectionMode:null);if(!expires){diagnostic=null;tunnelHistory=[];for(const id of diagnosticIds)text(id,'—');}renderTunnelHistory();
  renderSubscriptions({value:expires?diagnostic?.subscriptions:null,revision:null});
  text('capability-note',s?.readOnly===true?'Диагностика и сохранённые метаданные доступны. Управление действующим клиентом не подключено.':Array.isArray(s?.capabilities)?`Доступно: ${s.capabilities.map(t=>labels[t]??t).join(' · ')}. Изменение сервера и настроек работающего клиента выполняет переподключение.`:'Изменения доступны только при подключённом контроллере.');
  text('empty-copy',expires?'Обнови состояние. Действия заблокированы.':'');
  text('revision',s?.readOnly===true?'Только чтение':s?`REV ${s.revision}`:'REV —');text('loaded',s?.readOnly===true?'Управление отключено':s&&loadedAt?`Получено ${formatTime(loadedAt)} · ${Array.isArray(s.capabilities)?'состояние хоста':'снимок'}`:'Снимок не получен');
  const mode=observationStatus(s);text('observation',({observed:'Снимок доступен',pending:'Операция выполняется',unknown:'Состояние неизвестно',unavailable:'Снимок недоступен'})[mode]);$('observation').dataset.tone=mode==='observed'?'good':mode==='unavailable'?'neutral':'warn';
  $('observation-help').hidden=mode==='observed';text('observation-help',mode==='observed'?'':mode==='pending'?'Действия заблокированы до завершения операции. Обнови позже.':Array.isArray(s?.capabilities)?'Действия заблокированы: нет данных хоста.':'Действия заблокированы: нет нового наблюдения. Обновление читает снимок, не опрашивает хост.');
  const fallback=s?.readOnly&&!o&&!Array.isArray(s.capabilities)?diagnostic?.happ:null;
  const [title,detail]=connectionStatus(o??fallback);
  text('power-state',title);
  const running=(o??fallback)?.running;
  const tun=running&&o?.connectionMode==='tun';
  $('power-state').closest('.channel').dataset.state=running&&!tun?'on':running===false&&!detail?'off':'unknown';
  if(tun&&checkedBasis===s)showConnectivity(verified);
  if(detail&&mode==='observed'){
   text('observation',o.retryPending?'Запуск отложен':s.readOnly?'Только чтение':'Последняя попытка');
   $('observation').dataset.tone='warn';$('observation-help').hidden=false;text('observation-help',detail);
  }
  text('power',s?.readOnly?'Только чтение':o?.retryPending?'Отменить повтор':o?.running?'Выключить':'Включить');text('autostart',o?.autostart?'Выключить':'Включить');text('health',o?.healthCheck?'Выключить':'Включить');
  text('autostart-state',boolLabel((o??fallback)?.autostart));text('health-state',boolLabel(o?.healthCheck));
  if(!s?.readOnly&&Array.isArray(s?.capabilities)&&!can(s,'health-check'))text('health-state','Не проверяется');
  if(fallback){text('observation','Диагностика хоста');$('observation').dataset.tone='neutral';text('observation-help','Только чтение: управление отключено.');}
  $('power').setAttribute('aria-label',o?.retryPending?'Отменить повтор подключения':`${labels.power}: ${title}. ${$('power').textContent}`);
  for(const [id,key] of [['autostart','autostart'],['health','healthCheck']])$(id).setAttribute('aria-label',`${labels[id==='health'?'health-check':id]}: ${boolLabel(o?.[key])}. ${o?.[key]?'Выключить':'Включить'}`);
  if(tunnelRevision!==s?.revision||!o?.running||(tunnelBasis&&tunnelBasis!==s)){
   tunnelBasis=null;
   tunnelRevision=s?.revision;
   text('tunnel-result',!o?.running?'Нет замера':o.connectionMode==='proxy'?'Проверка прокси — в параметрах клиента.':'Клиент запущен локально. HTTPS не проверен.');
  }
  if(!browsing())preview=null;
  renderServers(o,true);
  renderList('observed-rules',o?.exclusions??[],Array.isArray(s?.capabilities)&&!can(s,'config-apply')?'Управление правилами недоступно':o?'Нет правил':'Наблюдение недоступно');const basis=o&&JSON.stringify(o.exclusions);if(basis!==draftBasis){draftBasis=basis;$('rule-draft').value=o?.exclusions.join('\n')??'';}
  const baseline=s?.lastKnownGood;text('baseline-count',baseline?`${baseline.exclusions.length} правил`:'Нет проверенной версии');renderList('baseline-rules',baseline?.exclusions??[],baseline?'Пустой список':'База неизвестна');
  $('proposal-review').hidden=!s?.proposal;text('proposal-revision',s?.proposal?`REV ${s.proposal.revision}`:'—');
  if(s?.proposal&&o){showDiff('review',o.exclusions,s.proposal.config.exclusions);renderList('proposed-rules',s.proposal.config.exclusions);}
  else{showDiff('review',[],[]);renderList('proposed-rules',[]);}
  text('operation-status',op?statusLabels[op.status]:'Операций нет');$('operation-status').dataset.tone=op?.status==='succeeded'?'good':op?.status==='failed'?'bad':op?.status==='pending'||op?.status==='unknown'||op?.status==='proposed'?'warn':'neutral';
  if(isMembership(op?.type)&&op.status==='succeeded'&&!membership.confirmed(s)){text('operation-status','Состав подписок не сверен');$('operation-status').dataset.tone='warn';}
  text('operation-type',op?`${labels[op.type]} · REV ${op.revision}`:'—');
  text('operation-desired',op?(typeof op.desired==='boolean'?boolLabel(op.desired):typeof op.desired==='string'?op.desired:`${op.desired.exclusions.length} правил`):'—');
  if(isMembership(op?.type))text('operation-desired',op.type==='subscription-add'?'Добавить профиль':'Удалить профиль № '+op.desired);
  $('desired-rules-wrap').hidden=!op||typeof op.desired!=='object';renderList('desired-rules',op&&typeof op.desired==='object'?op.desired.exclusions:[]);
  renderFixture();syncControls();
  if(tun&&checkedBasis!==s)queueMicrotask(autoCheck);
 }
 function dismiss(){confirmation=null;if(dialog.open)dialog.close();}
 async function run(work,progress){
  if(busy||routingUi?.busy)return;busy=true;dismiss();notice(progress,'warn');syncControls();
  try{await work();}catch(e){notice(e.status?e.message:'Запрос не подтверждён. Проверь снимок перед повтором.','bad');}
  finally{busy=false;render();}
 }
 async function readDiagnostics(){
  const basis=client.snapshot;
  if(!client.sessionExpiresAt)return false;
  diagnosticBasis=basis;$('diagnostics-refresh').disabled=true;
  text('diagnostics-status','Проверяем…');
  try{const d=await client.diagnostics(),rows=d.subscriptions?.profiles;
    if(basis!==client.snapshot||!client.sessionExpiresAt)return false;
    diagnostic=!d.subscriptions||(Array.isArray(rows)&&rows.length<=2000&&rows.every((p,i)=>p?.number===i+1&&(p.title==null||safeMembershipTitle(p.title))))?d:{...d,subscriptions:null};
    const route=v=>v?.dev?`${v.dev} · table ${v.table}`:'Неизвестно';
    const o=basis?.observed,connection=o?.connectionIssue||o?.retryPending?connectionStatus(o)[0]:connectionStatus(d.happ)[0];
    text('diagnostics-happ',`${d.happ?.version??'—'} · ${connection}`);text('diagnostics-autostart',boolLabel(d.happ?.autostart));
    text('diagnostics-tailnet',boolLabel(d.tailscale?.running));text('diagnostics-exit',boolLabel(d.tailscale?.exitNodeConfigured));
    text('diagnostics-warnings',Number.isSafeInteger(d.tailscale?.healthWarningCount)?String(d.tailscale.healthWarningCount):'Неизвестно');
    text('diagnostics-internet',route(d.routes?.internet));text('diagnostics-lan',route(d.routes?.lan));text('diagnostics-route',route(d.routes?.tailnet));
    text('diagnostics-status',`Снимок ${new Date(d.sampledAt).toLocaleString('ru-RU')} · только чтение`);return true;
  }
  catch{
   if(basis!==client.snapshot)return false;
   diagnostic=null;for(const id of diagnosticIds)text(id,'—');text('diagnostics-status','Диагностика недоступна.');return false;
  }finally{
   if(diagnosticBasis===basis)diagnosticBasis=null;
   if(!client.sessionExpiresAt){if(!busy){dismiss();render();}}
   else if(client.snapshot===basis){
    if(basis?.readOnly&&!basis.observed)render();
    else{
     renderEndpoint(basis?.observed);renderInstanceMode(diagnostic?.connectionMode);
     renderSubscriptions({value:diagnostic?.subscriptions,revision:null});syncControls();
    }
   }
  }
 }
 function refresh(){return run(async()=>{
  await client.refresh();loadedAt=Date.now();const s=client.snapshot;
  if(!s?.readOnly&&!Array.isArray(s?.capabilities)){notice('Сохранённый снимок · без нового опроса хоста.');return;}
  diagnostic=null;for(const id of diagnosticIds)text(id,'—');
  notice(s.observed?'Состояние обновлено.':'Управление недоступно.',s.observed?'neutral':'warn');
  if(s.lastOperation?.status!=='pending')void readDiagnostics().then(ok=>{
   if(ok&&client.snapshot===s&&!s.observed&&!busy)notice('Диагностика доступна; управление недоступно.','warn');
  });
 },'Обновляем состояние…');}
 async function refreshProfiles(){
  const basis=client.snapshot,prior=diagnostic?.subscriptions?.refreshTicket;
  if(await readDiagnostics()&&client.snapshot===basis&&prior&&prior!==basis?.observed?.catalogRevision&&diagnostic?.subscriptions?.refreshTicket===prior){
   // Older brokers can return the previous ticket briefly. Retry only the read.
   await new Promise(resolve=>setTimeout(resolve,5200));
   if(client.snapshot===basis&&diagnostic?.subscriptions?.refreshTicket===prior)await readDiagnostics();
  }
 }
 function submitSubscriptionRefresh(action,revision){
  return run(async()=>{const result=await client.act(action,revision);loadedAt=Date.now();const status=result.lastOperation?.status;
   if(status==='succeeded'){void refreshProfiles();notice(action.type==='subscription-select'?'Подписка выбрана. Серверы обновлены.':'Подписка обновлена. Туннель не прерывался.','good');}
   else notice(status==='pending'?(action.type==='subscription-select'?'Выбираем подписку…':'Обновляем у поставщика…'):'Действие не подтверждено. Проверь состояние.','warn');
  },action.type==='subscription-select'?'Выбираем подписку…':'Получение подписки…');
 }
 function ask(action,title,detail,diff){
  const s=client.snapshot;if(busy||!can(s,action.type)||observationStatus(s)!=='observed')return;
  confirmation={action,revision:s.revision};text('confirm-submit','Подтвердить');text('confirm-title',title);text('confirm-detail',detail);text('confirm-revision',`REV ${s.revision}. При изменении состояния запрос отклоняется.`);
  $('confirm-diff').hidden=!diff;$('confirm-list-wrap').hidden=!diff;
  $('confirm-list-wrap').open=false;
  if(diff){showDiff('confirm',diff[0],diff[1]);renderList('confirm-list',diff[1]);}else renderList('confirm-list',[]);
  dialog.showModal();$('cancel-confirm').focus();
 }
 const toggle=(id,key,type)=>$(id).addEventListener('click',()=>{const o=client.snapshot?.observed;if(!o)return;if(type==='power'&&o.retryPending)return ask({type,value:false},'Отменить повтор подключения?','Клиент останется остановлен. Автозапуск при загрузке не изменится.');const value=!o[key];ask({type,value},`${value?'Включить':'Выключить'}: ${labels[type]}?`,`${boolLabel(o[key])} → ${boolLabel(value)}${type==='power'?'. Может изменить сеть хоста.':''}`);});
 toggle('power','running','power');toggle('autostart','autostart','autostart');toggle('health','healthCheck','health-check');
 $('refresh').addEventListener('click',()=>{fixtureState=null;refresh();});$('node-select').addEventListener('change',syncControls);
 for(const id of ['fixture-profile','fixture-selector'])$(id).addEventListener('change',syncControls);
 async function fixtureAction(id,action){
  if(busy||$(id).disabled)return;const expected=fixtureState?.revision;busy=true;syncControls();text('fixture-result','Проверка тестового состояния…');
  try{fixtureState=await client.subscriptionFixture(action,expected);text('fixture-result',fixtureState.proposal?'Предложение подготовлено; состояние не изменено.':'Тестовый снимок подтверждён.');}
  catch{fixtureState=null;text('fixture-result','Тестовый снимок недоступен. Повтор автоматически не выполнялся.');}
  finally{busy=false;if(client.sessionExpiresAt){renderFixture();syncControls();}else render();}
 }
 $('fixture-refresh').addEventListener('click',()=>fixtureAction('fixture-refresh'));
 $('fixture-use').addEventListener('click',()=>fixtureAction('fixture-use',{type:'subscription-prepare',operation:'use',number:Number($('fixture-profile').value)}));
 $('fixture-remove').addEventListener('click',()=>fixtureAction('fixture-remove',{type:'subscription-prepare',operation:'remove',number:Number($('fixture-profile').value)}));
 $('fixture-import').addEventListener('click',()=>fixtureAction('fixture-import',{type:'subscription-prepare',operation:'import'}));
 $('fixture-publish').addEventListener('click',()=>fixtureAction('fixture-publish',{type:'subscription-publish',selector:Number($('fixture-selector').value)}));
 $('fixture-rollback').addEventListener('click',()=>fixtureAction('fixture-rollback',{type:'subscription-rollback'}));
 function showConnectivity(ok){
  text('power-state',ok?'Подключено':'Нет ответа');
  $('power-state').closest('.channel').dataset.state=ok?'on':'unknown';
  $('power').setAttribute('aria-label','Клиент VPN: '+$('power-state').textContent+'. Выключить');
 }
 function autoCheck(){
  const s=client.snapshot;
  if(doc.hidden||busy||tunnelBasis||!s?.observed?.running||s.observed.connectionMode!=='tun'||
     observationStatus(s)!=='observed'||(s===checkedBasis&&Date.now()-checkedAt<60000))return;
  $('tunnel-check').click();
 }
 doc.addEventListener('visibilitychange',autoCheck);
 $('tunnel-check').addEventListener('click',async()=>{
  if($('tunnel-check').disabled)return;
  const basis=client.snapshot;tunnelBasis=basis;syncControls();text('tunnel-result','Проверяем HTTPS…');
  const tun=basis?.observed?.connectionMode==='tun';
  if(tun){text('power-state','Проверка…');$('power-state').closest('.channel').dataset.state='unknown';}
  let ok=false;
  try{
   const r=await client.tunnelCheck();if(client.snapshot!==basis)return;
   ok=r.status==='measured';tunnelHistory=recordTunnelHistory(tunnelHistory,r);renderTunnelHistory();
   text('tunnel-result',r.status==='measured'?`${r.ms} мс · ${r.selected} · HTTPS 204 · ${new Date(r.at).toLocaleTimeString('ru-RU')}`:'Клиент запущен, но HTTPS не подтверждён. Проверь другой сервер.');
  }catch{if(client.snapshot===basis)text('tunnel-result','Проверка HTTPS недоступна.');}
  finally{
   if(tun&&client.snapshot===basis){checkedBasis=basis;checkedAt=Date.now();verified=ok;showConnectivity(ok);}
   if(tunnelBasis===basis)tunnelBasis=null;if(client.sessionExpiresAt)syncControls();else if(!busy){dismiss();render();}}
 });
 async function fetchLatency(mode){
  const key=latencyKey(client.snapshot?.observed);if(browsing()||!key||pingLoading||busy||!client.sessionExpiresAt||client.snapshot?.readOnly||observationStatus(client.snapshot)!=='observed')return;
  pingLoading=true;syncControls();try{const p=await client.serverPing(mode);if(browsing()||latencyKey(client.snapshot?.observed)!==key||!client.sessionExpiresAt)return;pingRoute=key;pingLoadedKey=key;pingResult=p;renderServers(client.snapshot.observed);}
  catch{if(!browsing()&&latencyKey(client.snapshot?.observed)===key){pingLoadedKey=key;pingResult=null;renderServers(client.snapshot?.observed);text('server-ping-status',foEligible()?'Пинг ICMP недоступен. Повтори.':'Проверка недоступна. Повтори.');}}
  finally{pingLoading=false;if(client.sessionExpiresAt)syncControls();else render();}
 }
 $('server-ping').addEventListener('click',()=>{if(!$('server-ping').disabled)void fetchLatency('start');});
 const latencyTimer=setInterval(()=>{const key=latencyKey(client.snapshot?.observed);if(!doc.hidden&&['overview','inventory'].includes(doc.body.dataset.route)&&key&&(pingResult?.status==='running'||pingLoadedKey!==key))void fetchLatency('status');},1200);
 $('tunnel-history-sort').addEventListener('change',renderTunnelHistory);
 $('rule-import').addEventListener('change',async()=>{const input=$('rule-import'),file=input.files?.[0];input.value='';if(!file||busy||!can(client.snapshot,'config-propose')||observationStatus(client.snapshot)!=='observed')return;const rev=client.snapshot.revision;try{if(file.size>65536)throw Error('Файл превышает 64 КиБ.');const contents=await file.text();if(busy||!client.sessionExpiresAt||client.snapshot?.revision!==rev)return;const result=mergeRuleImport($('rule-draft').value,contents);$('rule-draft').value=result.rules.join('\n');notice(`В черновике +${result.added} правил. Не применено.`);}catch(e){notice(e.message,'bad');}});
 $('maintenance-cli-stage').addEventListener('click',()=>void submitCliUpdate());
 $('web-update-target').addEventListener('change',syncControls);
 $('web-update-check').addEventListener('click',()=>void refreshMaintenanceSection(true));
 $('web-update-activate').addEventListener('click',()=>void submitWebUpdate('activate'));
 $('web-update-rollback').addEventListener('click',()=>void submitWebUpdate('rollback'));
 $('maintenance-check').addEventListener('click',()=>void refreshMaintenanceSection());
 doc.defaultView.addEventListener('hashchange',()=>{if(doc.defaultView.location.hash==='#capabilities/releases')syncCompactMaintenance();});
 $('release-check').addEventListener('click',async()=>{if(busy)return;busy=true;notice('Проверка релиза…','warn');syncControls();try{const r=await client.release();reviewVersion=r.status==='update-available'?r.version:null;text('release-prepare-result','Проверка файлов не выполнена.');text('release-result',`Установлена ${r.installed} · доступна ${r.version} · ${r.status==='update-available'?'есть обновление':r.status==='up-to-date'?'актуальная версия':'локальная версия новее'}. Ничего не установлено.`);notice('Проверка версии завершена.');}catch(e){reviewVersion=null;text('release-prepare-result','Проверка файлов не выполнена.');text('release-result','Не удалось проверить версию.');notice(e.status?e.message:'Проверка версии недоступна.','bad');}finally{busy=false;if(client.sessionExpiresAt)syncControls();else render();}});
 $('release-prepare').addEventListener('click',async()=>{if(busy||!reviewVersion||$('release-prepare').disabled)return;busy=true;syncControls();text('release-prepare-result','Проверяем файлы…');try{const r=await client.prepareRelease(reviewVersion);text('release-prepare-result',`${r.version} · SHA-256 архива: ${r.sha256} · SHA-256 бинарного файла: ${r.binarySha256}. Контрольная сумма и структура проверены; подлинность независимо не подтверждена. Файлы не сохранены, ничего не установлено и не запущено.`);}catch(e){reviewVersion=null;text('release-prepare-result','Проверка файлов не выполнена. Проверь версию заново.');}finally{busy=false;if(client.sessionExpiresAt)syncControls();else render();}});
 for(const [id,event] of [['server-search','input'],['server-protocol','change'],['server-country','change'],['server-sort','change']])$(id).addEventListener(event,()=>{renderServers(client.snapshot?.observed);syncControls();});
 for(const key of ['http','socks'])$('instance-'+key+'-copy').addEventListener('click',async()=>{const input=$('instance-'+key);if(!client.sessionExpiresAt||!input.value)return;input.select();try{await doc.defaultView.navigator.clipboard.writeText(input.value);notice('Адрес скопирован.');}catch{notice('Выделен адрес для копирования.','warn');}});
 $('diagnostics-refresh').addEventListener('click',()=>{if(!$('diagnostics-refresh').disabled)void readDiagnostics();});
 $('select-node').addEventListener('click',()=>{
   const o=client.snapshot?.observed,id=$('node-select').value;if($('select-node').disabled)return;
   if(o?.profileNavigation){
    const other=browsing(),list=other||o,index=list.serverIds.indexOf(id);if(index<0)return;
    const number=other?.number??o.selectedProfile,name=other?.title??$('inventory-profile').textContent;
    const detail=o.running?'Будет короткий разрыв. Если запуск или проверка HTTPS не пройдёт, попробуем вернуть прежний сервер.':'Клиент останется выключенным. Сервер будет использован при следующем запуске.';
    return ask({type:'profile-switch',value:{number,id,ticket:o.catalogRevision}},o.running?'Переключить сервер?':'Назначить сервер?',
     `${name} → ${list.serverLabels?.[index]??id}. ${detail} Автозапуск не изменится.`);
   }
   if(o?.serverIds.includes(id)&&(o.selected!==id||o.connectionPending)){const label=o.serverLabels?.[o.serverIds.indexOf(id)],target=label&&label!==id?label+' ('+id+')':id;
   ask({type:'select',id},'Выбрать сервер?',`${target}. ${o.running?'Соединение может прерваться.':'Для следующего подключения.'}`);}});
 $('propose-form').addEventListener('submit',e=>{e.preventDefault();const o=client.snapshot?.observed;if(!o||busy)return;try{const exclusions=parseExclusions($('rule-draft').value);if(JSON.stringify(exclusions)===JSON.stringify(o.exclusions)){notice('Нет изменений.','warn');return;}if(new TextEncoder().encode(JSON.stringify({revision:client.snapshot.revision,action:{type:'config-propose',value:{exclusions}}})).length>8192)throw new Error('Запрос превышает 8 КиБ. Сократи список.');ask({type:'config-propose',value:{exclusions}},'Создать предложение?', 'Правила хоста не меняются. Применение — отдельное подтверждение.',[o.exclusions,exclusions]);}catch(error){notice(error.message,'bad');}});
 $('apply-proposal').addEventListener('click',()=>{const s=client.snapshot;if(!s?.observed||!s.proposal)return;ask({type:'config-apply',proposalRevision:s.proposal.revision},'Применить правила?',`Предложение REV ${s.proposal.revision}. Изменение может повлиять на маршрутизацию.`,[s.observed.exclusions,s.proposal.config.exclusions]);});
 $('cancel-confirm').addEventListener('click',dismiss);dialog.addEventListener('cancel',dismiss);
 $('confirm-submit').addEventListener('click',()=>{if(!confirmation||busy)return;const {action,revision}=confirmation;run(async()=>{
  const result=await client.act(action,revision);loadedAt=Date.now();const status=result.lastOperation?.status;
  if(status!=='pending'&&result.observed?.connectionMode&&action.type!=='config-propose')void readDiagnostics();
  notice(status==='succeeded'?'Результат подтверждён.':status==='proposed'?'Предложение сохранено · не применено.':status==='pending'?'Операция выполняется.':status==='unknown'?'Результат неизвестен. Запрос не повторялся.':'Результат не подтверждён. Проверь состояние.',status==='succeeded'?'good':status==='failed'?'bad':'warn');
 },'Выполняется · показан прежний снимок. Не повторяй действие.');});
 $('logout').addEventListener('click',()=>{if(!client.sessionExpiresAt||busy)return;run(async()=>{
  await client.logout();loadedAt=null;
  if(updatePoll!==null)doc.defaultView.clearTimeout(updatePoll);
  updatePoll=null;webAccepted=cliAccepted=maintenanceBasis=null;
  notice('Выход выполнен. Сеанс провайдера может оставаться активным.');
 },'Завершение сеанса…');});
 const timer=setInterval(()=>{
  if(busy)return;
  void readFo();
  if(sessionWasActive&&!client.sessionExpiresAt){dismiss();render();notice('Сеанс истёк. Войди снова.','warn');return;}
  if(!Array.isArray(client.snapshot?.capabilities)||client.snapshot.lastOperation?.status!=='pending'){autoCheck();return;}
  void run(async()=>{
   await client.refresh();loadedAt=Date.now();const {type,status}=client.snapshot?.lastOperation??{};
   if(status==='pending'){notice('Операция выполняется…','warn');return;}
   if(['subscription-refresh','subscription-select'].includes(type)){
    void refreshProfiles();
    notice(status==='succeeded'?(type==='subscription-select'?'Подписка выбрана. Серверы обновлены.':'Подписка обновлена. Туннель не прерывался.'):'Обновление не подтверждено. Проверь состояние; повтора нет.',status==='succeeded'?'good':'warn');return;
   }
   void readDiagnostics();
   if(type==='profile-switch'){
    const op=client.snapshot.lastOperation;
    if(status==='succeeded'){
     doc.defaultView.location.hash='overview';notice(client.snapshot.observed.running?'Сервер переключён. HTTPS проверен.':'Сервер назначен для следующего запуска.','good');
    }else notice(op.rolledBack?'Новый сервер не прошёл проверку. Вернули прежний сервер.':'Переключение не подтверждено. Обнови состояние.','warn');
    return;
   }
   if(isMembership(type)){notice('Проверь обновлённый список подписок.','warn');return;}
   notice(status==='succeeded'?'Результат подтверждён.':'Результат не подтверждён. Проверь состояние перед повтором.',status==='succeeded'?'good':'warn');
  },'Проверка операции…');
 },2000);
 doc.defaultView?.addEventListener('pagehide',()=>{dismiss();$('dashboard').hidden=true;});
 doc.defaultView?.addEventListener('pageshow',e=>{if(e.persisted)doc.defaultView.location.reload();});
 routingUi=routingFeatures.mountRoutingLibrary(doc,client,{notice,onBusyChange:syncControls,canLoad:()=>!busy&&!!client.snapshot&&!client.snapshot.readOnly&&observationStatus(client.snapshot)!=='pending',canEdit:()=>!busy&&observationStatus(client.snapshot)==='observed'&&can(client.snapshot,'config-propose'),openDraft:rules=>{if(busy||!can(client.snapshot,'config-propose'))return;draftBasis=JSON.stringify(client.snapshot.observed.exclusions);$('rule-draft').value=rules.join('\n');location.hash='routing/edit';$('propose-form').requestSubmit();}});
 render();void refresh();return ()=>{clearInterval(timer);clearInterval(latencyTimer);};
}
if(typeof document!=='undefined')mountOwnerUi(document);

if(typeof document!=='undefined'){
// Presentation fragment bundled after mountOwnerUi. It owns no transport.
const doc=document,$=id=>doc.getElementById(id);
const el=(tag,cls,text)=>{const n=doc.createElement(tag);if(cls)n.className=cls;if(text)n.textContent=text;return n;};
function link(route,label){const a=el('a','panel-link',label);a.href='#'+route;return a;}
function subpage(parent,route,...nodes){const panel=el('div','subpage');panel.dataset.route=route;panel.append(...nodes);$(parent).append(panel);return panel;}
function primary(parent,...nodes){const panel=el('div','primary-content');panel.append(...nodes);$(parent).prepend(panel);return panel;}
function watch(node,fn,options){const observer=new MutationObserver(fn);observer.observe(node,options);fn();}
const views={overview:'Подключение',inventory:'Серверы',subscriptions:'Подписки',routing:'Маршруты',capabilities:'Настройки'};
const nested={'overview/history':'История замеров','subscriptions/manage':'Управление подписками','routing/edit':'Редактор правил','routing/review':'Проверка изменений','capabilities/client':'Параметры клиента','capabilities/releases':'Обслуживание','capabilities/diagnostics':'Диагностика'};
const back=$('desk-back'),menu=$('desk-session');
const settings=el('div','settings-list');
const clientCard=$('autostart').closest('article'),releaseCard=$('release-check').closest('article');
clientCard.querySelector('h2').textContent='Поведение клиента';
settings.append(link('capabilities/client','Параметры клиента'),link('capabilities/diagnostics','Диагностика'),link('capabilities/releases','Обслуживание'));
primary('capabilities',settings);subpage('capabilities','capabilities/client',clientCard);subpage('capabilities','capabilities/releases',releaseCard);
const operation=$('operation-status').closest('details');doc.querySelector('[data-route="overview/history"]').append(operation);

// One inventory instance: overview embeds it; old bookmarks still open its focused view.
const catalog=$('inventory-title').closest('article'),inventory=$('inventory');catalog.classList.add('catalog');
$('inventory-title').textContent='Серверы';const head=catalog.querySelector('.card-head');head.querySelector('h2').after($('inventory-count'));head.after($('inventory-profile'));
const tools=catalog.querySelector('.toolbar'),filters=el('details','server-filters'),filterLabel=el('summary','','Фильтры'),filterBody=el('div','filter-fields');
for(const [id,title] of [['server-country','Страна'],['server-protocol','Протокол']]){const l=el('label','',title);l.append($(id));filterBody.append(l);}
filters.append(filterLabel,filterBody);tools.append(filters,$('server-sort'));const search=$('server-search');search.placeholder='Найти сервер';
const measurement=catalog.querySelector(':scope > details');measurement.querySelector('summary').textContent='Об измерениях';measurement.querySelector('summary').after($('server-ping-path'));tools.before($('server-ping-status'),$('server-ping-progress'));
watch($('server-ping-status'),()=>{$('server-ping-status').dataset.idle=String($('server-ping-status').textContent.startsWith('Нет замеров'));},{childList:true});
const select=$('node-select'),list=$('server-list'),selected=el('div','selection-label'),selectionName=el('strong','','—');selected.append(el('small','','Выбранный сервер'),selectionName);select.before(selected);
// Keep the touch search field wide. The same sort control moves into the menu.
const narrow=matchMedia('(max-width:760px)'),sortLabel=el('label','','Сортировка');filterBody.append(sortLabel);
function placeSort(){if(narrow.matches)sortLabel.append($('server-sort'));else tools.append($('server-sort'));sortLabel.hidden=!narrow.matches;}
narrow.addEventListener('change',placeSort);placeSort();
const reset=el('button','filter-reset','Сбросить фильтры');reset.type='button';filterBody.append(reset);reset.addEventListener('click',()=>{search.value='';$('server-protocol').value='';$('server-country').value='';$('server-sort').value='index';search.dispatchEvent(new Event('input'));filters.open=false;search.focus();});
function renderRows(){
 const items=[...list.children],options=[...select.options].filter(o=>o.value);const enhanced=items.every(li=>li.dataset.selector)&&items.length===options.length;
 select.parentElement.dataset.enhanced=String(enhanced||options.length===0);
 const applied=[$('server-country').value,$('server-protocol').value].filter(Boolean).length;
 filterLabel.textContent='Фильтры'+(applied?' · '+applied:'');reset.disabled=!(applied||search.value||$('server-sort').value!=='index');
 for(const item of items){if(!item.dataset.selector||!enhanced)continue;const {selector,name,protocol,country,connected,configured,ping,pingTone,pingHistory,pingHint}=item.dataset;
  let button=item.firstElementChild;
  if(!button){button=el('button','node-row');button.type='button';button.dataset.selector=selector;
   const mark=el('span','node-mark',selector.replace(/^node-/,'').padStart(2,'0'));mark.setAttribute('aria-hidden','true');const body=el('span','node-body');
   // Strip only a suffix proven to be the protocol; provider names may contain dots.
   const nameOnly=protocol&&name.endsWith(' · '+protocol)?name.slice(0,-(' · '+protocol).length):name;
   const nameLabel=el('strong','server-name',nameOnly);
   if(item.dataset.foRank){
    const rank=el('span','fo-rank',item.dataset.foRank+' ');rank.title='Приоритет в избранном';nameLabel.prepend(rank);
   }
   body.append(nameLabel,el('small','server-meta',protocol||selector));
   if(item.dataset.fo){
    const meta=el('small','fo-meta',item.dataset.fo);meta.dataset.tone=item.dataset.foTone;
    if(item.dataset.foTime)meta.title='Проверка · '+item.dataset.foTime;
    body.append(meta);
   }
   const latency=el('span','node-latency'),value=el('span','server-ping-value',ping||'—');value.dataset.tone=pingTone||'neutral';latency.title=pingHint||'Нет замера';latency.append(value,el('small','server-ping-history',pingHistory));
   button.append(mark,body,latency,el('span','row-state'));item.replaceChildren(button);
  }
  const pressed=selector===select.value;button.setAttribute('aria-pressed',String(pressed));button.disabled=select.disabled;button.dataset.connected=connected;
  button.lastChild.textContent=connected==='true'?'Текущий':configured==='true'?'Назначен':pressed?'Выбран':'';
 }
 const option=options.find(o=>o.value===select.value);selectionName.textContent=option?.textContent??'Не выбран';selected.firstChild.textContent=option?'Выбран':'Сервер не выбран';if(!option)selectionName.textContent='';
}
list.addEventListener('click',event=>{const b=event.target.closest('button[data-selector]');if(!b||b.disabled||select.disabled)return;select.value=b.dataset.selector;select.dispatchEvent(new Event('change'));});
watch(list,renderRows,{childList:true});watch(select,renderRows,{childList:true,attributes:true,attributeFilter:['disabled']});select.addEventListener('change',renderRows);
// Do not steal focus from the query or steal '/' from a text field or modal.
doc.addEventListener('keydown',e=>{if(e.key==='Escape'){if(menu.open){menu.open=false;menu.querySelector('summary').focus();}else if(filters.open){filters.open=false;filterLabel.focus();}return;}
 if(e.key==='/'&&!e.altKey&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey&&!e.target.closest('input,textarea,select,[contenteditable=true],dialog')&&!$('confirm-dialog').open&&search.getClientRects().length){e.preventDefault();search.focus();search.select();}});
doc.addEventListener('click',e=>{if(!menu.contains(e.target))menu.open=false;if(!filters.contains(e.target))filters.open=false;});
// Preserve all original controls and their gating, including optional management.
const profiles=$('subscription-list').closest('article'),managed=$('managed-subscriptions');profiles.classList.add('subscription-workspace');
const sourceDetails=profiles.querySelector('details');sourceDetails.querySelector('summary').textContent='Источник';const subStatus=$('subscription-status');sourceDetails.querySelector('p:not([id])').textContent='Выбор профиля не переключает работающий VPN.';$('subscription-operator-note').hidden=true;
watch(subStatus,()=>{if(subStatus.textContent.startsWith('Локальный кэш'))sourceDetails.querySelector('summary').after(subStatus);else $('subscription-list').before(subStatus);},{childList:true});
profiles.querySelector('h2').textContent='Профили';const manageLink=link('subscriptions/manage','Управлять подписками');profiles.append(manageLink);primary('subscriptions',profiles);subpage('subscriptions','subscriptions/manage',managed);
const stepsBar=el('div','progress-steps');for(const label of ['Профиль','Проверка','Применение','Результат'])stepsBar.append(el('span','',label));$('managed-current').before(stepsBar);
watch(managed,()=>manageLink.hidden=managed.hidden,{attributes:true,attributeFilter:['hidden']});
const rules=$('observed-rules').closest('article'),editor=$('propose-form').closest('article'),review=$('proposal-review'),rulegrid=rules.parentElement;
const current=el('details','card routing-current');current.append(el('summary','','Действующие правила'),rules,link('routing/edit','Редактор правил'));$('routing-current-slot').append(current);
const resume=link('routing/review','К проверке →');$('routing-review-slot').append(resume);primary('routing',$('routing-library'));subpage('routing','routing/edit',editor);subpage('routing','routing/review',review);rulegrid.remove();
const recovery=link('capabilities/diagnostics','Диагностика');$('empty').append(recovery);
function recoveryVisibility(){recovery.hidden=$('diagnostics').hidden||doc.body.dataset.route==='capabilities/diagnostics';}
watch($('diagnostics'),recoveryVisibility,{attributes:true,attributeFilter:['hidden']});
function renderRoute(focus=false){
 let route=location.hash.slice(1)||'overview';if(!Object.hasOwn(views,route)&&!Object.hasOwn(nested,route))route='overview';
 const view=route.split('/')[0];if((route==='subscriptions/manage'&&managed.hidden)||(route==='routing/review'&&review.hidden)){if(!$('dashboard').hidden){location.replace('#'+view);return;}}
 doc.body.dataset.view=view;doc.body.dataset.route=route;const title=$('view-title');title.textContent=nested[route]||views[view];doc.title=title.textContent+' · Happ Control';
 const target=route==='inventory'?inventory:$('desk-catalog');if(catalog.parentElement!==target)target.append(catalog);
 for(const panel of doc.querySelectorAll('.view'))panel.hidden=panel.id!==view;
 for(const panel of doc.querySelectorAll('.view > .primary-content'))panel.hidden=route!==view;
 for(const panel of doc.querySelectorAll('.subpage'))panel.hidden=panel.dataset.route!==route;
 const parent=route==='inventory'?'overview':view;back.hidden=parent===route;back.href='#'+parent;back.textContent='← '+views[parent];
 for(const a of doc.querySelectorAll('.nav a')){if(a.hash==='#'+parent)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');}
 doc.querySelector('.wrap').scrollTop=0;menu.open=false;filters.open=false;recoveryVisibility();if(focus)title.focus({preventScroll:true});
}
window.addEventListener('hashchange',()=>renderRoute(true));renderRoute();
watch(review,()=>{resume.hidden=review.hidden;if(!review.hidden&&doc.body.dataset.route==='routing/edit')location.hash='routing/review';else if(review.hidden&&!$('dashboard').hidden&&doc.body.dataset.route==='routing/review')location.replace('#routing');},{attributes:true,attributeFilter:['hidden']});
new MutationObserver(()=>{if(!$('dashboard').hidden&&['subscriptions/manage','routing/review'].includes(doc.body.dataset.route))renderRoute();}).observe($('dashboard'),{attributes:true,attributeFilter:['hidden']});
const themeToggle=$('theme-toggle');function setTheme(t){doc.documentElement.dataset.theme=t;themeToggle.textContent=t==='dark'?'Светлая тема':'Тёмная тема';}
let theme='light';try{if(localStorage.getItem('happ-workbench-theme')==='dark')theme='dark';}catch{}setTheme(theme);
themeToggle.addEventListener('click',()=>{const t=doc.documentElement.dataset.theme==='dark'?'light':'dark';setTheme(t);try{localStorage.setItem('happ-workbench-theme',t);}catch{}});

// Hide irrelevant workflow stages in the idle/running/review states. The
// visible result/status remains the source of truth, and buttons retain the
// original disabled state and original confirmation handlers.
function steps(){
 const current=$('managed-current').textContent;
 const profile=$('managed-profile'),candidate=$('managed-selector');
 $('managed-choose-step').hidden=profile.options.length<=1||profile.disabled;
 $('managed-approve-step').hidden=candidate.options.length<=1||candidate.disabled;
 const running=current.includes('Сначала явно выключи');
 const phase=$('managed-proposal').textContent;const index=phase.startsWith('Опубликовано')?3:phase.startsWith('Подтверждено')?2:phase.startsWith('Подготовлено')?1:0;[...stepsBar.children].forEach((step,i)=>step.dataset.now=String(i===index));
 $('managed-proposal').hidden=running||$('managed-proposal').textContent==='Нет предложения.';
 let link=$('managed-help-link');if(!link){link=doc.createElement('a');link.id='managed-help-link';link.className='chip-link';link.href='#overview';link.textContent='К подключению →';$('managed-current').after(link);}
 link.hidden=!running;
}
new MutationObserver(steps).observe($('managed-subscriptions'),{childList:true,subtree:true,attributes:true,attributeFilter:['disabled']});steps();
// Compact routine success; never suppress warnings or unknown results.
const notice=$('notice');new MutationObserver(()=>{const routine=notice.dataset.tone==='neutral'&&notice.textContent==='Состояние обновлено.';notice.dataset.routine=String(routine);}).observe(notice,{childList:true,attributes:true,attributeFilter:['data-tone']});
const capability=$('capability-note'),warning=doc.createElement('p');warning.className='notice';warning.dataset.tone='warn';warning.hidden=true;warning.setAttribute('role','status');$('dashboard').before(warning);
function pendingNotice(){const pending=capability.textContent.startsWith('Ожидается подтверждение или откат');warning.hidden=!pending||$('dashboard').hidden;warning.textContent=pending?'Подписка ожидает подтверждения или отката. Настройки временно заблокированы.':'';}
new MutationObserver(pendingNotice).observe(capability,{childList:true});new MutationObserver(pendingNotice).observe($('dashboard'),{attributes:true,attributeFilter:['hidden']});pendingNotice();

}

/* Twemoji artwork © Twitter and contributors, CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).
   Twemoji Mozilla, flag subset by TalkJS (country-flag-emoji-polyfill 0.1.10); font unmodified. */
if(typeof document!=='undefined' && document.fonts && typeof FontFace==='function'){
 const bytes=Uint8Array.from(atob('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'),c=>c.charCodeAt(0));
 const face=new FontFace('Happ Flags',bytes,{unicodeRange:'U+1F1E6-1F1FF',weight:'100 900',display:'swap'});
 document.fonts.add(face);face.load().catch(()=>document.fonts.delete(face));
}

// Pure view projection. Bundled into the existing authenticated owner client.
export function maintenanceLabels(report){
 const states={unknown:'Неизвестно','externally-managed':'Внешняя установка','not-installed':'Не установлен',installed:'Установлен','update-available':'Доступно обновление','installed-newer':'Установленная версия новее','up-to-date':'Актуальная версия'};
 const version=v=>v===null?'—':typeof v==='string'&&/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/.test(v)?v:(()=>{throw Error('Invalid version');})();
 if(report!==null&&report?.activationAllowed!==false)throw Error('Invalid maintenance report');
 const channel=v=>{
  if(report===null)return {installed:'—',available:'—',state:'Не проверено'};
  if(!v||!Object.hasOwn(states,v.state)||!['reviewed','not-checked','rejected','unavailable'].includes(v.metadata)||v.activation!=='local-administrator-only')throw Error('Invalid maintenance channel');
  const available=version(v.available);
  return {installed:version(v.installed),available:available==='—'?(v.metadata==='unavailable'?'Недоступно':v.metadata==='rejected'?'Не подтверждено':available):available,state:states[v.state]};
 };
 return {control:channel(report?.control),cli:channel(report?.cli)};
}

// Appended only to assembled full-runtime owner UI.
function maintenanceVersion(v){return typeof v==='string'&&/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/.test(v);}
export function checkedStageReceipt(r,channel,version){
 const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
 const validName=channel==='control'?r?.name==='full-runtime.tar.gz':['happ-linux-amd64.tar.gz','happ-linux-arm64.tar.gz'].includes(r?.name);
 if(!['control','cli'].includes(channel)||r?.channel!==channel||!maintenanceVersion(version)||r.version!==version||!validName||!digest(r.sha256)||(channel==='cli'&&!digest(r.binarySha256))||r.integrityVerified!==true||r.authenticityVerified!==false||r.applied!==false)throw Error('Некорректная квитанция карантина.');
 return r;
}
export function checkedMaintenanceDownloads(r){
 if(!r||typeof r.unavailable!=='boolean'||!r.candidates||!r.staged)throw Error('Некорректные сведения об архивах.');
 for(const key of ['control','cli']){
  if(r.candidates[key]!==null&&!maintenanceVersion(r.candidates[key]))throw Error('Некорректная версия архива.');
  if(r.staged[key]!==null)checkedStageReceipt(r.staged[key],key,r.staged[key]?.version);
 }
 return r;
}
export function maintenanceDownloadText(report,key){
 if(!report)return 'Проверьте сведения';
 if(report.unavailable)return 'Карантин недоступен · обратитесь к локальному администратору';
 const r=report.staged[key],candidate=report.candidates[key];
 if(r)return `${r.version} · maintenance-staging/${key}/${r.name} · SHA-256: ${r.sha256}. Проверена контрольная сумма при скачивании; подлинность не подтверждена. ${candidate&&candidate!==r.version?'Для нового архива администратор должен освободить карантин. ':''}Ничего не установлено.`;
 if(!candidate)return 'Нет подходящего архива и контрольной суммы в стабильном релизе';
 return `${candidate} · доступен для скачивания в карантин (без установки)`;
}

// Bundled into the authenticated owner UI by the existing-owner overlay.
const webDigest=v=>typeof v==='string'&&v.length===64&&/^[a-f0-9]{64}$/.test(v);
const webRelease=r=>r&&typeof r.id==='string'&&/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})(?![\s\S])/.test(r.id)&&webDigest(r.sha256);
const webSame=(a,b)=>!!a&&!!b&&a.id===b.id&&a.sha256===b.sha256;
const webOperation=o=>o==='activate'||o==='rollback';
const webRequestId=v=>typeof v==='string'&&v.length===36&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const webTransition=r=>r&&webRequestId(r.requestId)&&webRelease(r.from)&&webRelease(r.to)&&!webSame(r.from,r.to)&&webOperation(r.operation);
const webPending=r=>webTransition(r)&&r.schema===1&&webDigest(r.catalogRevision)&&Number.isSafeInteger(r.createdAt)&&r.createdAt>0;
export function checkedWebUpdateStatus(r){
 if(r?.mode!=='administrator-handoff'||r.activationAllowed!==false||!webDigest(r.catalogRevision)||!webRelease(r.active)||!(r.rollback===null||webRelease(r.rollback))||!Array.isArray(r.releases)||r.releases.length<1||r.releases.length>32||!r.releases.every(webRelease)||new Set(r.releases.map(v=>v.id)).size!==r.releases.length||!r.releases.some(v=>webSame(v,r.active))||(r.rollback&&!r.releases.some(v=>webSame(v,r.rollback)))||!['none','pending','recorded','needs-review'].includes(r.requestStatus)||!(r.pending===null||webPending(r.pending))||(r.pending===null)!==(r.requestStatus==='none')||!(r.lastResult===null||(webTransition(r.lastResult)&&['applied','rejected','failed','unknown'].includes(r.lastResult.outcome))))throw Error('Некорректные сведения об обновлении панели.');
 return r;
}
export function checkedWebUpdateReceipt(r,action,from){
 if(r?.activationAllowed!==false||!webPending(r.request)||r.request.operation!==action.operation||r.request.catalogRevision!==action.catalogRevision||!webSame(r.request.to,action.target)||!webSame(r.request.from,from))throw Error('Некорректная квитанция запроса.');return r;
}
export function webUpdateChoices(r){return r&&r.pending===null&&r.lastResult?.outcome!=='unknown'?r.releases.filter(v=>!webSame(v,r.active)&&!webSame(v,r.rollback)):[];}
export function webRollbackChoice(r){return r&&r.pending===null&&r.lastResult?.outcome!=='unknown'?r.rollback:null;}
export function webUpdateSummary(r){
 if(!r)return 'Нет подтверждённого локального каталога. Обновите статус.';
 const labels={applied:'Администратор подтвердил переключение',rejected:'Запрос отклонён администратором',failed:'Администратор сообщил об ошибке',unknown:'Результат неизвестен · требуется проверка администратора'};
 const last=r.lastResult,pending=r.pending;
 const lastText=last?`${labels[last.outcome]}: ${last.from.id} → ${last.to.id} (${last.requestId}). `:'';
 if(!pending)return lastText+'Нет ожидающего запроса.';
 const transition=`${pending.operation==='rollback'?'Откат':'Обновление'}: ${pending.from.id} → ${pending.to.id} (${pending.requestId}). `;
 return lastText+transition+(r.requestStatus==='recorded'?'Результат записан · администратор должен освободить слот.':r.requestStatus==='needs-review'?'Каталог изменился · требуется проверка администратора.':'Запрос принят · ожидает локального администратора. Установка не выполнена панелью.');
}

// Presentation only. Existing release/download/admin authority is unchanged.
function newerMaintenanceVersion(candidate, installed){
 if(!maintenanceVersion(candidate)||!maintenanceVersion(installed))return false;
 const a=candidate.slice(1).split('.').map(Number),b=installed.slice(1).split('.').map(Number);
 for(let i=0;i<3;i++)if(a[i]!==b[i])return a[i]>b[i];return false;
}
export function compactApprovedUpdates(report,installed){
 // A transition that has not been finalized must not be mistaken for an
 // available update or another permission to activate a different release.
 if(!report||report.active.id!==installed)return [];
 return webUpdateChoices(report).filter(r=>newerMaintenanceVersion(r.id,installed)).sort((a,b)=>newerMaintenanceVersion(a.id,b.id)?-1:newerMaintenanceVersion(b.id,a.id)?1:0);
}
export function compactMaintenanceDownload(report,key,installed){
 if(!report)return {ready:false,status:'Не проверено'};
 if(report.unavailable)return {ready:false,status:'Обновление недоступно'};
 if(report.staged[key])return {ready:false,status:'Скачано · требуется установка администратором'};
 const v=report.candidates[key];
 if(!v)return {ready:false,status:'Нет доступного пакета'};
 if(installed&&installed!=='—'&&!newerMaintenanceVersion(v,installed))return {ready:false,status:'Новой версии нет'};
 if(!maintenanceVersion(installed))return {ready:false,status:'Версия на хосте не подтверждена'};
 return {ready:true,status:'Доступно · установка администратором'};
}
export function compactWebUpdateStatus(report,installed){
 if(!report)return 'Каталог установки недоступен';
 if(report.requestStatus==='needs-review'||report.lastResult?.outcome==='unknown'||report.active.id!==installed)return 'Требуется завершить проверку обновления';
 if(report.pending)return report.requestStatus==='recorded'?'Результат ожидает завершения':'Запрос отправлен · ожидает администратора';
 const latest=compactApprovedUpdates(report,installed)[0];
 if(latest)return 'Готово к установке · нужен администратор';
 return '';
}

// Authenticated maintenance presentation contract; no process execution.
const cliUiEntry=r=>r&&maintenanceVersion(r.version)&&!/[\r\n]/.test(r.version)&&webDigest(r.archiveSha256)&&webDigest(r.binarySha256);
const cliUiSame=(a,b)=>!!a&&!!b&&a.version===b.version&&a.archiveSha256===b.archiveSha256&&a.binarySha256===b.binarySha256;
function cliUiTransition(r){return r&&webRequestId(r.requestId)&&cliUiEntry(r.from)&&cliUiEntry(r.to)&&newerMaintenanceVersion(r.to.version,r.from.version);}
function cliUiRequest(r){return cliUiTransition(r)&&r.schema===1&&webDigest(r.catalogRevision)&&Number.isSafeInteger(r.createdAt)&&r.createdAt>0;}
export function checkedCliUpdateStatus(r){
 if(!r||typeof r.automatic!=='boolean'||!webDigest(r.catalogRevision)||!(r.selected===null||cliUiEntry(r.selected))||!Array.isArray(r.available)||r.available.length>32||!r.available.every(x=>r.selected&&cliUiEntry(x)&&newerMaintenanceVersion(x.version,r.selected.version))||new Set(r.available.map(x=>x.version)).size!==r.available.length||!(r.pending===null||cliUiRequest(r.pending))||!(r.lastResult===null||cliUiTransition(r.lastResult)&&['applied','failed','unknown','rejected'].includes(r.lastResult.outcome)))throw Error('Некорректный статус обновления');
 return r;
}
export function checkedCliUpdateReceipt(r,action){
 if(!cliUiRequest(r?.request)||r.request.catalogRevision!==action.catalogRevision||!cliUiSame(r.request.to,action.target))throw Error('Некорректный запрос обновления');return r;
}

// Bundled into the existing server mode module and browser owner bundle.
// checkedMode comes from the common instance-mode schema in both contexts.
export function createModeSettingsContract(checkedMode){
 const exact=(v,keys)=>v!==null&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype&&Reflect.ownKeys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
 const digest=v=>typeof v==='string'&&v.length===64&&/^[a-f0-9]{64}$/.test(v);
 const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const types=['mode-inspect','mode-review','mode-select'];
 function request(action){
  if(exact(action,['type'])&&action.type==='mode-inspect')return {op:action.type};
  if(!exact(action,['type','value'])||!types.includes(action.type))throw Error('Invalid mode request');
  const v=action.value;
  if(action.type==='mode-review'&&exact(v,['revision','desired'])&&digest(v.revision))return {op:action.type,revision:v.revision,desired:checkedMode(v.desired)};
  if(action.type==='mode-select'&&exact(v,['ticket','desired','confirmed'])&&digest(v.ticket)&&v.confirmed===true)return {op:action.type,ticket:v.ticket,desired:checkedMode(v.desired),confirmed:true};
  throw Error('Invalid mode request');
 }
 function settings(v){
  if(!exact(v,['desired','applied','editable','autostart','exclusionCount','revision'])||typeof v.editable!=='boolean'||typeof v.autostart!=='boolean'||!Number.isSafeInteger(v.exclusionCount)||v.exclusionCount<0||v.exclusionCount>1024||!digest(v.revision))throw Error('Invalid mode settings');
  const desired=checkedMode(v.desired),applied=v.applied===null?null:checkedMode(v.applied);
  if((applied&&!same(applied,desired))||v.editable!==(applied===null&&!v.autostart)||(desired.mode==='proxy'&&v.exclusionCount!==0))throw Error('Unsettled mode');
  return {desired,applied,editable:v.editable,autostart:v.autostart,exclusionCount:v.exclusionCount,revision:v.revision};
 }
 function result(reply,req){
  if(req.op==='mode-review'){
   if(!exact(reply,['ok','review'])||reply.ok!==true||!exact(reply.review,['from','to','ticket'])||!digest(reply.review.ticket))throw Error('Invalid mode review');
   const from=checkedMode(reply.review.from),to=checkedMode(reply.review.to);
   if(same(from,to)||!same(to,req.desired))throw Error('Unsettled mode review');
   return {ok:true,review:{from,to,ticket:reply.review.ticket}};
  }
  if(!exact(reply,['ok','settings'])||reply.ok!==true)throw Error('Invalid mode observation');
  const r=settings(reply.settings);
  if(req.op==='mode-select'&&(!same(r.desired,req.desired)||r.applied!==null||!r.editable))throw Error('Unconfirmed mode save');
  return {ok:true,settings:r};
 }
 return Object.freeze({types,request,result});
}

function browserModeSettingsContract(){
const exact=(value,keys)=>value!==null&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k));
const port=v=>Number.isInteger(v)&&v>=1024&&v<=65535;
function checkedMode(v){
 if(!exact(v,['mode','proxy']))throw Error('Invalid mode');
 if(v.mode==='tun'&&v.proxy===null)return {mode:'tun',proxy:null};
 if(v.mode==='proxy'&&exact(v.proxy,['httpPort','socksPort'])&&port(v.proxy.httpPort)&&port(v.proxy.socksPort)&&v.proxy.httpPort!==v.proxy.socksPort)return {mode:'proxy',proxy:{httpPort:v.proxy.httpPort,socksPort:v.proxy.socksPort}};
 throw Error('Invalid mode');
}

return createModeSettingsContract(checkedMode);
}
// UI editor lives in the existing authenticated owner console. The only
// mutation is a second explicit click bound to the server-reviewed proposal.
export function mountModeSettings({doc,$,client,locked,run,readDiagnostics,notice}){
 const contract=browserModeSettingsContract(),id=s=>$('instance-mode-'+s);
 let opened=null,review=null,last=null;
 const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const label=v=>v.mode==='tun'?'TUN':`Proxy · HTTP ${v.proxy.httpPort}, SOCKS5 ${v.proxy.socksPort} · 127.0.0.1`;
 function observed(){const s=client.snapshot,o=s?.observed;return client.sessionExpiresAt&&s?.readOnly!==true&&['tun','proxy'].includes(o?.connectionMode)&&s.lastOperation?.status!=='pending'?o:null;}
 const eligible=()=>{const o=observed();return !!o&&!o.running&&!o.autostart&&!o.pendingApply&&!o.retryPending;};
 function clear(){opened=null;review=null;id('editor').hidden=true;id('review-text').textContent='';}
 function desired(){
  const mode=id('target').value;
  const port=k=>{const raw=id(k+'-port').value;if(!/^[1-9]\d{0,4}$/.test(raw))throw Error('Порты должны быть целыми числами от 1024 до 65535.');return Number(raw);};
  const value={mode,proxy:mode==='proxy'?{httpPort:port('http'),socksPort:port('socks')}:null};
  return contract.request({type:'mode-review',value:{revision:opened.revision,desired:value}}).desired;
 }
 function valid(){try{const v=desired();return !same(v,opened.desired)&&!(v.mode==='proxy'&&opened.exclusionCount>0)?v:null;}catch{return null;}}
 function sync(){
  const o=observed(),ready=eligible(),busy=!!locked();
  if(!o||last?.revision!==o.catalogRevision)last=null;
  if(opened&&(!ready||opened.revision!==o.catalogRevision||opened.desired.mode!==o.connectionMode))clear();
  id('change').hidden=!o;id('change').disabled=!ready||busy;
  id('note').textContent=o?(ready?'':o.retryPending?'Сначала отмени повтор подключения.':o.pendingApply?'Сначала примени список при следующем запуске.':o.running?'Останови клиент и автозапуск.':'Отключи автозапуск.'):'Режим недоступен';
  id('editor').hidden=!opened;id('ports').hidden=id('target').value!=='proxy';
  for(const k of ['target','http-port','socks-port','cancel'])id(k).disabled=!opened||!ready||busy;
  const v=opened?valid():null;
  id('review').disabled=!opened||!ready||busy||!v;
  id('confirm').disabled=!opened||!ready||busy||!v||!review||!same(review.to,v);
  if(opened&&id('target').value==='proxy'&&opened.exclusionCount>0)id('review-text').textContent=`Proxy недоступен: ${opened.exclusionCount} TUN-исключений. Измени правила отдельно.`;
 }
 function edited(){review=null;id('review-text').textContent='';sync();}
 id('change').addEventListener('click',()=>{
  if(id('change').disabled)return;
  return run(async()=>{
   clear();const {settings}=await client.connectionModeSettings({type:'mode-inspect'}),o=observed();
   if(!settings.editable||!o||settings.revision!==o.catalogRevision||settings.desired.mode!==o.connectionMode)throw Error('Снимок изменился');
   last=opened=settings;id('target').value=settings.desired.mode;
   id('http-port').value=String(settings.desired.proxy?.httpPort??10809);id('socks-port').value=String(settings.desired.proxy?.socksPort??10808);
   notice('');
  },'Читаем сохранённый режим…');
 });
 for(const [key,event] of [['target','change'],['http-port','input'],['socks-port','input']])id(key).addEventListener(event,edited);
 id('cancel').addEventListener('click',()=>{clear();sync();notice('');});
 id('review').addEventListener('click',()=>{
  if(id('review').disabled||!opened)return;const target=valid(),source=opened;if(!target)return;
  return run(async()=>{
   review=null;id('review-text').textContent='';
   const result=await client.connectionModeSettings({type:'mode-review',value:{revision:source.revision,desired:target}});
   if(opened!==source||!same(result.review.from,source.desired))throw Error('Исходный режим изменился');
   review=result.review;id('review-text').textContent=`${label(review.from)} → ${label(review.to)}. Для следующего запуска.`;
   notice('');
  },'Проверяем настройки…');
 });
 id('confirm').addEventListener('click',()=>{
  if(id('confirm').disabled||!opened||!review)return;
  const proposal=review,source=opened;review=null;id('confirm').disabled=true;
  return run(async()=>{
   // Retire approval before any async work; never retry a write automatically.
   clear();const {settings}=await client.connectionModeSettings({type:'mode-select',value:{ticket:proposal.ticket,desired:proposal.to,confirmed:true}});
   if(settings.revision===source.revision||settings.applied!==null||!same(settings.desired,proposal.to))throw Error('Сохранение не подтверждено');
   last=settings;await client.refresh();void readDiagnostics();
   if(client.snapshot?.observed?.catalogRevision!==settings.revision||client.snapshot?.observed?.running)throw Error('Нужна свежая проверка состояния');
   notice('Режим сохранён. Клиент остановлен.','good');
  },'Сохраняем…');
 });
 doc.defaultView?.addEventListener('pagehide',()=>{clear();last=null;});doc.defaultView?.addEventListener('hashchange',()=>{clear();sync();});
 return {sync,get current(){const o=observed();return o&&last?.revision===o.catalogRevision?last:null;}};
}
