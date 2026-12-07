import {createHash,randomBytes} from 'node:crypto';
import {constants} from 'node:fs';
import {open,rename,unlink,lstat} from 'node:fs/promises';
import {join} from 'node:path';
import {GROUPS,checkedLibrary,checkedCustomGroup,routingRule,composeRoutingDraft} from './routing-library-model.mjs';
const COMMIT_URL='https://api.github.com/repos/hydraponique/roscomvpn-geosite/commits/master';
const RAW='https://raw.githubusercontent.com/hydraponique/roscomvpn-geosite/';
const LIMIT=512*1024;
const fail=(status,msg='Routing library rejected')=>Object.assign(Error(msg),{status});
const sha=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
async function text(fetcher,url,signal,max){
 const r=await fetcher(url,{redirect:'error',cache:'no-store',signal,headers:{accept:'application/json,text/plain','user-agent':'Happ-Control-catalog'}});
 if(!r.ok||!r.body)throw fail(503);const reader=r.body.getReader();let size=0;const parts=[];
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>max)throw fail(503);parts.push(Buffer.from(value));}return new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts));}
 finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
}
export function parseSourceGroup(id,raw){
 if(typeof raw!=='string'||Buffer.byteLength(raw)>65536||!GROUPS.some(g=>g.id===id))throw fail(503);
 const rules=new Set();let unsupported=0;
 for(const line of raw.split(/\r?\n/)){
  const entry=line.split('#',1)[0].trim();if(!entry)continue;
  // Import explicit domain-suffix records only. Never widen other match types.
  const value=entry.startsWith('domain:')?routingRule(entry.slice(7)):null;
  if(!value||!/[a-z]$/.test(value)||!value.includes('.')){unsupported++;continue;}
  rules.add(value);
 }
 if(rules.size>1024)throw fail(503);return {id,rules:[...rules].sort(),unsupported};
}
export async function fetchRoutingCatalog(previous,{fetcher=globalThis.fetch,now=Date.now}={}){
 const signal=AbortSignal.timeout(20000);const metadata=JSON.parse(await text(fetcher,COMMIT_URL,signal,256*1024));
 const revision=metadata?.sha;if(typeof revision!=='string'||!/^[a-f0-9]{40}$/.test(revision))throw fail(503);
 if(previous?.revision===revision)return previous;
 const groups=[];for(let i=0;i<GROUPS.length;i+=6){const batch=GROUPS.slice(i,i+6);groups.push(...await Promise.all(batch.map(async g=>parseSourceGroup(g.id,await text(fetcher,RAW+revision+'/data/'+g.id,signal,65536)))));}
 if(!groups.some(g=>g.rules.length))throw fail(503);
 const old=new Map((previous?.groups??[]).map(g=>[g.id,new Set(g.rules)]));
 const changes=groups.map(g=>{const prior=old.get(g.id)??new Set(),next=new Set(g.rules);return {id:g.id,added:g.rules.filter(r=>!prior.has(r)).length,removed:[...prior].filter(r=>!next.has(r)).length};});
 return {revision,updatedAt:now(),groups,changes};
}
const initial=()=>({catalog:null,custom:[],draft:null});
const project=state=>checkedLibrary({ticket:sha(state),catalog:state.catalog,custom:state.custom,draft:state.draft});
function validate(state){if(!exact(state,['catalog','custom','draft']))throw fail(503);project(state);return state;}
export function createRoutingLibrary({directory,fetchCatalog=fetchRoutingCatalog}={}){
 // Opt-in, dedicated web-owned StateDirectory. Nothing under Happ's managed home.
 if(typeof directory!=='string'||!directory.startsWith('/')||directory==='/'||directory.includes('\0'))throw Error('Explicit library directory required');
 const path=join(directory,'library.json');let tail=Promise.resolve();
 const serial=fn=>{const p=tail.then(fn);tail=p.catch(()=>{});return p;};
 const checkDirectory=async()=>{const s=await lstat(directory);if(!s.isDirectory()||s.uid!==process.getuid()||(s.mode&0o077))throw fail(503);};
 async function read(){await checkDirectory();let f;try{f=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);}catch(e){if(e.code==='ENOENT')return initial();throw e;}
  try{const s=await f.stat();const p=await lstat(path);if(!p.isFile()||p.ino!==s.ino||p.dev!==s.dev||s.uid!==process.getuid()||s.nlink!==1||(s.mode&0o077)||s.size>LIMIT)throw fail(503);return validate(JSON.parse(await f.readFile('utf8')));}finally{await f.close();}}
 async function publish(next,authorize){validate(next);const bytes=Buffer.from(JSON.stringify(next));if(bytes.length>LIMIT)throw fail(400);const name=join(directory,'.library-'+randomBytes(16).toString('hex'));let temp;
  try{temp=await open(name,'wx',0o600);await temp.writeFile(bytes);await temp.sync();await temp.close();temp=null;if(authorize()!==true)throw fail(401);await rename(name,path);const dir=await open(directory,'r');try{await dir.sync();}finally{await dir.close();}
   const actual=await read();if(sha(actual)!==sha(next))throw fail(503);return project(actual);
  }finally{if(temp)await temp.close().catch(()=>{});await unlink(name).catch(e=>{if(e.code!=='ENOENT')throw e;});}}
 let refreshing=false;
 return Object.freeze({observe:async authorize=>{if(authorize()!==true)throw fail(401);const result=project(await read());if(authorize()!==true)throw fail(401);return result;},
  refresh:async authorize=>{if(authorize()!==true)throw fail(401);if(refreshing)throw fail(409);refreshing=true;try{const before=await read();const catalog=await fetchCatalog(before.catalog);return await serial(async()=>{if(authorize()!==true)throw fail(401);const current=await read();if(current.catalog?.revision!==before.catalog?.revision)throw fail(409);return catalog===before.catalog?project(current):publish({...current,catalog},authorize);});}finally{refreshing=false;}},
  edit:(action,authorize)=>serial(async()=>{if(authorize()!==true)throw fail(401);const state=await read();if(action?.ticket!==sha(state))throw fail(409);
   if(action.type==='routing-library-put'&&exact(action,['type','ticket','id','title','rules'])){let group;try{group=checkedCustomGroup(action.title,action.rules);}catch{throw fail(400);}
    const index=action.id===null?-1:state.custom.findIndex(g=>g.id===action.id);if(action.id!==null&&index<0)throw fail(400);if(index<0&&state.custom.length>=32)throw fail(400);
    const id=index<0?'local-'+randomBytes(16).toString('hex'):state.custom[index].id;const custom=[...state.custom];if(index<0)custom.push({id,...group});else custom[index]={id,...group};return publish({...state,custom},authorize);
   }
   if(action.type==='routing-library-remove'&&exact(action,['type','ticket','id'])&&state.custom.some(g=>g.id===action.id))return publish({...state,custom:state.custom.filter(g=>g.id!==action.id),draft:state.draft?{...state.draft,selected:state.draft.selected.filter(id=>id!==action.id)}:null},authorize);
   if(action.type==='routing-library-draft'&&exact(action,['type','ticket','selected','manual','baseline'])){let candidate;try{candidate=composeRoutingDraft(project(state),action.selected,action.manual,Number.MAX_SAFE_INTEGER);if(!candidate.valid)throw Error();}catch{throw fail(400);}const next={...state,draft:{selected:action.selected,manual:action.manual,baseline:action.baseline,target:candidate.rules}};try{validate(next);}catch{throw fail(400);}return publish(next,authorize);}
   throw fail(400);
  })});
}
