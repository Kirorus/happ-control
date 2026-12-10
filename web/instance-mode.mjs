// The administrator's desired mode is not proof of a running process.
import {readAdministratorRecord} from './web-update.mjs';
import {isIP} from 'node:net';
const exact=(value,keys)=>value!==null&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k));
const port=v=>Number.isInteger(v)&&v>=1024&&v<=65535;
export function checkedMode(v){
 if(!exact(v,['mode','proxy']))throw Error('Invalid mode');
 if(v.mode==='tun'&&v.proxy===null)return {mode:'tun',proxy:null};
 if(v.mode==='proxy'&&exact(v.proxy,['httpPort','socksPort'])&&port(v.proxy.httpPort)&&port(v.proxy.socksPort)&&v.proxy.httpPort!==v.proxy.socksPort)return {mode:'proxy',proxy:{httpPort:v.proxy.httpPort,socksPort:v.proxy.socksPort}};
 throw Error('Invalid mode');
}
export function checkedModeRecord(v){
 if(!exact(v,['schema','generation','desired','previous'])||v.schema!==1||!Number.isSafeInteger(v.generation)||v.generation<0)throw Error('Invalid instance record');
 const desired=checkedMode(v.desired),previous=v.previous===null?null:checkedMode(v.previous);
 if(previous&&JSON.stringify(previous)===JSON.stringify(desired))throw Error('Invalid instance record');
 return {schema:1,generation:v.generation,desired,previous};
}
export function observeInstanceMode(directory){
 if(directory===undefined)return null;
 try{const {value}=readAdministratorRecord(directory,'instance.json');return {desired:checkedModeRecord(value).desired,applied:null,activationAllowed:false};}catch{return null;}
}
// This release only has an administrator configuration record. Applied mode
// must later come from the verified lifecycle generation, not the desired file.
export function projectInstanceMode(v){
 if(v==null)return null;
 if(!exact(v,['desired','applied','activationAllowed'])||typeof v.activationAllowed!=='boolean'||(!v.activationAllowed&&v.applied!==null))throw Error('Invalid instance observation');
 const desired=checkedMode(v.desired),applied=v.applied===null?null:checkedMode(v.applied);
 if(applied&&JSON.stringify(applied)!==JSON.stringify(desired))throw Error('Unsettled mode');
 return {desired,applied,activationAllowed:v.activationAllowed};
}
export function projectProxyHealth(v){
 if(v==null)return null;
 if(!['unknown','stopped','running'].includes(v.process))throw Error('Invalid proxy health');
 const endpoint=r=>{
  if(!r||!['listening','unavailable','unknown'].includes(r.listener)||!['verified','failed','unknown'].includes(r.https))throw Error('Invalid endpoint');
  const verified=r.https==='verified';if(verified&&(v.process!=='running'||r.listener!=='listening'||!Number.isSafeInteger(r.ms)||r.ms<0||r.ms>10000||typeof r.exitIp!=='string'||!isIP(r.exitIp)))throw Error('Invalid proxy evidence');
  return {listener:r.listener,https:r.https,ms:verified?r.ms:null,exitIp:verified?r.exitIp:null,country:verified&&typeof r.country==='string'&&/^[A-Z]{2}$/.test(r.country)?r.country:null};
 };return {process:v.process,http:endpoint(v.http),socks:endpoint(v.socks),...(typeof v.routingUnchanged==='boolean'?{routingUnchanged:v.routingUnchanged}:{})};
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

export const modeSettingsContract=createModeSettingsContract(checkedMode);
