// Read-only API adapter for a trusted, explicitly injected observation provider.
import {maintenanceReport} from './maintenance-report.mjs';
function result(status,body,extra={}){return {status,headers:{'cache-control':'no-store','content-type':'application/json','x-content-type-options':'nosniff',...extra},body};}
const stable=v=>typeof v==='string'&&/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/.test(v);
const exact=(v,keys)=>v!==null&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype&&Reflect.ownKeys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
export function withMaintenanceApi({next,authorize,observe,downloads,controller}={}){
 if([next,authorize,observe].some(fn=>typeof fn!=='function'))throw Error('Incomplete maintenance API dependencies');
 return async request=>{
  if(downloads&&request.path==='/api/action'&&request.body?.action?.type==='maintenance-stage'){
   const access=authorize(request);if(!access.ok)return result(access.status,{error:'Access denied'});
   if(request.method!=='POST')return result(405,{error:'Method not allowed'},{allow:'POST'});
   const b=request.body,a=b.action;
   if(!exact(b,['revision','action'])||!Number.isSafeInteger(b.revision)||b.revision<0||!exact(a,['type','channel','version'])||!['control','cli'].includes(a.channel)||!stable(a.version))return result(400,{error:'Invalid maintenance request'});
   const allowed=()=>authorize(request).ok===true&&!(controller?.readOnly??controller?.snapshot()?.readOnly);
   try{
    if(!allowed())return result(403,{error:'Read-only console'});
    const data=await observe();if(!allowed())return result(401,{error:'Access denied'});
    if(downloads.candidates(data)[a.channel]!==a.version)return result(409,{error:'Release changed; review again'});
    if(controller?.prepareWrite&&!await controller.prepareWrite())return result(403,{error:'Read-only console'});
    if(!allowed())return result(401,{error:'Access denied'});
    const receipt=await downloads.stage(a.channel,a.version,allowed);if(!allowed())return result(401,{error:'Access denied'});
    return result(200,receipt);
   }catch{return result(allowed()?503:401,{error:'Maintenance staging unavailable'});}
  }
  if(request.path!=='/api/maintenance')return next(request);
  const access=authorize(request);
  if(!access.ok)return result(access.status,{error:'Access denied'});
  if(request.method!=='GET')return result(405,{error:'Method not allowed'},{allow:'GET'});
  if(request.body!==undefined)return result(400,{error:'Body not allowed'});
  try{
   const data=await observe();const report=maintenanceReport(data);
   if(downloads){
    const candidates=downloads.candidates(data);
    try{report.downloads={candidates,staged:await downloads.observe(),unavailable:false};}
    catch{report.downloads={candidates,staged:{control:null,cli:null},unavailable:true};}
   }
   if(!authorize(request).ok)return result(401,{error:'Access denied'});
   return result(200,report);
  }catch{return result(503,{error:'Maintenance status unavailable'});}
 };
}
