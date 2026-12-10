import {projectProxyHealth,projectInstanceMode} from './instance-mode.mjs';
import {projectSubscriptionSnapshot} from './subscription-snapshot.mjs';
const bool=v=>typeof v==='boolean'?v:null;
function route(v){
 if(!v||typeof v.dev!=='string'||!/^[-a-zA-Z0-9_.:]{1,32}$/.test(v.dev))return null;
 const table=typeof v.table==='number'&&Number.isSafeInteger(v.table)&&v.table>=0?String(v.table):v.table;
 if(typeof table!=='string'||!/^(?:main|local|default|[0-9]{1,10})$/.test(table))return null;
 return {dev:v.dev,table};
}
// A bounded, explicit public projection. Never return command output or peer data.
export function projectDiagnostics(raw){
 if(raw?.mode!=='read-only'||typeof raw.sampledAt!=='string'||!Number.isFinite(Date.parse(raw.sampledAt)))throw Error('Invalid diagnostic sample');
 return {mode:'read-only',...(raw.connectionMode===undefined?{}:{connectionMode:projectInstanceMode(raw.connectionMode),proxyHealth:projectProxyHealth(raw.proxyHealth)}),sampledAt:new Date(raw.sampledAt).toISOString(),happ:{version:typeof raw.happ?.version==='string'&&/^v\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(raw.happ.version)?raw.happ.version:null,running:bool(raw.happ?.running),autostart:bool(raw.happ?.autostart)},tailscale:{running:bool(raw.tailscale?.running),exitNodeConfigured:bool(raw.tailscale?.exitNodeConfigured),healthWarningCount:Number.isSafeInteger(raw.tailscale?.healthWarningCount)&&raw.tailscale.healthWarningCount>=0?raw.tailscale.healthWarningCount:null},routes:{internet:route(raw.routes?.internet),lan:route(raw.routes?.lan),tailnet:route(raw.routes?.tailnet)},subscriptions:projectSubscriptionSnapshot(raw.subscriptions)};
}
// Coalesce simultaneous read-only requests; do not repeat host probes per page asset.
export function createDiagnosticsProvider(collect,{ttlMs=5000,now=Date.now}={}){
 if(typeof collect!=='function'||!Number.isSafeInteger(ttlMs)||ttlMs<0||typeof now!=='function')throw Error('Invalid diagnostics provider');let cached=null,until=0,pending=null;
 return async()=>{
  if(cached&&now()<until)return structuredClone(cached);
  if(!pending)pending=Promise.resolve().then(collect).then(projectDiagnostics).then(value=>{cached=value;until=now()+ttlMs;return value;}).finally(()=>{pending=null;});
  return structuredClone(await pending);
 };
}
