import {projectSubscriptions} from './subscription-view.mjs';
const count=v=>Number.isSafeInteger(v)&&v>=0?v:null;
const date=v=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}T/.test(v)&&Number.isFinite(Date.parse(v))?new Date(v).toISOString():null;
// Only Happ's short display title, never the internal alias, URL or raw data.
export function subscriptionTitle(v){
 if(typeof v!=='string'||v!==v.trim()||!v||v.length>80||!/[\p{L}\p{N}]/u.test(v)||!/^[\p{L}\p{N}\p{M}\p{So}\p{Zs}.,!&'()+_–—·-]+$/u.test(v)||/(?:\bwww\.|\b[a-f0-9]{20,}\b|[A-Za-z0-9_-]{24,}|secret|password|token)/i.test(v))return null;
 return v;
}
export function projectSubscriptionSnapshot(raw){
 if(!raw||!date(raw.capturedAt)||!Array.isArray(raw.profiles)||raw.profiles.length>2000)return null;
 return {capturedAt:date(raw.capturedAt),profiles:raw.profiles.map((s,i)=>{const title=subscriptionTitle(s?.title);return {number:i+1,...(title?{title}:{}),active:s?.active===true,cachedLinks:count(s?.cachedLinks),updatedAt:date(s?.updatedAt),expiresAt:date(s?.expiresAt),traffic:{used:count(s?.traffic?.used),total:count(s?.traffic?.total),remaining:count(s?.traffic?.remaining)}};}),...(raw.pendingApply===true?{pendingApply:true}:{}),...(typeof raw.refreshTicket==='string'&&/^[a-f0-9]{64}$/.test(raw.refreshTicket)?{refreshTicket:raw.refreshTicket}:{})};
}
export function captureSubscriptionSnapshot(state,capturedAt){
 const result=projectSubscriptionSnapshot({capturedAt,profiles:projectSubscriptions(state).map((p,i)=>({...p,title:state.subscriptions[i].title}))});
 if(!result)throw Error('Invalid snapshot');return result;
}
