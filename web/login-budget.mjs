// Process-wide availability guard for a single-owner console. Ingress must
// additionally provide rate limits; no trust in caller-controlled IP headers.
export function createLoginBudget({now=Date.now,beginBurst=12,callbackBurst=24,windowMs=60000,maxCallbacks=4}={}){
 if(typeof now!=='function'||![beginBurst,callbackBurst,windowMs,maxCallbacks].every(n=>Number.isSafeInteger(n)&&n>0))throw Error('Invalid login budget');
 let start=null,begins=0,callbacks=0,inFlight=0;
 function rollover(){const t=now();if(!Number.isSafeInteger(t)||t<0)return false;
  if(start===null||t>=start+windowMs){start=t;begins=0;callbacks=0;}return t>=start;
 }
 return {begin(){if(!rollover()||begins>=beginBurst)return false;begins++;return true;},callback(){if(!rollover()||callbacks>=callbackBurst||inFlight>=maxCallbacks)return null;callbacks++;inFlight++;let released=false;return()=>{if(!released){released=true;inFlight--;}};}};
}
