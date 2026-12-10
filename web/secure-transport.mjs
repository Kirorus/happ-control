import {hostname} from 'node:os';
import http from 'node:http';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createLoginBudget} from './login-budget.mjs';
import {serveLocalLogin} from './local-owner-login.mjs';

const routes=new Map([
 ['/api/health',{method:'GET',kind:'api'}],
 ['/api/web-update',{method:'GET',kind:'api'}],
 ['/api/cli-update',{method:'GET',kind:'api'}],
 ['/api/maintenance',{method:'GET',kind:'api'}],
 ['/api/control',{method:'GET',kind:'api'}],['/api/session',{method:'GET',kind:'api'}],['/api/diagnostics',{method:'GET',kind:'api'}],['/api/release',{method:'GET',kind:'api'}],['/api/subscription-fixture',{method:'GET',kind:'api'}],
 ['/api/action',{method:'POST',kind:'api'}],['/api/logout',{method:'POST',kind:'api'}],['/api/tunnel-check',{method:'POST',kind:'api'}],['/api/server-ping',{method:'POST',kind:'api'}],['/api/server-ping-status',{method:'POST',kind:'api'}],
 ['/api/routing-library',{method:'GET',kind:'api'}],['/api/routing-refresh',{method:'POST',kind:'api'}],
 ['/auth/login',{method:'GET',kind:'begin'}],['/auth/callback',{method:'GET',kind:'complete'}],
]);
const security={
 'cache-control':'no-store',
 'content-type':'application/json; charset=utf-8',
 'x-content-type-options':'nosniff',
 'referrer-policy':'no-referrer',
 'content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
 'x-frame-options':'DENY',
 'strict-transport-security':'max-age=31536000',
 'cross-origin-resource-policy':'same-origin',
};
function send(res,status,body,extra={}){
 const payload=body===undefined?'':JSON.stringify(body);
 res.writeHead(status,{...security,...extra,'content-length':Buffer.byteLength(payload)});
 res.end(payload);
}
function error(res,status,message,extra){send(res,status,{error:message},extra);}
function redirect(res,location,setCookie){
 send(res,303,undefined,{location,...(setCookie===undefined?{}:{'set-cookie':setCookie})});
}

/**
 * Returns an UNBOUND Node HTTP server. The trusted deployment must terminate
 * TLS and isolate this listener; origin is the exact canonical external HTTPS
 * origin and the incoming Host must match its authority. No forwarded identity.
 * ownerApi: the async handler returned by createOwnerApi, with the same origin
 * configured in its auth boundary. Only cookie, origin and x-csrf-token pass in.
 * loginFlow (trusted, injected, using the same auth boundary):
 *   begin({origin, callbackUrl}) -> {location: HTTPS URL, setCookie?: string}
 *   complete({origin, callbackUrl, query, cookie}) -> auth.establishSession result
 *   clearCookie?: string (expire the correlation cookie on callback outcomes)
 * query is the raw callback query without '?'; cookie is the raw Cookie or
 * undefined. The adapter MUST validate callback parameters, bind a transaction
 * to the browser (e.g. short-lived secure SameSite=Lax correlation cookie),
 * verify state/nonce/PKCE, issuer/audience/signature/expiry and prevent replay
 * before establishing a session. No actual OIDC implementation is supplied.
 * The adapter is responsible for trusted provider redirect destinations and
 * correlation state expiry. Success returns the session cookie only as a
 * header and redirects to the authenticated console when enabled.
 */
export function createSecureTransport({origin,ownerApi,loginFlow,maxBodyBytes=8192,ownerConsole=false}={}){
 let external;
 try{external=new URL(origin);}catch{throw new TypeError('Invalid external origin');}
 if(typeof origin!=='string'||external.protocol!=='https:'||external.origin!==origin||
    typeof ownerApi!=='function'||(loginFlow?.mode==='local'?ownerConsole!==true:typeof loginFlow?.begin!=='function')||typeof loginFlow?.complete!=='function'||
    typeof ownerConsole!=='boolean'||!Number.isSafeInteger(maxBodyBytes)||maxBodyBytes<1||maxBodyBytes>1024*1024){
  throw new TypeError('Invalid transport configuration');
 }
 const callbackUrl=`${origin}/auth/callback`;
 const clearCookie=loginFlow.clearCookie;
 if(clearCookie!==undefined){
  if(typeof clearCookie!=='string'||!clearCookie)throw new TypeError('Invalid correlation cookie');
  http.validateHeaderValue('set-cookie',clearCookie);
 }
 const clear=clearCookie===undefined?{}:{'set-cookie':clearCookie};
 const local=loginFlow.mode==='local';
 const loginBudget=createLoginBudget(local?{callbackBurst:6,maxCallbacks:1}:undefined);
 const routeTable=new Map(routes);
 if(local){
  routeTable.delete('/auth/callback');
  routeTable.set('/auth/login',{method:'GET',kind:'local-page'});
  routeTable.set('/auth/local-login',{method:'POST',kind:'local-submit'});
 }
 const assets=new Map();
 if(ownerConsole){
  const instance=hostname();
  const label=/^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test(instance)?instance:'Local console';
  const html=readFileSync(new URL('./public/owner.html',import.meta.url),'utf8').replace('<small>Local console</small>',`<small>${label}</small>`);
  const styleHashes=[...html.matchAll(/<style>([\s\S]*?)<\/style>/g)].map(m=>`'sha256-${createHash('sha256').update(m[1]).digest('base64')}'`);
  const csp=`default-src 'none'; script-src 'self'; style-src ${styleHashes.join(' ')||"'none'"}; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`;
  const page={text:html,type:'text/html; charset=utf-8',csp};
  assets.set('/',page);assets.set('/owner.html',page);
  assets.set('/owner-ui.mjs',{text:readFileSync(new URL('./owner-ui.mjs',import.meta.url),'utf8'),type:'text/javascript; charset=utf-8',csp});
  for(const path of assets.keys())routeTable.set(path,{method:'GET',kind:'asset'});
 }
 const server=http.createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:16384,connectionsCheckingInterval:1000},async(req,res)=>{
  res.shouldKeepAlive=false;
  try{
   // Node's normalized headers can discard or merge repeated field lines.
   // This intentionally narrow transport accepts no duplicate header names.
   const seen=new Set();
   for(let i=0;i<req.rawHeaders.length;i+=2){
    const name=req.rawHeaders[i].toLowerCase();
    if(seen.has(name))return error(res,400,'Duplicate header');
    seen.add(name);
   }
   if(req.headers.host!==external.host)return error(res,403,'Host rejected');
   const target=req.url;
   const question=target.indexOf('?');
   const path=question===-1?target:target.slice(0,question);
   const query=question===-1?undefined:target.slice(question+1);
   const spec=routeTable.get(path);
   if(!spec||(query!==undefined&&spec.kind!=='complete'))return error(res,404,'Not found');
   if(req.method!==spec.method)return send(res,405,{error:'Method not allowed'},{allow:spec.method});
   const route=spec.kind;
   if(route==='local-page'||route==='local-submit')return await serveLocalLogin({req,res,route,origin,loginFlow,loginBudget,security,error,redirect});
   const length=req.headers['content-length'];
   const transfer=req.headers['transfer-encoding'];
   if(path!=='/api/action'&&(transfer!==undefined||(length!==undefined&&length!=='0'))){
    return error(res,400,'Body not allowed');
   }
   if(path==='/api/action'){
    if(req.headers['content-type']!=='application/json'||req.headers['content-encoding']!==undefined)return error(res,415,'Uncompressed JSON required');
    if((transfer!==undefined&&transfer.toLowerCase()!=='chunked')||req.headers.trailer!==undefined)return error(res,400,'Invalid body framing');
    if(length!==undefined&&Number(length)>maxBodyBytes)return error(res,413,'Request too large');
   }
   const headers={};
   for(const name of ['cookie','origin','x-csrf-token'])if(typeof req.headers[name]==='string')headers[name]=req.headers[name];
   if(route==='begin'){
    if(!loginBudget.begin())return error(res,429,'Try again later',{'retry-after':'60'});
    const result=await loginFlow.begin({origin,callbackUrl});
    const location=new URL(result.location);
    if(location.protocol!=='https:'||location.username||location.password)throw Error('Invalid login redirect');
    return redirect(res,location.href,result.setCookie);
   }
   if(route==='complete'){
    if(!query||query.includes('#'))return error(res,400,'Invalid callback',clear);
    const release=loginBudget.callback();
    if(!release)return error(res,429,'Try again later',{'retry-after':'60'});
    let result;
    try{result=await loginFlow.complete({origin,callbackUrl,query,cookie:headers.cookie});}
    catch{return error(res,401,'Access denied',clear);}
    finally{release();}
    if(result?.ok!==true)return error(res,result?.status===403?403:401,'Access denied',clear);
    if(typeof result.setCookie!=='string'||!result.setCookie)return error(res,500,'Request failed',clear);
    return redirect(res,ownerConsole?'/owner.html':'/api/session',clearCookie===undefined?result.setCookie:[result.setCookie,clearCookie]);
   }
   if(route==='asset'){
    const result=await ownerApi({method:'GET',path:'/api/session',headers});
    if(result.status!==200){if(result.status===401&&path!=='/owner-ui.mjs')return redirect(res,'/auth/login');return error(res,result.status,'Access denied');}
    const asset=assets.get(path);
    res.writeHead(200,{...security,...(local?{'referrer-policy':'same-origin'}:{}),'content-type':asset.type,'content-security-policy':asset.csp,'content-length':Buffer.byteLength(asset.text)});
    return res.end(asset.text);
   }
   let body;
   if(path==='/api/action'){
    const chunks=[];let size=0;
    for await(const chunk of req.iterator({destroyOnReturn:false})){
     size+=chunk.length;
     if(size>maxBodyBytes)return error(res,413,'Request too large');
     chunks.push(chunk);
    }
    if(req.rawTrailers.length!==0)return error(res,400,'Trailers not allowed');
    try{body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));}
    catch{return error(res,400,'Invalid JSON');}
   }
   const result=await ownerApi({method:req.method,path,headers,body});
   const setCookie=result.headers?.['set-cookie'];
   return send(res,result.status,result.body,setCookie===undefined?{}:{'set-cookie':setCookie});
  }catch{
   if(!res.headersSent&&!res.destroyed)error(res,500,'Request failed');
   else res.destroy();
  }
 });
 // Keep raw-header inspection complete under the parser's byte limit. Avoid
 // automatic 100 Continue replies or protocol upgrades on this API surface.
 server.maxHeadersCount=0;
 server.maxConnections=64;
 function rejectExpectation(req,res){res.shouldKeepAlive=false;error(res,417,'Expectation not supported');}
 server.on('checkContinue',rejectExpectation);
 server.on('checkExpectation',rejectExpectation);
 server.on('upgrade',(req,socket)=>socket.destroy());
 server.on('connect',(req,socket)=>socket.destroy());
 return server;
}
