// Only packaged in the standalone read-only console. Host/method/path and
// duplicate headers are already checked by the common secure HTTP transport.
const PAGE='<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Happ Control — вход</title><h1>Happ Control — вход владельца</h1><p>Введите локальный ключ, предоставленный администратором.</p><form method="post" action="/auth/local-login"><label>Ключ владельца <input type="password" name="password" autocomplete="current-password" required maxlength="43"></label> <button type="submit">Войти</button></form><p>Консоль только для чтения.</p></html>';
const MAX_BODY=1024;
export async function serveLocalLogin({req,res,route,origin,loginFlow,loginBudget,security,error,redirect}){
 const length=req.headers['content-length'];
 if(req.headers['transfer-encoding']!==undefined||req.headers['content-encoding']!==undefined||req.headers.trailer!==undefined)return error(res,400,'Invalid body framing');
 if(route==='local-page'){
  if(length!==undefined&&length!=='0')return error(res,400,'Body not allowed');
  if(!loginBudget.begin())return error(res,429,'Try again later',{'retry-after':'60'});
  // Same-origin referrers preserve the browser's Origin on the native POST.
  res.writeHead(200,{...security,'referrer-policy':'same-origin','content-type':'text/html; charset=utf-8','content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",'content-length':Buffer.byteLength(PAGE)});
  return res.end(PAGE);
 }
 // Same-origin native form submission; no credentials in GET or callback URLs.
 if(req.headers.origin!==origin)return error(res,403,'Access denied');
 if(req.headers['content-type']!=='application/x-www-form-urlencoded')return error(res,415,'Form required');
 if(typeof length!=='string'||!/^\d+$/.test(length)||Number(length)<1)return error(res,400,'Invalid body');
 if(Number(length)>MAX_BODY)return error(res,413,'Request too large');
 const release=loginBudget.callback();
 if(!release)return error(res,429,'Try again later',{'retry-after':'60'});
 try{
  const chunks=[];let size=0;
  for await(const chunk of req.iterator({destroyOnReturn:false})){
   size+=chunk.length;if(size>MAX_BODY)return error(res,413,'Request too large');chunks.push(chunk);
  }
  if(size!==Number(length)||req.rawTrailers.length!==0)return error(res,400,'Invalid body');
  let form;
  try{form=new URLSearchParams(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));}catch{return error(res,400,'Invalid form');}
  if(form.size!==1||!form.has('password'))return error(res,400,'Invalid form');
  const result=await loginFlow.complete(form.get('password'));
  if(result?.ok!==true)return error(res,401,'Access denied');
  if(typeof result.setCookie!=='string'||!result.setCookie)return error(res,500,'Request failed');
  return redirect(res,'/owner.html',result.setCookie);
 }finally{release();}
}
