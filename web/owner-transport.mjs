// Composition of the tested authentication, controller API and HTTP transport.
// No listener is bound; no service adapter or live credentials are read here.
import {createOidcLogin} from './oidc-login.mjs';
import {createAuthBoundary} from './auth-boundary.mjs';
import {createOwnerApi} from './owner-api.mjs';
import {createSecureTransport} from './secure-transport.mjs';
import {withMaintenanceApi} from './maintenance-api.mjs';
import {withWebUpdateApi} from './web-update.mjs';

export async function composeOwnerTransport({origin,modeSettings,issuer,clientId,clientSecret,ownerSubject,controller,identityFetch,diagnostics,releaseCheck,releasePrepare,tunnelCheck,subscriptionFixture,serverPing,routingLibrary,maintenanceObserve,maintenanceDownloads,webUpdates,cliUpdates}={}){
 const external=new URL(origin);
 if(external.protocol!=='https:'||external.origin!==origin||typeof ownerSubject!=='string'||!ownerSubject.trim()||typeof controller?.execute!=='function'||typeof controller?.snapshot!=='function')throw Error('Invalid owner transport configuration');
 const redirectUri=`${origin}/auth/callback`;
 const oidc=await createOidcLogin({issuer,clientId,clientSecret,redirectUri,fetch:identityFetch});
 const auth=createAuthBoundary({issuer,origin,ownerSubject,verifyIdentity:oidc.verifyIdentity});
 const ownerApi=createOwnerApi({auth,modeSettings,controller,diagnostics,releaseCheck,releasePrepare,tunnelCheck,subscriptionFixture,serverPing,routingLibrary});
 const api=maintenanceObserve===undefined?ownerApi:withMaintenanceApi({controller,next:ownerApi,authorize:auth.authorize,observe:maintenanceObserve,downloads:maintenanceDownloads});
 return createSecureTransport({origin,ownerApi:withWebUpdateApi({controller,next:api,authorize:auth.authorize,selection:webUpdates,cliSelection:cliUpdates}),ownerConsole:true,loginFlow:{
  begin:()=>oidc.startLogin(),
  complete:({callbackUrl,query,cookie})=>{
   if(callbackUrl!==redirectUri||typeof query!=='string')throw Error('Invalid callback');
   return auth.establishSession({callbackUrl:`${redirectUri}?${query}`,headers:{cookie}});
  },
  clearCookie:oidc.clearCookie
 }});
}
