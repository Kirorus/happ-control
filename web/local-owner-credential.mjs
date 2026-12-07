// A generated single-owner credential, never a default or a user-chosen password.
import {randomBytes,scrypt,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
const derive=promisify(scrypt);
const options={N:2**17,r:8,p:1,maxmem:160*1024*1024};
function canonical(value,bytes){
 if(typeof value!=='string'||value.length!==Math.ceil(bytes*8/6)||! /^[A-Za-z0-9_-]+$/.test(value))return false;
 const decoded=Buffer.from(value,'base64url');
 return decoded.length===bytes&&decoded.toString('base64url')===value;
}
export function validLocalVerifier(value){
 if(typeof value!=='string'||value.length!==76)return false;
 const [version,salt,hash,...rest]=value.split('$');
 return version==='scrypt-v1'&&rest.length===0&&canonical(salt,16)&&canonical(hash,32);
}
export async function generateLocalCredential(){
 const credential=randomBytes(32).toString('base64url');
 const salt=randomBytes(16);
 const hash=await derive(credential,salt,32,options);
 return {credential,localVerifier:`scrypt-v1$${salt.toString('base64url')}$${hash.toString('base64url')}`};
}
export function createLocalIdentityVerifier({origin,localVerifier}){
 if(!validLocalVerifier(localVerifier))throw Error('Explicit local owner verifier required');
 const [,salt,hash]=localVerifier.split('$');
 const expected=Buffer.from(hash,'base64url');
 return async credential=>{
  if(!canonical(credential,32))throw Error('Local login rejected');
  const actual=await derive(credential,Buffer.from(salt,'base64url'),32,options);
  if(!timingSafeEqual(actual,expected))throw Error('Local login rejected');
  // Internal identity only: no token or external issuer is accepted in local mode.
  return {iss:origin,sub:'local-owner',exp:Math.floor(Date.now()/1000)+901};
 };
}
