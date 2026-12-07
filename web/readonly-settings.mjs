import {open} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute} from 'node:path';
import {isIP} from 'node:net';
import {validLocalVerifier} from './local-owner-credential.mjs';
const fields=['origin','issuer','clientId','clientSecret','ownerSubject','port','lan','tailnet','authMode','localVerifier'];
const printable=v=>typeof v==='string'&&v.length>0&&v.length<=8192&&!/[\x00-\x1f\x7f]/.test(v)&&v===v.trim();
function https(v,originOnly){if(!printable(v)||!v.startsWith('https://'))return false;try{const u=new URL(v);return u.protocol==='https:'&&!u.username&&!u.password&&!u.search&&!u.hash&&(!originOnly||u.origin===v)}catch{return false}}
export async function loadReadOnlySettings(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Explicit absolute settings path required');
 let handle;try{
  handle=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);const s=await handle.stat();
  if(!s.isFile()||(s.mode&0o077)!==0||s.uid!==process.getuid()||s.size>16384)throw Error('Invalid settings file');
  const bytes=Buffer.alloc(16385);const {bytesRead}=await handle.read(bytes,0,bytes.length,0);if(bytesRead>16384)throw Error('Invalid settings size');
  const raw=JSON.parse(bytes.subarray(0,bytesRead).toString('utf8'));
  if(!raw||Array.isArray(raw)||typeof raw!=='object'||Object.keys(raw).some(k=>!fields.includes(k))||!https(raw.origin,true)||!Number.isInteger(raw.port)||raw.port<1024||raw.port>65535||['lan','tailnet'].some(k=>raw[k]!==undefined&&isIP(raw[k])!==4))throw Error('Invalid settings record');
  const mode=raw.authMode===undefined?'oidc':raw.authMode;
  if(mode==='local'){
   if(Object.keys(raw).some(k=>!['authMode','origin','port','localVerifier'].includes(k))||!validLocalVerifier(raw.localVerifier))throw Error('Invalid local settings');
  }else if(mode!=='oidc'||raw.localVerifier!==undefined||!https(raw.issuer,false)||!['clientId','clientSecret','ownerSubject'].every(k=>printable(raw[k])))throw Error('Invalid OIDC settings');
  return Object.freeze({...raw,authMode:mode,bind:'127.0.0.1'});
 }catch{throw Error('Read-only settings rejected');}finally{await handle?.close();}
}
