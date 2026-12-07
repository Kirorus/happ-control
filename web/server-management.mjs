import {createConnection,isIP} from 'node:net';
import {summarizeReachability} from './latency-view.mjs';

// ISO 3166-1 country codes, excluding macro-regions and unofficial codes.
const countries=new Set('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split(' '));
const tokens=value=>value.normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}\p{M}]+/gu)??[];
const countryNames=new Map();
let maxNameWords=0;
for(const locale of ['en','ru']){
 const display=new Intl.DisplayNames([locale],{type:'region',fallback:'none'});
 for(const code of countries){
  const name=display.of(code);if(!name)continue;
  const words=tokens(name);if(!words.length)continue;
  const key=words.join(' ');if(!countryNames.has(key))countryNames.set(key,new Set());
  countryNames.get(key).add(code);maxNameWords=Math.max(maxNameWords,words.length);
 }
}
function countryHint(label){
 const matches=new Set();
 for(const flag of label.match(/\p{Regional_Indicator}{2}/gu)??[]){
  const code=Array.from(flag,c=>String.fromCharCode(c.codePointAt(0)-0x1f1e6+65)).join('');
  if(countries.has(code))matches.add(code);
 }
 const words=tokens(label);
 for(let i=0;i<words.length;i++){
  // Prefer the longest explicit name at this position (e.g. South Sudan).
  for(let n=Math.min(words.length-i,maxNameWords);n>0;n--){
   const found=countryNames.get(words.slice(i,i+n).join(' '));if(!found)continue;
   for(const code of found)matches.add(code);i+=n-1;break;
  }
 }
 return matches.size===1?[...matches][0]:null;
}
// These labels indicate protocols commonly using TCP, not proof of transport.
const tcpProtocols=new Set(['vless','vmess','trojan','shadowsocks']);
const canCheck=row=>row.supported===true&&tcpProtocols.has(row.protocol);
function inventoryRows(inventory){
 if(!Array.isArray(inventory?.servers)||inventory.servers.length>4096)throw Error('Invalid server inventory');
 const ids=new Set();
 return inventory.servers.map(row=>{
  if(!row||typeof row.id!=='string'||!/^[-a-zA-Z0-9_]{1,100}$/.test(row.id)||ids.has(row.id)||!Number.isSafeInteger(row.selector)||row.selector<1||typeof row.name!=='string'||!row.name.trim()||row.name.length>120||/[<>]|:\/\/|[\p{Cf}\p{Cc}]/u.test(row.name)||typeof row.protocol!=='string'||!/^[-a-z0-9]{1,40}$/.test(row.protocol)||typeof row.supported!=='boolean')throw Error('Invalid server row');
  ids.add(row.id);return row;
 });
}
const unknownLatency=()=>({kind:'tcp-connect',ms:null,at:null,status:'unknown',endToEndVerified:false});
const unsupportedLatency=()=>({kind:null,ms:null,at:null,status:'unsupported',endToEndVerified:false});

// Display projection only: no host/port, raw config, or selection by label.
export function projectServerRows(inventory,samples=[],{now=Date.now(),maxAgeMs=300000}={}){
 const rows=inventoryRows(inventory);
 if(!Array.isArray(samples)||samples.length>4096)throw Error('Invalid telemetry input');
 const seen=new Set(),tcp=[];
 for(const s of samples){
  if(!s||typeof s.id!=='string'||!/^[-a-zA-Z0-9_]{1,100}$/.test(s.id)||seen.has(s.id))throw Error('Invalid telemetry sample');
  seen.add(s.id);
  if(s.kind===null&&s.status==='unsupported'&&s.ms===null&&s.at===null)continue;
  tcp.push(s);
 }
 const latencyById=new Map(summarizeReachability(tcp,{now,maxAgeMs}).map(({id,...latency})=>[id,latency]));
 return rows.map(({id,selector,name,protocol,supported})=>({id,selector,name,protocol,supported,countryHint:countryHint(name),latency:canCheck({protocol,supported})?(latencyById.get(id)??unknownLatency()):unsupportedLatency()}));
}

const latencyRank={measured:0,stale:1,unknown:2,unsupported:3};
const collator=new Intl.Collator('en',{numeric:true,sensitivity:'base'});
const compareLatency=(a,b)=>latencyRank[a.status]-latencyRank[b.status]||(a.ms??Infinity)-(b.ms??Infinity);
const sorts=new Map([
 ['selector',(a,b)=>a.selector-b.selector],
 ['name',(a,b)=>collator.compare(a.name,b.name)],
 ['protocol',(a,b)=>collator.compare(a.protocol,b.protocol)],
 ['country',(a,b)=>collator.compare(a.countryHint??'',b.countryHint??'')],
 ['latency',(a,b)=>compareLatency(a.latency,b.latency)],
]);
// Query parameters never take part in endpoint selection.
export function filterServerRows(rows,{query='',protocol='all',country='all',supported=null,status='all',sort='selector',direction='asc'}={}){
 if(!Array.isArray(rows)||rows.length>4096||typeof query!=='string'||query.length>256||typeof protocol!=='string'||typeof country!=='string'||!(supported===null||typeof supported==='boolean')||!(status==='all'||Object.hasOwn(latencyRank,status))||!sorts.has(sort)||!['asc','desc'].includes(direction))throw Error('Invalid server filters');
 const q=query.normalize('NFKC').trim().toLowerCase(),p=protocol.toLowerCase(),c=country.toUpperCase();
 const compare=sorts.get(sort),sign=direction==='asc'?1:-1;
 return rows.filter(row=>
  (!q||[row.name,row.protocol,row.countryHint??''].some(v=>v.normalize('NFKC').toLowerCase().includes(q)))&&
  (p==='all'||row.protocol===p)&&
  (c==='ALL'||(c==='UNKNOWN'?row.countryHint===null:row.countryHint===c))&&
  (supported===null||row.supported===supported)&&
  (status==='all'||row.latency.status===status)
 ).sort((a,b)=>sign*compare(a,b)||a.selector-b.selector||collator.compare(a.id,b.id));
}

function validEndpoint({host,port}){
 return typeof host==='string'&&(isIP(host)||host.length<=253&&/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/i.test(host))&&Number.isInteger(port)&&port>=1&&port<=65535;
}
// The dial dependency must return a nonblocking net.Socket-compatible object.
// Only an ordinary TCP connect is timed; no payload, protocol handshake or retry.
function timeConnection(endpoint,id,dial,timeoutMs){
 return new Promise(resolve=>{
  const started=performance.now();let socket,finished=false;
  const finish=connected=>{
   if(finished)return;
   finished=true;clearTimeout(timer);
   const elapsed=performance.now()-started;
   const ms=connected&&elapsed<=timeoutMs?Math.round(elapsed):null;
   socket?.destroy();
   resolve({id,kind:'tcp-connect',ms,at:Date.now(),status:ms===null?'unknown':'measured',endToEndVerified:false});
  };
  const timer=setTimeout(()=>finish(false),timeoutMs);
  try{
   socket=dial({...endpoint,autoSelectFamily:false});
   socket.on('error',()=>finish(false));
   socket.once('close',()=>finish(false));
   socket.once('connect',()=>finish(true));
  }catch{finish(false);}
 });
}

// Construct ONCE from server-owned trusted inventory/configuration, not request
// parameters. The resulting operation accepts no selection or endpoint arguments.
// Simultaneous callers share one connection attempt for this fixed endpoint.
export function createServerLatencyChecker(inventory,configuredId,{dial=createConnection,timeoutMs=2000}={}){
 if(typeof dial!=='function'||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>5000)throw Error('Invalid latency checker options');
 const row=inventoryRows(inventory).find(r=>r.id===configuredId);
 if(!row)throw Error('Unknown configured server');
 if(!validEndpoint(row))throw Error('Invalid configured endpoint');
 const id=row.id,endpoint={host:row.host,port:row.port},supported=canCheck(row);
 let pending=null;
 return function check(){
  if(arguments.length!==0)return Promise.reject(Error('Latency check takes no arguments'));
  if(!supported)return Promise.resolve({id,...unsupportedLatency()});
  if(!pending)pending=Promise.resolve().then(()=>timeConnection(endpoint,id,dial,timeoutMs)).finally(()=>{pending=null;});
  return pending;
 };
}
