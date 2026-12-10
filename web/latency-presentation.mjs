// Pure presentation helpers, bundled into the owner UI by the v15 assembler.
export const latencyRoute=o=>({running:o.running,profile:o.connectionProfile??null,node:o.connectedNode??null,label:o.connectedLabel??null,exclusions:[...o.exclusions]});
export const latencyKey=o=>o?.catalogRevision&&Array.isArray(o.serverIds)&&Array.isArray(o.exclusions)?JSON.stringify([o.catalogRevision,latencyRoute(o),o.serverIds]):null;
const timeValid=t=>Number.isSafeInteger(t)&&t>0;
const msValid=m=>Number.isFinite(m)&&m>=0&&m<=7000;
const sampleValid=s=>s&&timeValid(s.at)&&['measured','no-reply','unavailable'].includes(s.status)&&(s.status==='measured'?(msValid(s.ms)&&[1,2].includes(s.attempt)):s.ms===null&&(s.status==='unavailable'?s.attempt===0:s.attempt===2));
export function checkedLatencyView(p,o){
 if(!latencyKey(o)||!['https-observatory-progress','icmp-progress'].includes(p?.kind)||p.catalogRevision!==o.catalogRevision||JSON.stringify(p.connection)!==JSON.stringify(latencyRoute(o))||!['idle','running','complete','failed'].includes(p.status)||!(p.at===null||timeValid(p.at))||!Array.isArray(p.rows)||p.rows.length!==o.serverIds.length||p.total!==o.serverIds.length||!Number.isSafeInteger(p.done)||p.done<0||p.done>p.total||!p.rows.every((r,i)=>{
  if(r?.id!==o.serverIds[i]||!Array.isArray(r.samples)||r.samples.length>8||!r.samples.every(sampleValid)||!(r.lastSuccess===null||(msValid(r.lastSuccess?.ms)&&timeValid(r.lastSuccess?.at))))return false;
  if(['pending','idle'].includes(r.status))return r.ms===null&&r.at===null&&r.attempt===0;
  if(r.status==='retrying')return r.ms===null&&timeValid(r.at)&&r.attempt===1;
  return sampleValid(r);
 }))throw Error('Invalid latency projection');
 return p;
}
export function latencyBadge(r){
 const number=m=>m.toLocaleString('ru-RU',{maximumFractionDigits:1})+' мс';
 if(!r)return {label:'—',tone:'neutral',history:'',hint:'Нет измерений'};
 const label=r.status==='measured'?number(r.ms):r.status==='retrying'?'Повтор…':r.status==='pending'?'Ожидает…':r.status==='no-reply'?'Не прошёл тест':r.status==='unavailable'?'Недоступно':'—';
 const tone=r.status==='measured'?(r.ms<400?'good':r.ms<1000?'warn':'bad'):r.status==='no-reply'||r.status==='retrying'?'warn':'neutral';
 const samples=r.samples.filter(s=>s.status!=='unavailable'),success=samples.filter(s=>s.status==='measured').length;
 const history=samples.length?samples.map(s=>s.status==='no-reply'?'×':s.ms<250?'▂':s.ms<500?'▃':s.ms<1000?'▅':'▇').join('')+' '+success+'/'+samples.length:'';
 const past=r.lastSuccess&&r.status!=='measured'?' · последний успех: '+number(r.lastSuccess.ms)+' ('+new Date(r.lastSuccess.at).toLocaleString('ru-RU')+')':'';
 return {label:r.status!=='measured'&&r.lastSuccess?label+' · '+number(r.lastSuccess.ms)+' ранее':label,tone,history,hint:(samples.length?'Успешные серии: '+success+' из '+samples.length:'Нет завершённых измерений')+past};
}
