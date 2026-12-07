// Read-only projection of observations. No discovery, download or activation.
function stable(value){
 if(value==null)return null;
 if(typeof value!=='string'||!/^v(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/.test(value))throw Error('Invalid stable version');
 return value;
}
function compare(a,b){
 const x=a.slice(1).split('.').map(Number),y=b.slice(1).split('.').map(Number);
 for(let i=0;i<3;i++)if(x[i]!==y[i])return Math.sign(x[i]-y[i]);
 return 0;
}
export function maintenanceStatus({ownership,installed,available}={}){
 if(!['unknown','external','managed','absent'].includes(ownership))throw Error('Unknown ownership classification');
 installed=stable(installed);available=stable(available);
 if(ownership==='absent'&&installed!==null)throw Error('Contradictory installed observation');
 let state='unknown';
 if(ownership==='external')state='externally-managed';
 if(ownership==='absent')state='not-installed';
 if(ownership==='managed'&&installed){
  state='installed';
  if(available){const order=compare(installed,available);state=order<0?'update-available':order>0?'installed-newer':'up-to-date';}
 }
 return {installed,available,state,activation:'local-administrator-only'};
}
