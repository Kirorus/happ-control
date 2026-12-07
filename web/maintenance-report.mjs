// Metadata and observation projection only: no host reads, network or execution.
import {maintenanceStatus} from './maintenance-status.mjs';
import {reviewRelease} from './release-review.mjs';

function channel(observation, release, validate, unavailable=false) {
 const local=maintenanceStatus({ownership:observation?.ownership??'unknown',installed:observation?.installed});
 let metadata=unavailable?'unavailable':'not-checked',available=null;
 if(release!=null){
  try{available=validate(release);metadata='reviewed';}catch{metadata='rejected';}
 }
 return {...maintenanceStatus({ownership:observation?.ownership??'unknown',installed:local.installed,available}),metadata};
}

function controlTag(release){
 if(release.draft!==false||release.prerelease!==false||typeof release.tag_name!=='string')throw Error('Stable release metadata required');
 return maintenanceStatus({ownership:'unknown',available:release.tag_name}).available;
}

export function maintenanceReport({control,cli,controlRelease,cliRelease,arch,controlUnavailable=false,cliUnavailable=false}={}){
 return {
  control:channel(control,controlRelease,controlTag,controlUnavailable),
  // Equal tag is a reference for asset validation only, not a local observation.
  cli:channel(cli,cliRelease,r=>reviewRelease(r,{installed:r.tag_name,arch}).version,cliUnavailable),
  activationAllowed:false
 };
}
