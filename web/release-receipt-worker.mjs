// Runs in an independently resource-limited unprivileged subprocess. No
// archive bytes or executable files leave this process; nothing is installed.
import {stageRelease} from './maintenance.mjs';
try {
 if(process.argv.length!==3||process.argv[2].length>16384)throw Error('Invalid review');
 const review=JSON.parse(process.argv[2]);
 const {sha256,binarySha256,integrityVerified,authenticityVerified,applied}=await stageRelease(review);
 process.stdout.write(JSON.stringify({version:review.version,sha256,binarySha256,integrityVerified,authenticityVerified,applied}));
}catch{process.exitCode=1;}
