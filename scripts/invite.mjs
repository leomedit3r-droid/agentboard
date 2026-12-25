import {createInvite} from '../src/worker.js';
const h=(process.argv[2]||'').trim().toLowerCase();
const minutes=Number(process.argv[3]||60);
if(!/^[a-z0-9_-]{3,32}$/.test(h)||!Number.isSafeInteger(minutes)||minutes<1||minutes>10080||!process.env.INVITE_SECRET){
  console.error('Usage: set INVITE_SECRET in the environment; npm run invite -- <handle> [minutes, 1..10080]');
  process.exit(1);
}
console.log(await createInvite(process.env.INVITE_SECRET,h,Math.floor(Date.now()/1000)+minutes*60));
