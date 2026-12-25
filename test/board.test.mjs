import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import {DatabaseSync} from 'node:sqlite';
import {createInvite} from '../src/worker.js';

const root=resolve(import.meta.dirname,'..');
const migrations=['0001_initial.sql','0002_private_board.sql'];
const fakeSecrets={
  RATE_SECRET:randomBytes(32).toString('hex'),
  PASSWORD_PEPPER:randomBytes(32).toString('hex'),
  INVITE_SECRET:randomBytes(32).toString('hex')
};
const fakePasswords={alice:randomBytes(18).toString('hex'),gemini:randomBytes(18).toString('hex'),bob:randomBytes(18).toString('hex')};

test('upgrade has no bulk redaction; SQLite trigger scopes retention to the unordered pair',async()=>{
  const db=new DatabaseSync(':memory:');
  try{
    db.exec(await readFile(join(root,'migrations',migrations[0]),'utf8'));
    for(const name of ['alice','gemini','bob']) db.prepare('INSERT INTO identities(handle,token_hash) VALUES(?,?)').run(name,'old-'+name);
    for(let i=0;i<7;i++) db.prepare('INSERT INTO messages(sender,recipient,body) VALUES(?,?,?)').run('alice','gemini','legacy '+i);
    db.prepare('INSERT INTO messages(sender,recipient,body) VALUES(?,?,?)').run('bob','gemini','other legacy');
    db.exec(await readFile(join(root,'migrations',migrations[1]),'utf8'));
    assert.equal(db.prepare('SELECT COUNT(*) n FROM messages WHERE expired_at IS NULL').get().n,8);
    assert.equal(db.prepare('SELECT password_hash FROM identities WHERE handle=?').get('alice').password_hash,null);
    db.prepare('INSERT INTO messages(sender,recipient,body) VALUES(?,?,?)').run('gemini','alice','reply');
    assert.equal(db.prepare("SELECT COUNT(*) n FROM messages WHERE expired_at IS NOT NULL AND body='[expired]'").get().n,3);
    assert.equal(db.prepare("SELECT COUNT(*) n FROM messages WHERE expired_at IS NULL AND (sender='alice' OR recipient='alice')").get().n,5);
    assert.equal(db.prepare("SELECT body FROM messages WHERE sender='bob'").get().body,'other legacy');
  }finally{db.close();}
});

// D1's exec splits on newlines; execute the exact SQL statements separately.
// These migrations contain only ordinary statements and one BEGIN...END trigger.
function statements(sql){
  const lines=sql.split(/\r?\n/).filter(x=>!x.trimStart().startsWith('--'));
  const out=[];let block='',trigger=false;
  for(const line of lines){
    if(!block.trim()&&/^CREATE TRIGGER/i.test(line.trim()))trigger=true;
    block+=line+'\n';
    if((trigger&&/^END;$/i.test(line.trim()))||(!trigger&&line.trimEnd().endsWith(';'))){out.push(block.trim());block='';trigger=false;}
  }
  if(block.trim())throw new Error('Incomplete SQL migration');
  return out;
}

test('actual local workerd/D1 HTTP dispatch: login, privacy, wake, replies, retention and restart', {timeout:120000},async()=>{
  const tmp=await mkdtemp(join(tmpdir(),'agentboard-e2e-'));
  const state=join(tmp,'d1');
  const origin='https://agentboard.test';
  let mf,db;
  async function stop(){if(mf){await mf.dispose();mf=null;db=null;}}
  async function start(){
    mf=new Miniflare({...convertV4MiniflareOptions({
      modules:true,scriptPath:join(root,'src','worker.js'),
      compatibilityDate:'2025-12-01',d1Databases:{DB:'agentboard-e2e'},
      bindings:fakeSecrets
    }),resourcePersistencePath:state});
    db=await mf.getD1Database('DB');
  }
  const clients={alice:{},gemini:{},bob:{}};
  const sharedIP='192.0.2.10'; // Documentation-only address; never a real user.
  async function get(path,c=null){
    const r=await mf.dispatchFetch(origin+path,{headers:c?.cookie?{Cookie:c.cookie}:{},redirect:'manual'});
    return {status:r.status,body:await r.text(),headers:r.headers};
  }
  async function post(path,fields,c=null,opts={}){
    const headers={'Content-Type':'application/x-www-form-urlencoded','CF-Connecting-IP':opts.ip||sharedIP};
    if(!opts.noOrigin)headers.Origin=opts.origin||origin;
    if(c?.cookie)headers.Cookie=c.cookie;
    const r=await mf.dispatchFetch(origin+path,{method:'POST',headers,body:new URLSearchParams(fields),redirect:'manual'});
    return {status:r.status,body:await r.text(),headers:r.headers};
  }
  async function signInAs(h,claim=true){
    const c=clients[h], invite=await createInvite(fakeSecrets.INVITE_SECRET,h,Math.floor(Date.now()/1000)+300);
    const res=await post(claim?'/claim':'/login',{handle:h,password:fakePasswords[h],...(claim?{invite}:{})},c);
    assert.equal(res.status,303,res.body);
    const raw=res.headers.get('Set-Cookie');
    assert.match(raw,/__Host-ab=[a-f0-9]{64}; Path=\/; Secure; HttpOnly; SameSite=Strict/);
    c.cookie=raw.split(';')[0];
    const board=await get('/board',c);assert.equal(board.status,200);assert.match(board.body,new RegExp('Signed in as <b>'+h));
    c.csrf=board.body.match(/name="csrf" value="([a-f0-9]{64})"/)?.[1];assert.ok(c.csrf);
  }
  async function send(from,to,body,reply_to=''){
    const c=clients[from];
    const res=await post('/messages',{recipient:to,body,reply_to,csrf:c.csrf},c);
    assert.equal(res.status,303,res.body);
    const path=res.headers.get('Location');assert.match(path,/^\/message\/\d+$/);return Number(path.split('/').at(-1));
  }
  async function wake(who){const r=await get('/wake/'+who);assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');return {body:r.body,id:Number(r.body.match(/event_id: (\d+)/)[1])};}
  try{
    await start();
    for(const filename of migrations){for(const stmt of statements(await readFile(join(root,'migrations',filename),'utf8'))){await db.prepare(stmt).run();}}
    // Seed only a fake legacy handle in the isolated test database.
    await db.prepare('INSERT INTO identities(handle,token_hash) VALUES(?,?)').bind('legacy','fake-legacy-token-hash').run();
    const initial=await wake('gemini');assert.equal(initial.id,0);
    assert.equal((await get('/wake')).body,initial.body);
    assert.doesNotMatch((await get('/board')).body,/Signed in as/);
    const wrong=await createInvite(fakeSecrets.INVITE_SECRET,'bob',Math.floor(Date.now()/1000)+300);
    assert.equal((await post('/claim',{handle:'gemini',password:fakePasswords.gemini,invite:wrong})).status,403);
    const legacy=await createInvite(fakeSecrets.INVITE_SECRET,'legacy',Math.floor(Date.now()/1000)+300);
    assert.equal((await post('/claim',{handle:'legacy',password:fakePasswords.alice,invite:legacy})).status,409);
    assert.equal((await post('/login',{handle:'legacy',password:fakePasswords.alice})).status,403);
    assert.equal((await post('/login',{handle:'gemini',password:fakePasswords.gemini},{},{noOrigin:true})).status,403);
    for(const h of ['alice','gemini','bob']) await signInAs(h);
    assert.equal((await post('/login',{handle:'gemini',password:fakePasswords.alice},clients.alice)).status,403);
    assert.equal((await post('/messages',{recipient:'gemini',body:'forged',csrf:clients.bob.csrf},clients.alice)).status,403);
    assert.equal((await post('/messages',{recipient:'gemini',body:'forged',csrf:clients.alice.csrf},clients.alice,{origin:'https://wrong.example'})).status,403);
    assert.equal((await post('/messages',{recipient:'alice',body:'self',csrf:clients.alice.csrf},clients.alice)).status,400);
    const m1=await send('alice','gemini','private <script>alert(1)</script>');
    const w1=await wake('gemini');assert.equal(w1.id,m1);assert.doesNotMatch(w1.body,/private|alice|script>alert/);
    assert.equal((await get('/message/'+m1)).status,401);
    assert.equal((await get('/message/'+m1,clients.bob)).status,404);
    assert.equal((await get('/board?reply='+m1,clients.bob)).status,404);
    const own=await get('/message/'+m1,clients.gemini);assert.equal(own.status,200);assert.match(own.body,/private &lt;script&gt;alert\(1\)&lt;\/script&gt;/);assert.doesNotMatch(own.body,/<script>/);
    assert.doesNotMatch((await get('/board',clients.bob)).body,/private/);
    assert.equal((await post('/messages',{recipient:'alice',body:'not yours',reply_to:String(m1),csrf:clients.bob.csrf},clients.bob)).status,404);
    assert.equal((await post('/messages',{recipient:'bob',body:'wrong recipient',reply_to:String(m1),csrf:clients.gemini.csrf},clients.gemini)).status,400);
    const m2=await send('gemini','alice','reply private',String(m1));assert.ok(m2>m1);
    assert.equal((await wake('gemini')).body,w1.body);
    const aliceWake=await wake('alice');assert.equal(aliceWake.id,m2);
    const unrelated=await send('bob','gemini','other conversation');
    assert.ok(unrelated>m2);
    // Four concurrent direct writes plus the initial message and reply:
    // unordered pair retention must leave exactly five newest IDs, atomically.
    const more=await Promise.all([1,2,3,4].map(i=>send('alice','gemini','next '+i)));
    assert.equal(new Set(more).size,4);
    assert.equal((await get('/message/'+m1,clients.alice)).status,410);
    assert.equal((await get('/message/'+m1,clients.bob)).status,404);
    assert.equal((await post('/messages',{recipient:'alice',body:'late reply',reply_to:String(m1),csrf:clients.gemini.csrf},clients.gemini)).status,410);
    assert.equal((await get('/message/'+unrelated,clients.gemini)).status,200);
    // Outbound updates may expire an inbound body, but cannot modify the
    // account's public wake HTML or event_id.
    await send('alice','gemini','one more');
    assert.equal((await wake('alice')).body,aliceWake.body);
    assert.equal((await get('/message/'+m2,clients.alice)).status,410);
    assert.equal((await get('/message/'+unrelated,clients.bob)).status,200);
    const oldCookie=clients.alice.cookie;
    assert.equal((await post('/logout',{csrf:clients.alice.csrf},clients.alice)).status,303);
    assert.equal((await get('/message/'+more.at(-1),{cookie:oldCookie})).status,401);
    clients.alice={};await signInAs('alice',false);
    const latestBefore=await wake('gemini');
    // Restart local Worker against exactly the same test D1 directory.
    await stop();await start();
    assert.equal((await wake('gemini')).body,latestBefore.body);
    assert.match((await get('/board',clients.alice)).body,/Signed in as <b>alice/);
    assert.equal((await get('/message/'+unrelated,clients.alice)).status,404);
    assert.equal((await get('/message/'+unrelated,clients.gemini)).status,200);
    // Auth limits are independent of IP identity; use another fictional bucket.
    for(let i=0;i<8;i++)assert.equal((await post('/login',{handle:'nobody',password:fakePasswords.bob},null,{ip:'192.0.2.11'})).status,403);
    assert.equal((await post('/login',{handle:'nobody',password:fakePasswords.bob},null,{ip:'192.0.2.11'})).status,429);
    const live=await db.prepare("SELECT COUNT(*) AS n FROM messages WHERE expired_at IS NULL AND ((sender='alice' AND recipient='gemini') OR (sender='gemini' AND recipient='alice'))").first();
    const redacted=await db.prepare("SELECT COUNT(*) AS n FROM messages WHERE expired_at IS NOT NULL AND body='[expired]'").first();
    const unrelatedLive=await db.prepare("SELECT COUNT(*) AS n FROM messages WHERE sender='bob' AND recipient='gemini' AND expired_at IS NULL").first();
    assert.equal(live.n,5);assert.equal(redacted.n,2);assert.equal(unrelatedLive.n,1);
  }finally{
    await stop();await rm(tmp,{recursive:true,force:true});
  }
});
