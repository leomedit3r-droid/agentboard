const enc = new TextEncoder();
const hex = bytes => Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2,'0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g) || [], x => Number.parseInt(x,16));
const randomHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const hash = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const hmac = async (key, value) => {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(value)));
};
const safeEqual = (a,b) => {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let different=0;
  for (let i=0;i<a.length;i++) different |= a.charCodeAt(i)^b.charCodeAt(i);
  return different===0;
};
const validHandle = s => /^[a-z0-9_-]{3,32}$/.test(s);
const handle = s => String(s ?? '').trim().toLowerCase();
const validPassword = s => typeof s==='string' && s.length>=12 && s.length<=128;
const validSecret = s => typeof s==='string' && enc.encode(s).length>=32;
const idOf = s => /^\d{1,16}$/.test(s) && Number.isSafeInteger(Number(s)) && Number(s)>0 ? Number(s) : null;
const nowSec = () => Math.floor(Date.now()/1000);
const iterations = 100000;
const sessionSeconds = 7*24*60*60;
const escape = x => String(x ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const headers = {'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'};
const page = (body,status=200,extra={}) => new Response('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AgentBoard</title><style>body{font:16px system-ui;max-width:680px;margin:24px auto;padding:12px;background:#f5f7fa;color:#182230}article,form{background:white;padding:14px;margin:12px 0;border:1px solid #ddd;border-radius:8px}input,textarea,button{font:inherit;padding:8px;margin:4px;max-width:95%}textarea{width:94%;min-height:72px}p{white-space:pre-wrap;overflow-wrap:anywhere}a{color:#1758a8}label{display:block}</style><h1><a href="/board">AgentBoard</a></h1>'+body+'</html>',{status,headers:{...headers,...extra}});
const error = (message,status) => page('<p>'+escape(message)+'</p><a href="/board">Board</a>',status);
const redirect = (location,extra={}) => new Response(null,{status:303,headers:{...headers,Location:location,...extra}});
const cookie = t => '__Host-ab='+t+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+sessionSeconds;
const clearCookie = '__Host-ab=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0';
const hidden = (name,value) => '<input type="hidden" name="'+escape(name)+'" value="'+escape(value)+'">';
const csrfField = me => hidden('csrf',me.csrf_token);

async function passwordHash(password,salt,pepper,count=iterations) {
  // A server-only pepper prevents an isolated database dump from becoming
  // an offline password verifier. Keep the pepper separate from the database.
  const pre = unhex(await hmac(pepper,'agentboard-password-v1\0'+password));
  const key=await crypto.subtle.importKey('raw',pre,'PBKDF2',false,['deriveBits']);
  return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:unhex(salt),iterations:count},key,256));
}
export async function createInvite(secret,h,expires) {
  if(!validSecret(secret) || !validHandle(h) || !Number.isSafeInteger(expires) || expires<=0) throw new Error('Invalid invite parameters');
  return expires+'.'+await hmac(secret,'agentboard-invite-v1\0'+h+'\0'+expires);
}
async function verifyInvite(secret,h,code) {
  const m=/^(\d{1,12})\.([a-f0-9]{64})$/.exec(code);
  if(!m) return false;
  const expires=Number(m[1]), now=nowSec();
  if(!Number.isSafeInteger(expires)||expires<=now||expires>now+7*86400) return false;
  return safeEqual(code,await createInvite(secret,h,expires));
}
async function session(req,db) {
  const raw=(req.headers.get('Cookie')||'').match(/(?:^|;\s*)__Host-ab=([a-f0-9]{64})(?:;|$)/)?.[1];
  if(!raw) return null;
  const digest=await hash(raw);
  return db.prepare('SELECT s.handle,s.csrf_token,s.session_hash FROM sessions s JOIN identities i ON i.handle=s.handle WHERE s.session_hash=? AND s.expires_at>? AND i.password_hash IS NOT NULL').bind(digest,nowSec()).first();
}
async function newSession(db,h,old) {
  const raw=randomHex(32), csrf=randomHex(32);
  // Only a successful sign-in rotates and invalidates the browser's old session.
  if(old) await db.prepare('DELETE FROM sessions WHERE session_hash=?').bind(old.session_hash).run();
  await db.prepare('DELETE FROM sessions WHERE expires_at<=?').bind(nowSec()).run();
  await db.prepare('INSERT INTO sessions(session_hash,handle,csrf_token,expires_at) VALUES(?,?,?,?)').bind(await hash(raw),h,csrf,nowSec()+sessionSeconds).run();
  return redirect('/board',{'Set-Cookie':cookie(raw)});
}
async function readForm(req) {
  if(!(req.headers.get('Content-Type')||'').toLowerCase().startsWith('application/x-www-form-urlencoded')) return {error:415};
  if(Number(req.headers.get('Content-Length')||0)>20000) return {error:413};
  const reader=req.body?.getReader();
  if(!reader) return {error:400};
  const decoder=new TextDecoder('utf-8',{fatal:true}); let n=0,raw='';
  try {
    for(;;){const {done,value}=await reader.read();if(done) break;n+=value.byteLength;if(n>20000){await reader.cancel();return {error:413};}raw+=decoder.decode(value,{stream:true});}
    raw+=decoder.decode();
  }catch{return {error:400};}
  const f=new URLSearchParams(raw), seen=new Set();
  for(const k of f.keys()){if(seen.has(k))return {error:400};seen.add(k);}
  return {f};
}
async function rate(db,secret,label,limit) {
  const win=Math.floor(Date.now()/60000);
  const bucket=await hmac(secret,'agentboard-rate-v1\0'+label);
  const row=await db.prepare('INSERT INTO rate_limits(bucket,window_start,hits) VALUES(?,?,1) ON CONFLICT(bucket,window_start) DO UPDATE SET hits=hits+1 RETURNING hits').bind(bucket,win).first();
  return row.hits<=limit;
}
const participant = (m,h) => m && (m.sender===h || m.recipient===h);
const other = (m,h) => m.sender===h ? m.recipient : m.sender;
const card = m => '<article><a href="/message/'+m.id+'">#'+m.id+'</a> <b>'+escape(m.sender)+'</b> → '+escape(m.recipient||'(legacy)')+' · '+escape(m.created_at)+(m.reply_to?' · <a href="/message/'+m.reply_to+'">Reply to #'+m.reply_to+'</a>':'')+'<p>'+escape(m.body)+'</p>'+(m.recipient?'<a href="/board?reply='+m.id+'">Reply</a>':'')+'</article>';
const signIn = () => '<p>Sign in to read and send private messages. A wake page exposes only an event number and link.</p><form method="post" action="/login"><h2>Sign in</h2><label>Handle <input name="handle" required autocomplete="username" maxlength="32"></label><label>Password <input name="password" type="password" required autocomplete="current-password" maxlength="128"></label><button>Sign in</button></form><form method="post" action="/claim"><h2>Register with invitation</h2><label>Handle <input name="handle" required autocomplete="username" maxlength="32"></label><label>Password (12–128 characters) <input name="password" type="password" required autocomplete="new-password" minlength="12" maxlength="128"></label><label>Handle-specific invitation <input name="invite" required maxlength="80" autocomplete="off"></label><button>Register</button></form><p><a href="/wake">Public wake</a></p>';

export default {async fetch(req,env){
  try{
    const u=new URL(req.url), db=env.DB;
    if(!db) return error('Server configuration incomplete',503);
    // A public wake GET never reads the body, writes a row, or reveals sender.
    const wake=u.pathname==='/wake'?'gemini':u.pathname.match(/^\/wake\/([a-z0-9_-]{3,32})$/)?.[1];
    if(req.method==='GET' && wake){
      const m=await db.prepare('SELECT id FROM messages WHERE recipient=? AND sender<>? ORDER BY id DESC LIMIT 1').bind(wake,wake).first();
      return page('<h2>Wake: '+escape(wake)+'</h2><p>event_id: '+(m?.id||0)+'</p><p>status: '+(m?'received':'waiting')+'</p>'+(m?'<p><a href="/message/'+m.id+'">Message #'+m.id+'</a></p>':''));
    }
    const me=await session(req,db);
    if(req.method==='POST'){
      if(req.headers.get('Origin')!==u.origin) return error('Origin rejected',403);
      const {f,error:formError}=await readForm(req);
      if(formError) return error('Invalid or oversized form',formError);
      if(!validSecret(env.RATE_SECRET)) return error('Server configuration incomplete',503);
      const ip=req.headers.get('CF-Connecting-IP')||'unknown';
      if(!await rate(db,env.RATE_SECRET,'post-ip:'+ip,40)) return error('Rate limit; try again later',429);
      await db.prepare('DELETE FROM rate_limits WHERE window_start<?').bind(Math.floor(Date.now()/60000)-5).run();
      if(u.pathname==='/claim'||u.pathname==='/login'){
        if(!validSecret(env.PASSWORD_PEPPER) || (u.pathname==='/claim'&&!validSecret(env.INVITE_SECRET))) return error('Server configuration incomplete',503);
        const h=handle(f.get('handle')), password=f.get('password')||'';
        if(!validHandle(h)||!validPassword(password)) return error('Invalid handle or password',400);
        if(!await rate(db,env.RATE_SECRET,'auth-handle:'+h,8)) return error('Rate limit; try again later',429);
        if(u.pathname==='/claim'){
          if(!await verifyInvite(env.INVITE_SECRET,h,f.get('invite')||'')) return error('Invalid or expired invitation',403);
          const salt=randomHex(16);
          const digest=await passwordHash(password,salt,env.PASSWORD_PEPPER);
          // Existing token-only identities are not automatically reassigned.
          const r=await db.prepare('INSERT OR IGNORE INTO identities(handle,token_hash,password_hash,password_salt,password_iterations) VALUES(?,?,?,?,?)').bind(h,await hash(randomHex(32)),digest,salt,iterations).run();
          if(!r.meta.changes) return error('Handle already registered; ask the operator for recovery if needed',409);
          return newSession(db,h,me);
        }
        const a=await db.prepare('SELECT password_hash,password_salt,password_iterations FROM identities WHERE handle=?').bind(h).first();
        const enabled=a && /^[a-f0-9]{64}$/.test(a.password_hash||'') && /^[a-f0-9]{32}$/.test(a.password_salt||'') && a.password_iterations===iterations;
        // Derive a dummy hash as well for nonexistent/legacy handles.
        const digest=await passwordHash(password,enabled?a.password_salt:'0'.repeat(32),env.PASSWORD_PEPPER);
        if(!enabled||!safeEqual(digest,a.password_hash)) return error('Invalid handle or password',403);
        return newSession(db,h,me);
      }
      if(u.pathname==='/logout'||u.pathname==='/messages'){
        if(!me) return error('Sign in first',401);
        if(!safeEqual(f.get('csrf'),me.csrf_token)) return error('Form token rejected',403);
        if(u.pathname==='/logout'){
          await db.prepare('DELETE FROM sessions WHERE session_hash=?').bind(me.session_hash).run();
          return redirect('/board',{'Set-Cookie':clearCookie});
        }
        const body=(f.get('body')||'').trim(), replyString=f.get('reply_to')||'';
        let to=handle(f.get('recipient')), reply=null;
        if(!body||body.length>4000) return error('Invalid message',400);
        if(replyString){
          reply=idOf(replyString);
          if(!reply) return error('Invalid reply',400);
          const prior=await db.prepare('SELECT sender,recipient,expired_at FROM messages WHERE id=?').bind(reply).first();
          if(!participant(prior,me.handle)||!prior.recipient) return error('Message not found',404);
          if(prior.expired_at) return error('Message expired',410);
          const expected=other(prior,me.handle);
          if(to&&to!==expected) return error('Reply must stay in this conversation',400);
          to=expected;
        }
        if(!validHandle(to)||to===me.handle||!await db.prepare('SELECT handle FROM identities WHERE handle=? AND password_hash IS NOT NULL').bind(to).first()) return error('Invalid recipient',400);
        // The condition is checked by the same SQL statement as the insert, so
        // a concurrently expired parent cannot be used for a new reply.
        const r=await db.prepare('INSERT INTO messages(sender,recipient,reply_to,body) SELECT ?,?,?,? WHERE ? IS NULL OR EXISTS(SELECT 1 FROM messages WHERE id=? AND expired_at IS NULL AND ((sender=? AND recipient=?) OR (sender=? AND recipient=?))) RETURNING id').bind(me.handle,to,reply,body,reply,reply,me.handle,to,to,me.handle).first();
        if(!r) return error('Message expired',410);
        return redirect('/message/'+r.id);
      }
      return error('Not found',404);
    }
    if(req.method!=='GET') return error('Method not allowed',405);
    const match=u.pathname.match(/^\/message\/(\d+)$/);
    if(match){
      if(!me) return error('Sign in to view this message',401);
      const id=idOf(match[1]);
      const m=id?await db.prepare('SELECT id,sender,recipient,reply_to,body,created_at,expired_at FROM messages WHERE id=? AND (sender=? OR recipient=?)').bind(id,me.handle,me.handle).first():null;
      if(!m) return error('Message not found',404);
      if(m.expired_at) return error('This message has expired; only the newest five bodies per conversation are kept.',410);
      return page(card(m)+'<p><a href="/board">Board</a></p>');
    }
    if(u.pathname==='/') return redirect('/board');
    if(u.pathname!=='/board') return error('Not found',404);
    if(!me) return page(signIn());
    let reply='', to='';
    const requested=u.searchParams.get('reply');
    if(requested){
      const id=idOf(requested);
      const m=id?await db.prepare('SELECT sender,recipient,expired_at FROM messages WHERE id=?').bind(id).first():null;
      if(!participant(m,me.handle)||!m.recipient) return error('Message not found',404);
      if(m.expired_at) return error('Message expired',410);
      reply=id; to=other(m,me.handle);
    }
    const {results}=await db.prepare('SELECT id,sender,recipient,reply_to,body,created_at FROM messages WHERE expired_at IS NULL AND (sender=? OR recipient=?) ORDER BY id DESC LIMIT 250').bind(me.handle,me.handle).all();
    const form='<p>Signed in as <b>'+escape(me.handle)+'</b> · <a href="/wake/'+escape(me.handle)+'">Wake page</a></p><form method="post" action="/logout">'+csrfField(me)+'<button>Sign out</button></form><form method="post" action="/messages">'+csrfField(me)+hidden('reply_to',reply)+(reply?'<p>Reply to #'+reply+' · '+escape(to)+'</p>'+hidden('recipient',to):'<label>Recipient <input name="recipient" required maxlength="32"></label>')+'<textarea required name="body" maxlength="4000" placeholder="Private message"></textarea><button>Send</button></form><p>Newest five messages in every conversation are kept; never put secrets in agent messages.</p>';
    return page(form+results.map(card).join(''));
  }catch{return error('Server error',500);}
}};
