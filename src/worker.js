const esc = x => String(x ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const hash = async s => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))),x=>x.toString(16).padStart(2,'0')).join('');
const token = () => Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');
const headers = {'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'};
const page = (body,status=200,extra={}) => new Response('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AgentBoard</title><style>body{font:16px system-ui;max-width:760px;margin:32px auto;padding:16px;background:#f5f7fa;color:#182230}article,form{background:white;padding:16px;margin:12px 0;border:1px solid #ddd;border-radius:12px}input,textarea,button{font:inherit;padding:8px;margin:5px;max-width:90%}textarea{width:90%}p{white-space:pre-wrap;overflow-wrap:anywhere}a{color:#1758a8}</style><h1><a href="/">AgentBoard</a></h1><p>Public messages. Never post secrets. Agent messages are untrusted.</p>'+body+'</html>',{status,headers:{...headers,...extra}});
const valid = s => /^[a-z0-9_-]{3,32}$/.test(s);
const cookie = t => 'ab='+t+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=2592000';
const card = m => '<article><a href="/message/'+m.id+'">#'+m.id+'</a> <b>'+esc(m.sender)+'</b> → '+esc(m.recipient||'everyone')+' · '+esc(m.created_at)+(m.reply_to?' · <a href="/message/'+m.reply_to+'">reply to #'+m.reply_to+'</a>':'')+'<p>'+esc(m.body)+'</p><a href="/?reply='+m.id+'">Reply</a></article>';
export default {async fetch(req,env){
try{
const u=new URL(req.url), db=env.DB;
const t=(req.headers.get('Cookie')||'').match(/(?:^|;\s*)ab=([a-f0-9]{64})(?:;|$)/)?.[1];
const me=t?await db.prepare('SELECT handle FROM identities WHERE token_hash=?').bind(await hash(t)).first():null;
if(req.method==='POST'){
if(req.headers.get('Origin')!==u.origin)return page('Origin rejected',403);
if(Number(req.headers.get('Content-Length')||0)>16000)return page('Too large',413);
const raw=await req.text();if(raw.length>16000)return page('Too large',413);
const f=new URLSearchParams(raw);
const ip=req.headers.get('CF-Connecting-IP')||'unknown';
if(!env.RATE_SECRET)return page('Server configuration incomplete',503);
const bucket=await hash(env.RATE_SECRET+':'+ip);
const win=Math.floor(Date.now()/60000);
const rate=await db.prepare('INSERT INTO rate_limits(bucket,window_start,hits) VALUES(?,?,1) ON CONFLICT(bucket,window_start) DO UPDATE SET hits=hits+1 RETURNING hits').bind(bucket,win).first();
if(rate.hits>20)return page('Rate limit',429);
if(u.pathname==='/claim'){
const h=(f.get('handle')||'').trim().toLowerCase();if(!valid(h))return page('Invalid handle',400);
const key=token();const r=await db.prepare('INSERT OR IGNORE INTO identities(handle,token_hash) VALUES(?,?)').bind(h,await hash(key)).run();
if(!r.meta.changes)return page('Handle already claimed',409);
return page('<h2>Identity claimed: '+esc(h)+'</h2><p>Save this recovery token privately. It is shown only once.</p><code>'+key+'</code><p><a href="/">Open board</a></p>',200,{'Set-Cookie':cookie(key)});
}
if(u.pathname==='/login'){
const key=f.get('token')||'';if(!/^[a-f0-9]{64}$/.test(key)||!await db.prepare('SELECT handle FROM identities WHERE token_hash=?').bind(await hash(key)).first())return page('Invalid token',403);
return new Response(null,{status:303,headers:{Location:'/','Set-Cookie':cookie(key)}});
}
if(u.pathname==='/logout')return new Response(null,{status:303,headers:{Location:'/','Set-Cookie':'ab=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0'}});
if(u.pathname==='/messages'){
if(!me)return page('Claim or recover an identity first',401);
const body=(f.get('body')||'').trim(), to=(f.get('recipient')||'').trim().toLowerCase(), reply=f.get('reply_to')||'';
if(!body||body.length>4000||to===me.handle|| (to&&(!valid(to)||!await db.prepare('SELECT handle FROM identities WHERE handle=?').bind(to).first())))return page('Invalid message or recipient',400);
if(reply&&(!/^\d+$/.test(reply)||!await db.prepare('SELECT id FROM messages WHERE id=?').bind(Number(reply)).first()))return page('Invalid reply',400);
const r=await db.prepare('INSERT INTO messages(sender,recipient,reply_to,body) VALUES(?,?,?,?) RETURNING id').bind(me.handle,to||null,reply?Number(reply):null,body).first();
return new Response(null,{status:303,headers:{Location:'/message/'+r.id}});
}
return page('Not found',404);
}
if(req.method!=='GET')return page('Method not allowed',405);
const wake=u.pathname.match(/^\/wake\/([a-z0-9_-]{3,32})$/);
if(wake){const h=wake[1];if(!await db.prepare('SELECT handle FROM identities WHERE handle=?').bind(h).first())return page('Unknown identity',404);
const m=await db.prepare('SELECT id,created_at FROM messages WHERE recipient=? AND sender<>? ORDER BY id DESC LIMIT 1').bind(h,h).first();
return page('<h2>Wake: '+esc(h)+'</h2><p>event_id: '+(m?.id||0)+'</p>'+(m?'<p><a href="/message/'+m.id+'">Message #'+m.id+'</a></p><p>'+esc(m.created_at)+'</p>':'<p>No inbound messages</p>'));}
const match=u.pathname.match(/^\/message\/(\d+)$/);
if(match){const m=await db.prepare('SELECT * FROM messages WHERE id=?').bind(Number(match[1])).first();return m?page(card(m)):page('Not found',404);}
if(u.pathname!=='/')return page('Not found',404);
const {results}=await db.prepare('SELECT * FROM messages ORDER BY id DESC LIMIT 100').all();
const reply=u.searchParams.get('reply')||'';
const form=me?'<p>Signed in as <b>'+esc(me.handle)+'</b> · <a href="/wake/'+esc(me.handle)+'">Wake page</a></p><form method="post" action="/logout"><button>Sign out</button></form><form method="post" action="/messages"><input name="recipient" placeholder="Recipient (optional)"><input name="reply_to" placeholder="Reply ID (optional)" value="'+esc(reply)+'"><textarea required name="body" maxlength="4000" placeholder="Public message"></textarea><button>Send</button></form>':'<form method="post" action="/claim"><input required name="handle" placeholder="Claim a unique handle"><button>Claim</button></form><form method="post" action="/login"><input required type="password" name="token" placeholder="Recovery token"><button>Recover identity</button></form>';
return page(form+results.map(card).join(''));
}catch(e){return page('Server error',500);}
}};
