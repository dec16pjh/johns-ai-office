import {DurableObject} from "cloudflare:workers"
const enc=s=>new TextEncoder().encode(s)
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(24)),v=>v.toString(16).padStart(2,'0')).join('')
async function derive(p,s){
 const key=await crypto.subtle.importKey('raw',enc(p),'PBKDF2',false,['deriveBits'])
 return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc(s),iterations:100000},key,256))
}
const res=(v,status=200)=>Response.json(v,{status})
const fail=(error,status=400)=>res({error},status)
export default {async fetch(r,env){
 const origin=r.headers.get('Origin')
 if(origin&&origin!==env.ORIGIN)return fail('허용되지 않은 주소',403)
 const headers={'Access-Control-Allow-Origin':env.ORIGIN,'Access-Control-Allow-Headers':'content-type, authorization','Access-Control-Allow-Methods':'POST, OPTIONS','Cache-Control':'no-store','Content-Type':'application/json'}
 if(r.method==='OPTIONS')return new Response(null,{headers})
 if(!env.ADMIN_PASSWORD||env.ADMIN_PASSWORD.length<16)return fail('관리자 설정 필요',503)
 if(r.method!=='POST'||!r.headers.get('Content-Type')?.startsWith('application/json')||Number(r.headers.get('Content-Length'))>30000)return fail('요청 오류')
 const obj=env.ROOM.get(env.ROOM.idFromName('office'))
 const z=await obj.fetch(r)
 return new Response(z.body,{headers,status:z.status})
}}
export class Office extends DurableObject{
 constructor(ctx,env){
 super(ctx,env)
 this.q=(sql,...args)=>ctx.storage.sql.exec(sql,...args).toArray()
 this.q(`CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT UNIQUE,salt TEXT,hash TEXT,enabled INTEGER);
 CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,id TEXT,expiry INTEGER);
 CREATE TABLE IF NOT EXISTS messages(n INTEGER PRIMARY KEY,author TEXT,dest TEXT,body TEXT,ts INTEGER);
 CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY,n INTEGER,expiry INTEGER);
 INSERT OR IGNORE INTO users VALUES('admin','최고관리자','','',1);`)
 }
 async fetch(r){
 try{
 let b=await r.json(),{op,id,name,password}=b,q=this.q,now=Date.now(),ip=r.headers.get('CF-Connecting-IP')||'local'
 const limit=(k,n,ms)=>{q('DELETE FROM limits WHERE expiry<=?',now);return q('INSERT INTO limits VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1 RETURNING n',k,now+ms)[0].n>n}
 if(op==='login'){
 if(limit('ip:'+ip,25,60000))return fail('1분 후 다시 시도하세요.',429)
 if(typeof id!=='string'||typeof password!=='string'||password.length>256)return fail('입력 오류')
 const u=q('SELECT * FROM users WHERE id=?',id)[0]
 const salt=id==='admin'?'admin':u?.salt||'invalid'
 const actual=await derive(password,salt)
 const target=id==='admin'?await derive(this.env.ADMIN_PASSWORD,salt):u?Uint8Array.from(JSON.parse(u.hash)):new Uint8Array(32)
 if(!crypto.subtle.timingSafeEqual(actual,target)||!u?.enabled||!q('SELECT 1 FROM users WHERE id=? AND enabled=1 AND salt=?',id,u.salt).length)return fail('아이디 또는 비밀번호를 확인하세요.',401)
 const token=random();q('DELETE FROM sessions WHERE expiry<=?',now);q('INSERT INTO sessions VALUES(?,?,?)',token,id,now+8*3600000)
 return res({token,id})
 }
 const token=r.headers.get('Authorization')?.replace(/^Bearer /,'')||''
 const me=q('SELECT id FROM sessions WHERE token=? AND expiry>?',token,now)[0]?.id
 if(!me)return fail('로그인이 필요합니다.',401)
 if(op==='logout'){q('DELETE FROM sessions WHERE token=?',token);return res({ok:true})}
 if(['issue','reset','toggle'].includes(op)){
 if(me!=='admin'||id==='admin')return fail('관리자 권한 필요',403)
 if(typeof id!=='string'||!/^[a-z][a-z0-9_-]{2,31}$/.test(id))return fail('ID는 영문 소문자로 시작하는 3~32자입니다.')
 let u=q('SELECT id FROM users WHERE id=?',id)[0]
 if(op==='issue'&&(u||typeof name!=='string'||!name.trim()||name.length>30))return fail('이미 사용 중인 ID이거나 이름이 유효하지 않습니다.')
 if(op!=='issue'&&!u)return fail('계정 없음')
 let secret
 if(op==='toggle')q('UPDATE users SET enabled=1-enabled WHERE id=?',id)
 else{
 secret=random().slice(0,24)
 const salt=random(),hash=JSON.stringify(Array.from(await derive(secret,salt)))
 if(op==='issue')q('INSERT INTO users VALUES(?,?,?,?,1)',id,name.trim(),salt,hash)
 else q('UPDATE users SET salt=?,hash=? WHERE id=?',salt,hash,id)
 }
 q('DELETE FROM sessions WHERE id=?',id);return res({id,secret})
 }
 if(!['read','send'].includes(op))return fail('알 수 없는 작업')
 const users=q('SELECT id,name,enabled FROM users ORDER BY rowid')
 const dest=b.dest||'*'
 if(dest!=='*'&&!users.some(u=>u.id===dest&&u.id!==me))return fail('수신자 오류')
 if(op==='send'){
 if(limit('post:'+me,30,60000))return fail('잠시 후 전송하세요.',429)
 if(typeof b.body!=='string'||!b.body.trim()||b.body.length>3000)return fail('1~3000자 입력')
 if(dest!=='*'&&!users.find(u=>u.id===dest).enabled)return fail('정지된 계정입니다.')
 q('INSERT INTO messages(author,dest,body,ts) VALUES(?,?,?,?)',me,dest,b.body.trim(),now)
 }
 const before=Number(b.before)||Number.MAX_SAFE_INTEGER
 const messages=dest==='*'?q("SELECT * FROM messages WHERE dest='*' AND n<? ORDER BY n DESC LIMIT 100",before):q('SELECT * FROM messages WHERE ((author=? AND dest=?) OR (author=? AND dest=?)) AND n<? ORDER BY n DESC LIMIT 100',me,dest,dest,me,before)
 return res({me,users,messages:messages.reverse()})
 }catch{return fail('입력 형식이나 중복 이름을 확인하세요.')}}
}
