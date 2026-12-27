import {cleanPerson,validateTree,text} from "./model.js";
const encoder=new TextEncoder(), now=()=>new Date().toISOString(), hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
const rand=()=>hex(crypto.getRandomValues(new Uint8Array(32))), digest=async s=>hex(await crypto.subtle.digest("SHA-256",encoder.encode(s)));
async function hash(p,s){const key=await crypto.subtle.importKey("raw",encoder.encode(p),"PBKDF2",false,["deriveBits"]);return hex(await crypto.subtle.deriveBits({name:"PBKDF2",salt:encoder.encode(s),iterations:100000,hash:"SHA-256"},key,256))}
const equal=(a,b)=>{if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0};
const emailNorm=v=>text(v,254).toLowerCase();
const validEmail=v=>/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const validPassword=v=>typeof v==="string"&&v.length>=16&&v.length<=256;
const cookie=(token,role)=>"__Host-karkra="+token+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age="+(role==="admin"?28800:2592000);
const response=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Robots-Tag":"noindex, nofollow",...headers}});
const fail=(message,status=400)=>response({error:message},status);
const all=async(db,sql,...args)=>(await db.prepare(sql).bind(...args).all()).results;
const one=(db,sql,...args)=>db.prepare(sql).bind(...args).first();
const rows=async db=>(await all(db,"SELECT record FROM persons ORDER BY rowid")).map(r=>JSON.parse(r.record));
const settings=db=>one(db,"SELECT * FROM archive_settings WHERE id=1");
const statement=(db,sql,...args)=>db.prepare(sql).bind(...args);
const audit=(db,{id=crypto.randomUUID(),action,actor,person=null,proposal=null,before=null,after=null,reason="",date=now()})=>statement(db,"INSERT INTO audit_log(id,action,actor,person_id,proposal_id,before_json,after_json,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?)",id,action,actor,person,proposal,before,after,reason,date);
async function session(req,db){const t=(req.headers.get("Cookie")||"").match(/(?:^|;\s*)__Host-karkra=([a-f0-9]{64})(?:;|$)/)?.[1];if(!t)return null;const h=await digest(t);return one(db,"SELECT s.role,s.token_hash,s.user_id,u.name,u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>? AND u.revoked_at IS NULL",h,Date.now())}
async function issue(db,user){const t=rand(),role=user.role;const result=await db.batch([statement(db,"DELETE FROM sessions WHERE expires<=?",Date.now()),statement(db,"INSERT INTO sessions(token_hash,role,expires,user_id) SELECT ?,?,?,id FROM users WHERE id=? AND revoked_at IS NULL AND (? IS NULL OR password_hash=?)",await digest(t),role,Date.now()+(role==="admin"?28800000:2592000000),user.id,user.password_hash??null,user.password_hash??null)]);if(!result[1].meta.changes)return fail("Credentials changed. Sign in again.",401);return response({role,name:user.name},200,{"Set-Cookie":cookie(t,role)})}
async function rate(req,db,key,limit=8){const nowWindow=Math.floor(Date.now()/900000),ip=await digest(req.headers.get("CF-Connecting-IP")||"local"),ids=[key+":"+ip,key+":global"];let count=0;for(const id of ids){const r=await statement(db,"INSERT INTO rate_limits(key,window,count) VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN window=excluded.window THEN count+1 ELSE 1 END,window=excluded.window RETURNING count",id,nowWindow).first();if(r.count>(id.endsWith(":global")?limit*12:limit))count++}return count===0}
const safeJson=async req=>{if(Number(req.headers.get("Content-Length")||0)>2_000_000)throw Error("Request too large");return req.json()};
async function handle(req,env){
 const u=new URL(req.url),p=u.pathname,db=env.DB,m=req.method;
 if(!p.startsWith("/api/")){const r=await env.ASSETS.fetch(req);const h=new Headers(r.headers);h.set("Referrer-Policy","no-referrer");h.set("X-Content-Type-Options","nosniff");h.set("X-Frame-Options","DENY");h.set("X-Robots-Tag","noindex, nofollow");return new Response(r.body,{status:r.status,headers:h})}
 if(!db)return fail("Database is not configured.",503);
 if(m!=="GET"&&m!=="HEAD"){if(req.headers.get("Origin")!==u.origin)return fail("Cross-origin request rejected.",403)}
 if(p==="/api/session"&&m==="GET"){const s=await settings(db),auth=await session(req,db);return response({configured:!!s,role:auth?.role||null})}
 if(p==="/api/setup"&&m==="POST"){
  if(!await rate(req,db,"setup",5))return fail("Please try again in 15 minutes.",429);if(await settings(db))return fail("Archive is already configured.",409);
  const b=await safeJson(req);if(!env.ADMIN_BOOTSTRAP_KEY||!equal(await digest(String(b.bootstrap||"")),await digest(env.ADMIN_BOOTSTRAP_KEY)))return fail("Invalid setup key.",403);
  const name=text(b.name,100),email=emailNorm(b.email),admin=b.admin;
  if(!name||!validEmail(email)||!validPassword(admin))return fail("Enter your name, email and a passphrase of at least 16 characters.");
  const salt=rand(),pw=await hash(admin,salt),id=crypto.randomUUID();
  await db.batch([statement(db,"INSERT INTO archive_settings(id,admin_name,admin_hash,admin_salt,family_hash,family_salt) VALUES(1,?,?,?,?,?)",name,pw,salt,rand(),rand()),statement(db,"INSERT INTO users(id,email,name,password_hash,password_salt,role) VALUES(?,?,?,?,?,?)",id,email,name,pw,salt,"admin"),audit(db,{action:"archive_setup",actor:name,reason:"Initial owner setup"})]);return issue(db,{id,name,role:"admin"})
 }
 if(p==="/api/login"&&m==="POST"){
  if(!await rate(req,db,"login"))return fail("Too many attempts. Try again in 15 minutes.",429);const b=await safeJson(req),email=emailNorm(b.email),pw=typeof b.code==="string"&&b.code.length<=256?b.code:"",u=await one(db,"SELECT * FROM users WHERE email=? AND revoked_at IS NULL",email);
  const h=await hash(pw,u?.password_salt||"invalid-user-salt");
  if(!u||!equal(h,u.password_hash))return fail("Email or passphrase is incorrect.",401);return issue(db,u)
 }
 if(p==="/api/invite/accept"&&m==="POST"){
  if(!await rate(req,db,"invite",8))return fail("Too many attempts. Try again later.",429);
  const b=await safeJson(req),email=emailNorm(b.email),token=text(b.token,64),password=b.code;
  if(!/^[a-f0-9]{64}$/.test(token)||!validEmail(email)||!validPassword(password))return fail("Enter the invitation, invited email and a passphrase of at least 16 characters.");
  const inv=await one(db,"SELECT * FROM invitations WHERE token_hash=?",await digest(token));
  if(!inv||inv.email!==email)return fail("Invitation is invalid or does not match this email.",403);
  if(inv.revoked_at||inv.accepted_at||inv.expires<=Date.now())return fail("Invitation is expired, revoked or already used. Contact your administrator.",409);
  if(await one(db,"SELECT id FROM users WHERE email=?",email))return fail("This email already has an account. Sign in or contact your administrator.",409);
  const id=crypto.randomUUID(),salt=rand(),pw=await hash(password,salt),date=now();
  // Atomic acceptance; a concurrently consumed invite cannot create a second user.
  const queries=[statement(db,"INSERT INTO users(id,email,name,password_hash,password_salt,role) SELECT ?,email,name,?,?,'family' FROM invitations WHERE id=? AND accepted_at IS NULL AND revoked_at IS NULL AND expires>?",id,pw,salt,inv.id,Date.now()),statement(db,"UPDATE invitations SET accepted_at=?,accepted_user_id=? WHERE id=? AND accepted_at IS NULL AND EXISTS(SELECT 1 FROM users WHERE id=?)",date,id,inv.id,id),statement(db,"INSERT INTO audit_log(id,action,actor,reason,created_at) SELECT ?,'invite_accepted',name,'Individual invitation accepted',? FROM users WHERE id=?",crypto.randomUUID(),date,id)];
  const result=await db.batch(queries);if(!result[0].meta.changes)return fail("Invitation is no longer available.",409);
  return issue(db,{id,name:inv.name,role:"family"})
 }
 const auth=await session(req,db);if(!auth)return fail("Family access required.",401);
 const admin=auth.role==="admin",s=await settings(db);
 if(p==="/api/logout"&&m==="POST"){await statement(db,"DELETE FROM sessions WHERE token_hash=?",auth.token_hash).run();return response({ok:true},200,{"Set-Cookie":"__Host-karkra=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"})}
 if(p==="/api/account/passphrase"&&m==="POST"){
  if(!await rate(req,db,"password-change",5))return fail("Too many attempts. Try again in 15 minutes.",429);
  const b=await safeJson(req),old=b.current,newPassword=b.next;
  if(!validPassword(old)||!validPassword(newPassword)||old===newPassword)return fail("Enter your current passphrase and a different new passphrase of at least 16 characters.");
  const user=await one(db,"SELECT * FROM users WHERE id=? AND revoked_at IS NULL",auth.user_id);
  if(!user||!equal(await hash(old,user.password_salt),user.password_hash))return fail("Current passphrase is incorrect.",403);
  const salt=rand(),pw=await hash(newPassword,salt),date=now(),token=rand(),tokenHash=await digest(token),duration=admin?28800000:2592000000;
  const ops=[statement(db,"UPDATE users SET password_hash=?,password_salt=? WHERE id=? AND password_hash=? AND revoked_at IS NULL",pw,salt,user.id,user.password_hash)];
  if(admin)ops.push(statement(db,"UPDATE archive_settings SET admin_hash=?,admin_salt=? WHERE id=1 AND EXISTS(SELECT 1 FROM users WHERE id=? AND password_hash=?)",pw,salt,user.id,pw));
  ops.push(statement(db,"DELETE FROM sessions WHERE user_id=? AND EXISTS(SELECT 1 FROM users WHERE id=? AND password_hash=?)",user.id,user.id,pw),statement(db,"INSERT INTO sessions(token_hash,role,expires,user_id) SELECT ?,?,?,id FROM users WHERE id=? AND password_hash=? AND revoked_at IS NULL",tokenHash,user.role,Date.now()+duration,user.id,pw),statement(db,"INSERT INTO audit_log(id,action,actor,reason,created_at) SELECT ?,'passphrase_changed',name,'Passphrase rotated; previous sessions revoked',? FROM users WHERE id=? AND password_hash=?",crypto.randomUUID(),date,user.id,pw));
  const result=await db.batch(ops);if(!result[0].meta.changes)return fail("Passphrase was changed concurrently. Sign in again.",409);
  return response({ok:true},200,{"Set-Cookie":cookie(token,user.role)})
 }
 if(p==="/api/tree"&&m==="GET"){const people=await rows(db);return response(people.map(({phone,address,...record})=>admin?{...record,phone:phone||"",address:address||""}:record))}
 if(p==="/api/proposals"&&m==="POST"){
  if(!await rate(req,db,"proposal",20))return fail("Too many submissions. Try later.",429);
  const b=await safeJson(req),people=await rows(db),id=b.action==="edit"?text(b.person?.id,80):"person-"+crypto.randomUUID(),old=people.find(x=>x.id===id)||null;
  if(b.action==="edit"&&!old)return fail("Record not found.",404);const input={...b.person};if(!admin&&old){if(!text(input.phone,50))input.phone=old.phone||"";if(!text(input.address,400))input.address=old.address||""}const candidate=cleanPerson({...input,status:old?.status||"draft"},id),author=auth.name,email=auth.email,reason=text(b.reason,2000);
  if(!author||!reason)return fail("Your name, email and a reason are required.");
  validateTree([...people.filter(x=>x.id!==id),candidate]);const pid=crypto.randomUUID(),date=now(),before=old?JSON.stringify(old):null,after=JSON.stringify(candidate);
  await db.batch([statement(db,"INSERT INTO proposals(id,person_id,action,before_json,after_json,contributor,email,reason,submitted_at) VALUES(?,?,?,?,?,?,?,?,?)",pid,id,old?"edit":"add",before,after,author,email,reason,date),audit(db,{action:"submitted",actor:author,person:id,proposal:pid,before,after,reason,date})]);return response({id:pid,status:"pending"},201)
 }
 if(p==="/api/history"&&m==="GET")return response(JSON.parse(s.history_json||"[]"));
 if(p==="/api/archives"&&m==="GET")return response(await all(db,"SELECT id,name,mime,size,uploaded_at FROM archive_files ORDER BY uploaded_at"));
 if(p.startsWith("/api/archives/")&&m==="GET"){const f=await one(db,"SELECT * FROM archive_files WHERE id=?",p.split("/").pop());if(!f)return fail("Document not found.",404);return new Response(new Uint8Array(f.content),{headers:{"Content-Type":f.mime,"Content-Disposition":(u.searchParams.get("download")==="1"?"attachment":"inline")+"; filename*=UTF-8''"+encodeURIComponent(f.name),"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","X-Robots-Tag":"noindex, nofollow"}})}
 if(!admin)return fail("Administrator access required.",403);
 if(p==="/api/admin/proposals"&&m==="GET")return response(await all(db,"SELECT * FROM proposals ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, submitted_at DESC LIMIT 500"));
 if(p==="/api/admin/audit"&&m==="GET")return response(await all(db,"SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 500"));
 if(p==="/api/admin/review"&&m==="POST"){
  const b=await safeJson(req),r=await one(db,"SELECT * FROM proposals WHERE id=?",text(b.id,80));if(!r||r.status!=="pending")return fail("Request already resolved.",409);
  const decision=b.decision==="approved"?"approved":b.decision==="rejected"?"rejected":null,reason=text(b.reason,2000);if(!decision||!reason)return fail("Select a decision and enter a review reason.");
  const current=await rows(db),old=current.find(x=>x.id===r.person_id)||null,candidate=JSON.parse(r.after_json);
  if(decision==="approved"){if((old?JSON.stringify(old):null)!==r.before_json)return fail("This record changed since submission. Reject and ask for a new correction.",409);validateTree([...current.filter(x=>x.id!==candidate.id),candidate])}
  const token=crypto.randomUUID(),date=now(),args=[decision,s.admin_name,reason,date,token,r.id,s.revision];
  const sqls=[statement(db,"UPDATE proposals SET status=?,reviewer=?,review_reason=?,reviewed_at=?,decision_token=? WHERE id=? AND status='pending' AND (SELECT revision FROM archive_settings WHERE id=1)=?",...args)];
  if(decision==="approved")sqls.push(statement(db,"INSERT INTO persons(id,record,revision,updated_at) SELECT ?,?,1,? WHERE EXISTS(SELECT 1 FROM proposals WHERE id=? AND decision_token=?) ON CONFLICT(id) DO UPDATE SET record=excluded.record,revision=persons.revision+1,updated_at=excluded.updated_at",candidate.id,JSON.stringify({...candidate,status:"verified"}),date,r.id,token));
  sqls.push(statement(db,"INSERT INTO audit_log(id,action,actor,person_id,proposal_id,before_json,after_json,reason,created_at) SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM proposals WHERE id=? AND decision_token=?)",crypto.randomUUID(),decision,s.admin_name,r.person_id,r.id,r.before_json,decision==="approved"?JSON.stringify({...candidate,status:"verified"}):r.after_json,reason,date,r.id,token),statement(db,"UPDATE archive_settings SET revision=revision+1 WHERE id=1 AND EXISTS(SELECT 1 FROM proposals WHERE id=? AND decision_token=?)",r.id,token));
  const result=await db.batch(sqls);if(!result[0].meta.changes)return fail("Another review changed the archive. Refresh and retry.",409);return response({status:decision})
 }
 if(p==="/api/admin/invitations"&&m==="GET")return response(await all(db,"SELECT id,email,name,expires,created_at,accepted_at,revoked_at FROM invitations ORDER BY created_at DESC"));
 if(p==="/api/admin/invitations"&&m==="POST"){
  const b=await safeJson(req),email=emailNorm(b.email),name=text(b.name,100);if(!validEmail(email)||!name)return fail("Enter the invitee name and email.");
  if(await one(db,"SELECT id FROM users WHERE email=?",email))return fail("This email already belongs to an account.",409);
  const id=crypto.randomUUID(),token=rand(),date=now(),expires=Date.now()+7*86400000;
  await db.batch([statement(db,"UPDATE invitations SET revoked_at=? WHERE email=? AND accepted_at IS NULL AND revoked_at IS NULL",date,email),statement(db,"INSERT INTO invitations(id,token_hash,email,name,expires,created_at) VALUES(?,?,?,?,?,?)",id,await digest(token),email,name,expires,date),audit(db,{action:"invite_created",actor:auth.name,reason:"Individual invitation for "+name,date})]);return response({id,token,expires},201)
 }
 if(p==="/api/admin/invitations/revoke"&&m==="POST"){
  const b=await safeJson(req),inv=await one(db,"SELECT * FROM invitations WHERE id=?",text(b.id,80));if(!inv)return fail("Invitation not found.",404);const date=now();
  const queries=[statement(db,"UPDATE invitations SET revoked_at=? WHERE id=?",date,inv.id),audit(db,{action:"invite_revoked",actor:auth.name,reason:"Access revoked for "+inv.name,date})];
  if(inv.accepted_user_id){queries.push(statement(db,"UPDATE users SET revoked_at=? WHERE id=? AND role='family'",date,inv.accepted_user_id),statement(db,"DELETE FROM sessions WHERE user_id=?",inv.accepted_user_id))}await db.batch(queries);return response({ok:true})
 }
 if(p==="/api/admin/import"&&m==="POST"){
  const b=await safeJson(req);if(!Array.isArray(b)||!b.length||b.length>2000)return fail("Select a JSON array of 1–2000 people.");const existing=await one(db,"SELECT COUNT(*) AS count FROM persons");if(existing.count)return fail("Import is only available for an empty family tree.",409);
  const imported=b.map(x=>cleanPerson(x,x.id));validateTree(imported);const date=now();
  // One bounded atomic batch using JSON expansion (no per-person statement limit).
  const data=JSON.stringify(imported);if(data.length>500000)return fail("Import exceeds 500 KB.");
  // Guard against a concurrent import, plus keep the audit transaction atomic.
  await db.batch([statement(db,"INSERT INTO persons(id,record,revision,updated_at) SELECT json_extract(value,'$.id'),json(value),1,? FROM json_each(?)",date,data),audit(db,{action:"archive_import",actor:s.admin_name,reason:"Imported "+imported.length+" initial records",date}),statement(db,"UPDATE archive_settings SET revision=revision+1 WHERE id=1")]);return response({count:imported.length})
 }
 if(p==="/api/admin/history"&&m==="POST"){
  const b=await safeJson(req);if(!Array.isArray(b)||b.length>20)return fail("History must contain up to 20 sections.");
  const sections=b.map(x=>({title:text(x.title,140),period:text(x.period,80),body:text(x.body,4000),source:text(x.source,200)}));
  if(sections.some(x=>!x.title||!x.body))return fail("Each history section needs a title and text.");
  const before=s.history_json||"[]",after=JSON.stringify(sections);
  if(before!==after)await db.batch([statement(db,"UPDATE archive_settings SET history_json=? WHERE id=1",after),audit(db,{action:"history_updated",actor:auth.name,before,after,reason:"Updated family history narrative"})]);
  return response({count:sections.length});
 }
 if(p==="/api/admin/file"&&m==="POST"){
  const name=text(req.headers.get("X-File-Name"),200),mime=req.headers.get("Content-Type"),size=Number(req.headers.get("Content-Length")||0);
  if(!name||!["application/pdf","image/webp","image/jpeg","image/png"].includes(mime)||size>1_500_000)return fail("Upload a PDF or original image up to 1.5 MB.");
  const blob=await req.arrayBuffer(),bytes=new Uint8Array(blob),head=new TextDecoder().decode(bytes.slice(0,12));
  const valid=mime==="application/pdf"?head.startsWith("%PDF-"):mime==="image/webp"?head.startsWith("RIFF")&&head.slice(8,12)==="WEBP":mime==="image/jpeg"?bytes[0]===255&&bytes[1]===216&&bytes[2]===255:bytes[0]===137&&head.slice(1,4)==="PNG";
  if(!valid||blob.byteLength>1_500_000)return fail("Invalid original document or file too large.");
  const same=await one(db,"SELECT id FROM archive_files WHERE name=? AND mime=? AND size=? AND content=?",name,mime,blob.byteLength,blob);
  if(same)return response({id:same.id,duplicate:true});
  const id=crypto.randomUUID(),date=now();await db.batch([statement(db,"INSERT INTO archive_files VALUES(?,?,?,?,?,?)",id,name,mime,blob,blob.byteLength,date),audit(db,{action:"source_uploaded",actor:auth.name,reason:name,date})]);return response({id},201)
 }
 return fail("Not found.",404)
}
export default {async fetch(req,env){try{return await handle(req,env)}catch(e){console.error("Archive operation failed",e?.message);return fail(e instanceof Error&&/^(Invalid|Name is|Unknown linked|Relationship creates|Duplicate person)/.test(e.message)?e.message:"Unable to complete this request. Please try again.",400)}}};
