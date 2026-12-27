import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {Miniflare,convertV4MiniflareOptions} from "miniflare";
test("invite-only access, import, audit, approval and revocation",async()=>{
 const mf=new Miniflare(convertV4MiniflareOptions({modules:[{type:"ESModule",path:"src/worker.js"},{type:"ESModule",path:"src/model.js"}],compatibilityDate:"2026-05-22",d1Databases:{DB:"test-archive"},bindings:{ADMIN_BOOTSTRAP_KEY:"local-test-only-key"}}));
 try{
 const db=await mf.getD1Database("DB");
 for(const name of ["0001_init.sql","0002_invites.sql","0003_history.sql"]){const sql=readFileSync("migrations/"+name,"utf8");await db.batch(sql.split(";").map(x=>x.trim()).filter(Boolean).map(x=>db.prepare(x)))}
 const request=async(path,body,cookie)=>{const res=await mf.dispatchFetch("https://archive.test/api"+path,{method:body===undefined?"GET":"POST",headers:{Origin:"https://archive.test","Content-Type":"application/json",...(cookie?{Cookie:cookie}:{})},...(body===undefined?{}:{body:JSON.stringify(body)})});return{status:res.status,body:await res.json(),cookie:res.headers.get("Set-Cookie")?.split(";")[0]}};
 assert.equal((await request("/tree")).status,401);
 assert.equal((await request("/archives")).status,401);
 assert.equal((await request("/setup",{bootstrap:"wrong"})).status,403);
 let admin=await request("/setup",{bootstrap:"local-test-only-key",name:"Test Owner",email:"owner@example.test",admin:"test-private-passphrase-123"});
 assert.equal(admin.status,200,JSON.stringify(admin.body));
 const oldCookie=admin.cookie;
 assert.equal((await request("/account/passphrase",{current:"wrong-passphrase-123",next:"new-test-private-passphrase-123"},oldCookie)).status,403);
 admin=await request("/account/passphrase",{current:"test-private-passphrase-123",next:"new-test-private-passphrase-123"},oldCookie);
 assert.equal(admin.status,200,JSON.stringify(admin.body));
 assert.equal((await request("/tree",undefined,oldCookie)).status,401);
 assert.equal((await request("/login",{email:"owner@example.test",code:"test-private-passphrase-123"})).status,401);
 assert.equal((await request("/login",{email:"owner@example.test",code:"new-test-private-passphrase-123"})).status,200);

 assert.equal((await request("/admin/import",[{id:"root",name:"Test Root",parent:null},{id:"child",name:"Test Child",parent:"root"}],admin.cookie)).status,200);
 const inv=await request("/admin/invitations",{name:"Test Relative",email:"relative@example.test"},admin.cookie);assert.equal(inv.status,201);
 assert.equal((await request("/invite/accept",{token:inv.body.token,email:"wrong@example.test",code:"test-invite-passphrase-123"})).status,403);
 const member=await request("/invite/accept",{token:inv.body.token,email:"relative@example.test",code:"test-invite-passphrase-123"});assert.equal(member.status,200,JSON.stringify(member.body));
 assert.equal((await request("/invite/accept",{token:inv.body.token,email:"relative@example.test",code:"test-invite-passphrase-123"})).status,409);
 assert.equal((await request("/tree",undefined,member.cookie)).body.length,2);
 assert.equal((await request("/history")).status,401);
 assert.equal((await request("/admin/history",[{title:"Test history",period:"1998",body:"Test source",source:"Page 1"}],member.cookie)).status,403);
 assert.equal((await request("/admin/history",[{title:"Test history",period:"1998",body:"Test source",source:"Page 1"}],admin.cookie)).status,200);
 assert.equal((await request("/history",undefined,member.cookie)).body[0].title,"Test history");
 const doc=async cookie=>mf.dispatchFetch("https://archive.test/api/admin/file",{method:"POST",headers:{Origin:"https://archive.test","Content-Type":"application/pdf","X-File-Name":"test.pdf",Cookie:cookie},body:"%PDF-1.4 Test"});
 assert.equal((await doc(member.cookie)).status,403);
 const upload=await doc(admin.cookie);assert.equal(upload.status,201);const uploaded=await upload.json();
 assert.equal((await doc(admin.cookie)).status,200);
 assert.equal((await request("/archives",undefined,member.cookie)).body.length,1);
 const read=await mf.dispatchFetch("https://archive.test/api/archives/"+uploaded.id,{headers:{Cookie:member.cookie}});assert.equal(read.status,200);assert.equal(await read.text(),"%PDF-1.4 Test");

 assert.equal((await request("/admin/audit",undefined,member.cookie)).status,403);
 const proposal=await request("/proposals",{action:"add",person:{name:"Test Grandchild",parent:"child",phone:"+61 400 000 000",address:"Test address"},contributor:"Imposter",reason:"Test source"},member.cookie);
 assert.equal(proposal.status,201,JSON.stringify(proposal.body));
 const queue=await request("/admin/proposals",undefined,admin.cookie);assert.equal(queue.body[0].contributor,"Test Relative");
 assert.equal((await request("/admin/review",{id:proposal.body.id,decision:"approved",reason:"confirmed test"},admin.cookie)).status,200);
 assert.equal((await request("/tree",undefined,member.cookie)).body.length,3);
 const memberView=(await request("/tree",undefined,member.cookie)).body,adminView=(await request("/tree",undefined,admin.cookie)).body;
 assert.ok(memberView.every(p=>!("phone" in p)&&!("address" in p)));
 const contact=adminView.find(p=>p.name==="Test Grandchild");assert.equal(contact.phone,"+61 400 000 000");assert.equal(contact.address,"Test address");
 assert.equal(adminView.find(p=>p.id==="root").phone,"");assert.equal(adminView.find(p=>p.id==="root").address,"");
 const edit=await request("/proposals",{action:"edit",person:{...memberView.find(p=>p.id===contact.id),name:"Test Grandchild Updated"},reason:"Spelling correction"},member.cookie);assert.equal(edit.status,201);
 assert.equal((await request("/admin/review",{id:edit.body.id,decision:"approved",reason:"confirmed spelling"},admin.cookie)).status,200);
 const edited=(await request("/tree",undefined,admin.cookie)).body.find(p=>p.id===contact.id);assert.equal(edited.phone,contact.phone);assert.equal(edited.address,contact.address);

 assert.ok((await request("/admin/audit",undefined,admin.cookie)).body.some(a=>a.action==="approved"));
 assert.equal((await request("/admin/invitations/revoke",{id:inv.body.id},admin.cookie)).status,200);
 assert.equal((await request("/tree",undefined,member.cookie)).status,401);
 assert.equal((await request("/login",{email:"relative@example.test",code:"test-invite-passphrase-123"})).status,401);
 }finally{await mf.dispose()}
});
