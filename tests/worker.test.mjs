import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from '../worker/worker.js';
const mode=process.argv[2]||'nullable';
const db=new DatabaseSync(':memory:');
const emailCol=mode==='notnull'?'email TEXT NOT NULL UNIQUE':'email TEXT UNIQUE';
db.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, ${emailCol}, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'student', status TEXT NOT NULL DEFAULT 'pending_approval', bio TEXT, permissions_json TEXT, email_verified INTEGER NOT NULL DEFAULT 0, batch_id INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP, student_id TEXT, must_change_password INTEGER NOT NULL DEFAULT 0, first_login_at TEXT, token_version INTEGER NOT NULL DEFAULT 0, password_changed_at TEXT);
CREATE TABLE login_attempts(k TEXT PRIMARY KEY,fails INTEGER NOT NULL DEFAULT 0,window_start INTEGER NOT NULL,locked_until INTEGER NOT NULL DEFAULT 0);
CREATE TABLE user_state(user_id INTEGER PRIMARY KEY,state_json TEXT NOT NULL,updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE materials(id INTEGER PRIMARY KEY,extra_json TEXT);`);
if(mode==='notnull') { db.exec(`CREATE TABLE favorites(id INTEGER PRIMARY KEY,user_id INT,material_id INT); CREATE TABLE announcements(id INTEGER PRIMARY KEY,created_by INT); CREATE TABLE quiz_attempts(id INTEGER PRIMARY KEY,user_id INT);`); db.exec(fs.readFileSync(new URL('../database/migrations/0005b_users_email_nullable.sql', import.meta.url), 'utf8')); }
const d1={prepare(sql){let a=[];const st={bind(...x){a=x;return st},async first(){return db.prepare(sql).get(...a)??null},async all(){return{results:db.prepare(sql).all(...a)}},async run(){const r=db.prepare(sql).run(...a);return{meta:{last_row_id:Number(r.lastInsertRowid),changes:r.changes}}}};return st},async batch(xs){for(const x of xs)await x.run();return[]}};
const env={DB:d1,JWT_SECRET:'test-secret',OWNER_SETUP_KEY:'setup',OWNER_INITIAL_PASSWORD:'owner-fixed-pass'};
let pass=0,fail=0;const ok=(x,m)=>{if(x){pass++;console.log(' ok',m)}else{fail++;console.log(' FAIL',m)}};
async function call(method,path,body,token,extra={}){const r=await worker.fetch(new Request('https://t.test'+path,{method,headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{}),...extra},body:body?JSON.stringify(body):undefined}),env);return{s:r.status,j:await r.json().catch(()=>({}))}}
let r=await call('POST','/admin/bootstrap-owner',null,null,{'X-Setup-Key':'setup'});ok(r.s===201,'Owner created');
const owner=db.prepare("select * from users where role='owner'").get();ok(owner.must_change_password===0,'Owner has no forced password change');
r=await call('POST','/auth/login',{account_type:'owner',email:'mohammadhanadi06@gmail.com',password:'owner-fixed-pass'});ok(r.s===200&&r.j.token&&!r.j.must_change_password,'Owner signs in with saved password');const tok=r.j.token;ok(db.prepare("select count(*) n from users where student_id is not null").get().n===0,'Owner sign-in sets up schema but does not silently pre-create students');
r=await call('POST','/auth/change-password',{current_password:'owner-fixed-pass',new_password:'different-pass'},tok);ok(r.s===404,'Password change endpoint is removed');
db.prepare("INSERT INTO users(name,email,password_hash,role,status,student_id,must_change_password) VALUES('Legacy Student',NULL,'old-temp-hash','student','approved','BLOOM001',1)").run();
r=await call('POST','/admin/students/bulk',{from:1,to:10},tok);ok(r.s===201&&r.j.created.length===10,'Create missing accounts and prepare fixed password for legacy first-login account');const creds=r.j.created;ok(creds.every(x=>x.password&&x.password.length===12),'Fixed passwords returned');ok(new Set(creds.map(x=>x.password)).size===10,'Passwords are unique');
const row=db.prepare("select * from users where student_id='BLOOM001'").get();ok(row.email===null&&row.must_change_password===0&&row.password_hash!=='old-temp-hash','Legacy student converted to a fixed password without requiring a change');
r=await call('POST','/auth/login',{account_type:'student',student_id:'BLOOM001',password:creds[0].password});ok(r.s===200&&r.j.token&&!r.j.must_change_password,'Student logs in with fixed ID/password');const st=r.j.token;
r=await call('GET','/me/state',null,st);ok(r.s===200,'Student can use app immediately');
r=await call('POST','/auth/first-login',{current_password:creds[0].password,new_password:'new-password'},st);ok(r.s===404,'First-login password change endpoint is removed');
r=await call('POST','/admin/students/bulk',{from:1,to:10},tok);ok(r.s===201&&r.j.created.length===0&&r.j.skipped.length===10,'Existing fixed accounts are never changed');
r=await call('POST','/admin/students/1/reset-password',null,tok);ok(r.s===404,'Admin password reset endpoint is removed');
r=await call('POST','/auth/register',{name:'X',email:'x@example.com',password:'password'},null);ok(r.s===403,'Self registration remains closed');
// --- v3ii.5: student edits own display name (saved in D1)
{
const h0=db.prepare("select password_hash h from users where student_id='BLOOM001'").get().h;
r=await call('PATCH','/auth/profile',{name:'  Ahmed   Ali  '},st);ok(r.s===200&&r.j.user.name==='Ahmed Ali','Student saves a new display name (trimmed, spaces collapsed)');
let a=db.prepare("select * from users where student_id='BLOOM001'").get(),b=db.prepare("select * from users where student_id='BLOOM002'").get();
ok(a.name==='Ahmed Ali'&&a.student_id==='BLOOM001'&&a.password_hash===h0&&a.email===null&&a.role==='student','Name stored in D1; Student ID, password hash, email and role unchanged');
ok(b.name==='BLOOM002','Another student is not affected');
r=await call('POST','/auth/login',{account_type:'student',student_id:'BLOOM001',password:creds[0].password});ok(r.s===200&&r.j.user.name==='Ahmed Ali','New session / another device receives the saved name');const st2=r.j.token;
r=await call('GET','/auth/me',null,st2);ok(r.s===200&&r.j.user.name==='Ahmed Ali','Reopening the app (auth/me) returns the saved name');
r=await call('PATCH','/auth/profile',{name:''},st2);ok(r.s===400,'Empty name rejected');
r=await call('PATCH','/auth/profile',{name:'A'},st2);ok(r.s===400,'1-character name rejected');
r=await call('PATCH','/auth/profile',{name:'x'.repeat(61)},st2);ok(r.s===400,'Name over 60 characters rejected');
ok(db.prepare("select name from users where student_id='BLOOM001'").get().name==='Ahmed Ali','Rejected requests leave the name unchanged');
const id2=db.prepare("select id from users where student_id='BLOOM002'").get().id;
r=await call('PATCH','/auth/profile',{name:'Sara Omar',id:id2,user_id:id2,student_id:'BLOOM002',email:'x@y.com',role:'owner',status:'suspended',password:'hacked'},st2);
a=db.prepare("select * from users where student_id='BLOOM001'").get();b=db.prepare("select * from users where student_id='BLOOM002'").get();
ok(r.s===200&&a.name==='Sara Omar'&&a.role==='student'&&a.student_id==='BLOOM001'&&a.email===null&&a.status==='approved'&&a.password_hash===h0,'Extra fields (role, ID, email, status, password) are ignored; only the name changes');
ok(b.name==='BLOOM002'&&b.id!==a.id,'A student can never edit another student (target is always the token user)');
r=await call('POST','/auth/login',{account_type:'student',student_id:'BLOOM001',password:creds[0].password});ok(r.s===200,'Same password still works after the name change');
r=await call('PATCH','/auth/profile',{name:'Nobody'},null);ok(r.s===401,'Profile edit requires sign-in');
r=await call('PATCH','/auth/profile',{name:'Mohammed Hanadi'},tok);ok(r.s===200&&db.prepare("select role from users where role='owner'").get().role==='owner','Owner can edit own name; role unchanged');
}
// --- v3ii.6: Owner assigns an Admin by ID NUM + student name (no email)
{
r=await call('POST','/admin/admins',{student_id:'bloom004',name:'  Khalid   Yousif ',permissions:{materials:true,quizzes:false,users:true}},tok);
ok(r.s===200&&r.j.student_id==='BLOOM004','Owner assigns an Admin with ID NUM + name (no email needed)');
let a=db.prepare("select * from users where student_id='BLOOM004'").get();
ok(a.role==='admin'&&a.name==='Khalid Yousif'&&a.email===null&&JSON.parse(a.permissions_json).users===true&&JSON.parse(a.permissions_json).quizzes===false,'Role, trimmed name and permissions saved; email stays empty');
r=await call('POST','/auth/login',{account_type:'student',student_id:'BLOOM004',password:creds[3].password});
ok(r.s===200&&r.j.user.role==='admin'&&r.j.user.name==='Khalid Yousif','The new Admin signs in with ID NUM + the same fixed password');const adm=r.j.token;
r=await call('GET','/admin/users',null,adm);ok(r.s===200,'Admin with the Users permission can open the user list');
r=await call('POST','/admin/admins',{student_id:'BLOOM006',name:'Nobody'},adm);ok(r.s===403,'An Admin cannot assign other admins (Owner only)');
r=await call('POST','/admin/admins',{student_id:'BLOOM006',name:'Nobody'},st);ok(r.s===403,'A student cannot assign admins');
r=await call('POST','/admin/admins',{student_id:'BLOOM099',name:'Ghost'},tok);ok(r.s===404,'Unknown ID NUM -> clear 404');
{ r=await call('POST','/admin/admins',{student_id:'bloom008',name:'Second Admin',permissions:{materials:true,quizzes:true,users:true}},tok);ok(r.s===200,'(setup) Owner makes a second Admin');
const a2=db.prepare("select id from users where student_id='BLOOM008'").get(),s2=db.prepare("select id from users where student_id='BLOOM002'").get(),ow=db.prepare("select id from users where role='owner'").get();
r=await call('PATCH','/admin/users/'+a2.id+'/status',{status:'suspended'},adm);ok(r.s===403&&db.prepare('select status from users where id=?').get(a2.id).status==='approved','An Admin cannot suspend or reject another Admin');
r=await call('PATCH','/admin/users/'+ow.id+'/status',{status:'suspended'},adm);ok(r.s===403,'An Admin cannot change the Owner');
r=await call('PATCH','/admin/users/'+s2.id+'/status',{status:'suspended'},adm);ok(r.s===200,'An Admin can still manage students (suspend)');
r=await call('PATCH','/admin/users/'+s2.id+'/status',{status:'approved'},adm);ok(r.s===200,'...and re-activate them');
r=await call('PATCH','/admin/users/'+a2.id+'/status',{status:'suspended'},tok);ok(r.s===200,'The Owner can still change an Admin status');
r=await call('PATCH','/admin/users/'+a2.id+'/status',{status:'approved'},tok);ok(r.s===200,'...and restore it');
r=await call('POST','/admin/admins',{student_id:'BLOOM006',name:'X',permissions:{users:true}},adm);ok(r.s===403,'An Admin still cannot make anyone an Admin');
r=await call('DELETE','/admin/admins/'+a2.id,null,adm);ok(r.s===403&&db.prepare('select role from users where id=?').get(a2.id).role==='admin','An Admin cannot remove another Admin'); }
r=await call('POST','/admin/admins',{email:'someone@example.com',name:'Someone'},tok);ok(r.s===400,'Email-based assignment no longer exists');
db.prepare("update users set status='suspended' where student_id='BLOOM005'").run();
r=await call('POST','/admin/admins',{student_id:'BLOOM005',name:'Suspended One'},tok);ok(r.s===409&&db.prepare("select role from users where student_id='BLOOM005'").get().role==='student','A suspended account cannot be made Admin');
const aid=db.prepare("select id from users where student_id='BLOOM004'").get().id;
r=await call('DELETE','/admin/admins/'+aid,null,tok);ok(r.s===200&&db.prepare("select role from users where id=?").get(aid).role==='student','Owner can demote the Admin back to Student');
r=await call('POST','/auth/login',{account_type:'student',student_id:'BLOOM004',password:creds[3].password});ok(r.s===200&&r.j.user.role==='student','Demoted account still signs in as a student; nothing deleted');
}
{ const r=await call('GET','/version');const wv=/WORKER_VERSION = "([^"]+)"/.exec(fs.readFileSync(new URL('../worker/worker.js',import.meta.url),'utf8'))[1];const av=/var APP_VERSION = "([^"]+)"/.exec(fs.readFileSync(new URL('../frontend/index.html',import.meta.url),'utf8'))[1];ok(r.s===200&&r.j.version===wv&&wv===av,'/version is public and the Worker version equals the app version ('+wv+')'); }
console.log(`RESULT ${pass} passed, ${fail} failed`);process.exitCode=fail?1:0;
