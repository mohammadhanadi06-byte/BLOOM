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
console.log(`RESULT ${pass} passed, ${fail} failed`);process.exitCode=fail?1:0;
