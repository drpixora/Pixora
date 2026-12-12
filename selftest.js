// Run with the server already started:  node selftest.js [baseUrl]
// Uses the console providers, so it reads codes from the server log file given in LOG (default ./selftest.log).
const fs=require('fs');
const BASE=process.argv[2]||'http://localhost:3000',LOG=process.env.LOG||'/tmp/px.log',PASS=process.env.ADMIN_PASSCODE||'test-pass-123';
let jar={},fail=0;
const ok=(c,m)=>{console.log((c?'PASS ':'FAIL ')+m);if(!c)fail++};
async function call(path,method,body,cookies){
  const h={Origin:BASE};if(body)h['Content-Type']='application/json';
  const ck=Object.entries(cookies||{}).map(([k,v])=>k+'='+v).join('; ');if(ck)h.Cookie=ck;
  const r=await fetch(BASE+path,{method:method||'GET',headers:h,body:body?JSON.stringify(body):undefined});
  const sc=r.headers.getSetCookie?r.headers.getSetCookie():[];
  sc.forEach(s=>{const [kv]=s.split(';');const i=kv.indexOf('=');(cookies||{})[kv.slice(0,i)]=kv.slice(i+1)});
  let j={};try{j=await r.json()}catch(e){}
  return{s:r.status,j};
}
const lastCode=()=>{const m=[...fs.readFileSync(LOG,'utf8').matchAll(/code[^0-9]*(\d{6})/gi)];return m.length?m[m.length-1][1]:null};
const wait=ms=>new Promise(r=>setTimeout(r,ms));
(async()=>{
  const me={},id='selftest'+Date.now()%100000+'@example.com';
  let r=await call('/api/otp/send','POST',{id:'nope'});ok(r.s===400,'rejects invalid contact ('+r.s+')');
  r=await call('/api/otp/send','POST',{id});ok(r.s===200&&r.j.ok&&!('code' in r.j),'send ok, code not in response');
  r=await call('/api/otp/send','POST',{id});ok(r.s===429,'resend inside cooldown blocked ('+r.s+')');
  await wait(300);const code=lastCode();ok(!!code,'code printed by server: '+code);
  r=await call('/api/otp/verify','POST',{id,code:code==='000000'?'111111':'000000'},me);ok(r.s>=400,'wrong code rejected ('+r.s+')');
  r=await call('/api/otp/verify','POST',{id,code},me);ok(r.s===200&&r.j.needName&&r.j.ticket,'right code, new user needs name');
  r=await call('/api/register','POST',{ticket:r.j.ticket,name:'Self Test'},me);ok(r.s===200&&r.j.user&&r.j.user.email===id,'registered, cookie set');
  r=await call('/api/me','GET',null,me);ok(r.s===200&&r.j.user.name==='Self Test','/api/me with session');
  r=await call('/api/me','PUT',{name:'Self T',address:{line:'1 Road',city:'Pune',state:'MH',pin:'411001'}},me);ok(r.s===200&&r.j.user.address.city==='Pune','profile saved');
  r=await call('/api/me','GET',null,{});ok(r.s===401||!r.j.user,'no cookie means signed out');
  r=await call('/api/logout','POST',{},me);r=await call('/api/me','GET',null,me);ok(!r.j.user,'logout ends session');
  r=await call('/api/admin/users','GET',null,{});ok(r.s===401,'admin api closed without login');
  const adm={};r=await call('/api/admin/login','POST',{passcode:'wrong'},adm);ok(r.s===401,'wrong staff passcode rejected');
  r=await call('/api/admin/login','POST',{passcode:PASS},adm);ok(r.s===200,'staff login');
  r=await call('/api/admin/users','GET',null,adm);const u=(r.j.users||[]).find(x=>x.email===id);ok(!!u,'staff sees the new customer');
  r=await call('/api/admin/users/'+encodeURIComponent(u.id),'PUT',{name:'Renamed',email:id,phone:'',address:{}},adm);ok(r.s===200&&r.j.user.name==='Renamed','staff edit customer');
  r=await call('/api/admin/users/'+encodeURIComponent(u.id),'DELETE',{},adm);ok(r.s===200,'staff delete customer');
  r=await call('/api/admin/users','GET',null,adm);ok(!(r.j.users||[]).some(x=>x.email===id),'customer gone');
  console.log(fail?fail+' FAILED':'all passed');process.exit(fail?1:0);
})();
