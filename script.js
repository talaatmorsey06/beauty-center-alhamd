const mem={};
const DB={
  get(k,d){try{const v=localStorage.getItem('moody_'+k);return v==null?d:JSON.parse(v)}catch(e){return k in mem?mem[k]:d}},
  set(k,v){mem[k]=v;try{localStorage.setItem('moody_'+k,JSON.stringify(v))}catch(e){}}
};
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const safe=v=>{v=String(v||'');return /^[=+\-@\t\r]/.test(v)?"'"+v:v};
const today=()=>new Date().toISOString().slice(0,10);
const nowT=()=>new Date().toTimeString().slice(0,5);
/* ---------- الأمان والمصادقة ---------- */
const enc=new TextEncoder();
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const rnd=()=>hex(crypto.getRandomValues(new Uint8Array(16)));
async function hash(s,salt){
  const k=await crypto.subtle.importKey('raw',enc.encode(s),'PBKDF2',false,['deriveBits']);
  return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:150000},k,256));
}
const strong=p=>p.length>=8&&/[A-Za-z\u0600-\u06FF]/.test(p)&&/\d/.test(p);
const logEv=(u,e)=>{const l=DB.get('log',[]);l.unshift({t:Date.now(),u,e});DB.set('log',l.slice(0,100))};
const IDLE=30*60*1000,MAXF=5,LOCK=5*60*1000;
const lockMin=()=>{const l=DB.get('lock',{n:0,until:0});return l.until>Date.now()?Math.ceil((l.until-Date.now())/60000):0};
const failed=(u,e)=>{const l=DB.get('lock',{n:0,until:0});l.n++;logEv(u||'—',e||'محاولة فاشلة');if(l.n>=MAXF){l.until=Date.now()+LOCK;l.n=0;logEv(u||'—','إيقاف مؤقت للمحاولات')}DB.set('lock',l)};

let mode='login';
function authView(m,note){
  mode=m;const f=$('#af');
  const head={login:'تسجيل الدخول',reg:'إنشاء حساب جديد',reset:'استعادة كلمة المرور'}[m];
  f.innerHTML=`<h2>${head}</h2>`+
   (m==='reg'?'<label>الاسم الكامل<input id="a_n" required maxlength="60"></label><label>نوع الحساب<select id="a_t"><option>موظف</option><option>مستهلك</option></select></label>':'')+
   '<label>اسم المستخدم (حروف إنجليزية وأرقام)<input id="a_u" required maxlength="30" autocomplete="username" dir="ltr"></label>'+
   (m==='reset'?'<label>رمز الاسترجاع<input id="a_r" required maxlength="60"></label>':'')+
   `<label>${m==='reset'?'كلمة المرور الجديدة':'كلمة المرور'}<input id="a_p" type="password" required minlength="${m==='login'?1:8}" maxlength="100" autocomplete="${m==='login'?'current-password':'new-password'}"></label>`+
   (m==='reg'?'<label>رمز استرجاع (4 أحرف على الأقل)<input id="a_r" required minlength="4" maxlength="60"></label><p class="hint">كلمة المرور 8 أحرف على الأقل وتحتوي حروفًا وأرقامًا. الحسابات الجديدة تُفعَّل بعد موافقة المدير.</p>':'')+
   `<div class="msg ${note&&note.ok?'ok':''}" id="am" role="alert">${esc(note?note.t:'')}</div>`+
   `<button class="btn">${head}</button>`+
   (m==='login'?'<div><button type="button" class="link" data-m="reg">إنشاء حساب جديد</button> · <button type="button" class="link" data-m="reset">نسيت كلمة المرور؟</button></div>'
     :'<div><button type="button" class="link" data-m="login">العودة لتسجيل الدخول</button></div>');
  f.querySelectorAll('[data-m]').forEach(b=>b.onclick=()=>authView(b.dataset.m));
}
$('#af').onsubmit=async e=>{
  e.preventDefault();
  if(!(window.crypto&&crypto.subtle))return authView(mode,{t:'الاتصال غير آمن. افتح الموقع عبر https.'});
  const lm=lockMin();
  if(lm&&mode!=='reg')return authView(mode,{t:`تم إيقاف المحاولات مؤقتًا بسبب كثرة الأخطاء. حاول بعد ${lm} دقيقة.`});
  const users=DB.get('users',[]);
  const u=$('#a_u').value.trim().toLowerCase(),p=$('#a_p').value;
  const rc=$('#a_r')?$('#a_r').value.trim().toLowerCase():'';
  if(mode==='reg'){
    if(!/^[a-z0-9_.]{3,30}$/.test(u))return authView('reg',{t:'اسم المستخدم: حروف إنجليزية وأرقام فقط، من 3 إلى 30 حرفًا.'});
    if(!strong(p))return authView('reg',{t:'كلمة المرور 8 أحرف على الأقل وتحتوي حروفًا وأرقامًا.'});
    if(users.some(x=>x.u===u))return authView('reg',{t:'اسم المستخدم مستخدم بالفعل، اختر اسمًا آخر.'});
    const first=!users.length,s1=rnd(),s2=rnd();
    users.push({u,n:$('#a_n').value.trim(),s:s1,h:await hash(p,s1),rs:s2,r:await hash(rc,s2),role:first?'مدير':($('#a_t').value==='مستهلك'?'مستهلك':'موظف'),ok:first});
    DB.set('users',users);logEv(u,'إنشاء حساب');
    return authView('login',{t:first?'تم إنشاء حساب المدير. سجّل الدخول الآن.':'تم إنشاء الحساب. سيتم تفعيله بعد موافقة المدير.',ok:1});
  }
  const x=users.find(y=>y.u===u);
  if(mode==='reset'){
    if(!x||x.r!==await hash(rc,x.rs)){failed(u,'فشل استعادة كلمة المرور');return authView('reset',{t:'اسم المستخدم أو رمز الاسترجاع غير صحيح.'})}
    if(!strong(p))return authView('reset',{t:'كلمة المرور 8 أحرف على الأقل وتحتوي حروفًا وأرقامًا.'});
    x.s=rnd();x.h=await hash(p,x.s);DB.set('users',users);logEv(u,'استعادة كلمة المرور');
    return authView('login',{t:'تم تغيير كلمة المرور. سجّل الدخول بها.',ok:1});
  }
  const hh=await hash(p,x?x.s:'0');
  if(!x||x.h!==hh){failed(u,'فشل تسجيل الدخول');return authView('login',{t:'اسم المستخدم أو كلمة المرور غير صحيحة.'})}
  if(!x.ok)return authView('login',{t:'حسابك بانتظار موافقة المدير.'});
  DB.set('lock',{n:0,until:0});DB.set('sess',{u:x.u,last:Date.now()});logEv(x.u,'تسجيل دخول');enter();
};

/* ---------- الأقسام ---------- */
const ST=['جديد','مؤكد','تم','ملغي'];
const SEC={
 home:{t:'الأساسيات'},
 branches:{t:'قائمة الفروع',f:[['name','اسم الفرع'],['address','العنوان'],['phone','الهاتف','tel'],['manager','مدير الفرع']]},
 stock:{t:'المخازن',f:[['item','الصنف'],['branch','الفرع','branch'],['qty','الكمية','number'],['min','حد إعادة الطلب','number']],low:r=>+r.qty<=+r.min},
 att:{t:'مواعيد الحضور والانصراف',f:[['emp','الموظف'],['branch','الفرع','branch'],['date','التاريخ','date'],['in','الحضور','time'],['out','الانصراف','time']]},
 cams:{t:'كاميرات الفروع',f:[['name','اسم الكاميرا'],['branch','الفرع','branch'],['url','رابط البث','url'],['st','الحالة','select',['تعمل','متوقفة']]]},
 rep:{t:'التقرير اليومي للعمل',f:[['date','التاريخ','date'],['branch','الفرع','branch'],['cust','عدد العملاء','number'],['rev','الإيراد (ج.م)','number'],['note','ملاحظات','area']]},
 book:{t:'الحجوزات',f:[['cust','اسم العميلة'],['phone','الهاتف','tel'],['svc','الخدمة'],['branch','الفرع','branch'],['date','التاريخ','date'],['time','الوقت','time'],['st','الحالة','select',ST]]},
 course:{t:'الكورسات',f:[['name','اسم الكورس'],['trainer','المدربة'],['start','تاريخ البدء','date'],['price','السعر (ج.م)','number'],['seats','عدد المقاعد','number']]},
 comp:{t:'الشكاوى والمقترحات',f:[['kind','النوع','select',['شكوى','مقترح']],['name','الاسم'],['phone','الهاتف','tel'],['text','التفاصيل','area'],['st','الحالة','select',['جديد','قيد المتابعة','تم الحل']]]},
 sec:{t:'الحسابات والأمان'},
 contact:{t:'الاتصال بنا'}
};
let cur='home',sess=null;
const rows=k=>DB.get('d_'+k,[]);
const isMgr=()=>sess&&sess.role==='مدير';
const DEF={'موظف':['home','branches','stock','att','cams','rep','book','course','comp','contact'],'مستهلك':['book','course','comp','contact']};
const perms=()=>DB.get('perms',DEF);
const allowed=k=>k==='sec'||isMgr()||((perms()[sess.role]||[]).includes(k));
const OWN=['book','comp'];
const vis=k=>{const d=rows(k);return sess.role==='مستهلك'&&OWN.includes(k)?d.filter(r=>r.u===sess.u):d};

function enter(){
  const s0=DB.get('sess',null),x=s0&&DB.get('users',[]).find(y=>y.u===s0.u&&y.ok);
  if(!x||Date.now()-(s0.last||0)>IDLE){DB.set('sess',null);sess=null;$('#app').classList.add('hide');$('#auth').classList.remove('hide');return authView('login',s0&&x?{t:'انتهت الجلسة بسبب عدم النشاط. سجّل الدخول من جديد.'}:null);}
  sess={u:x.u,n:x.n,role:x.role,last:Date.now()};
  $('#auth').classList.add('hide');$('#app').classList.remove('hide');
  $('#who').textContent=sess.n+' — '+sess.role;
  const m=$('#menu');m.innerHTML='';
  Object.entries(SEC).forEach(([k,s])=>{if(!allowed(k))return;const b=document.createElement('button');b.textContent=s.t;b.dataset.k=k;b.onclick=()=>{go(k);$('#nav').classList.remove('open')};m.appendChild(b)});
  const o=document.createElement('button');o.textContent='تسجيل الخروج';o.onclick=()=>{logEv(sess.u,'تسجيل خروج');DB.set('sess',null);enter()};m.appendChild(o);
  const h=location.hash.slice(1);go(h in SEC&&allowed(h)?h:Object.keys(SEC).find(allowed)||'home');
}
$('#mb').onclick=()=>$('#nav').classList.toggle('open');
function go(k){
  if(!allowed(k)){$('#ttl').textContent='غير مصرح';$('#view').innerHTML='<div class="card empty">لا تملك صلاحية عرض هذه القائمة. تواصل مع المدير.</div>';return}
  cur=k;try{history.replaceState(null,'','#'+k)}catch(e){}
  $('#ttl').textContent=SEC[k].t;
  document.querySelectorAll('#menu button').forEach(b=>b.toggleAttribute('aria-current',b.dataset.k===k)||0);
  document.querySelectorAll('#menu button').forEach(b=>{if(b.dataset.k===k)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});
  (k==='home'?home:k==='contact'?contact:k==='sec'?security:crud)(k);
}

function inp(f,id){
  const [k,l,t,o]=f;
  if(t==='area')return `<label>${l}<textarea id="${id}" maxlength="2000"></textarea></label>`;
  if(t==='branch'||t==='select'){
    const ops=t==='branch'?rows('branches').map(b=>b.name):o;
    return `<label>${l}<select id="${id}">${t==='branch'&&!ops.length?'<option value="">— أضف فرعًا أولًا —</option>':ops.map(x=>`<option>${esc(x)}</option>`).join('')}</select></label>`;
  }
  const def=t==='date'?today():'';
  return `<label>${l}<input id="${id}" type="${t||'text'}" value="${def}" maxlength="300"></label>`;
}

function crud(k){
  const s=SEC[k],data=vis(k);
  let h=`<div class="card"><form class="form" id="cf">${s.f.map(f=>inp(f,'f_'+f[0])).join('')}<button class="btn">إضافة</button></form></div>`;
  if(k==='att')h+=`<div class="bar"><button class="btn alt" id="cin">تسجيل حضوري الآن</button><button class="btn alt" id="cout">تسجيل انصرافي الآن</button></div>`;
  h+=`<div class="bar"><input id="q" placeholder="بحث في الجدول" aria-label="بحث"><button class="btn alt" id="exp">تصدير CSV</button><button class="btn alt" id="prn">طباعة</button></div><div class="card tw" id="tb"></div>`;
  $('#view').innerHTML=h;
  $('#cf').onsubmit=e=>{e.preventDefault();const r={id:Date.now(),by:sess.n,u:sess.u};s.f.forEach(f=>r[f[0]]=$('#f_'+f[0]).value.trim());
    const ui=$('#f_url');if(ui){ui.setCustomValidity('');if(r.url&&!/^https?:\/\//i.test(r.url)){ui.setCustomValidity('الرابط يجب أن يبدأ بـ http:// أو https://');ui.reportValidity();return}}
    if(!s.f.some(f=>r[f[0]]&&f[2]!=='date'&&f[2]!=='select'&&f[2]!=='branch'))return;
    const d=rows(k);d.unshift(r);DB.set('d_'+k,d);crud(k)};
  if(k==='att'){
    $('#cin').onclick=()=>{const d=rows(k);d.unshift({id:Date.now(),emp:sess.n,branch:'',date:today(),in:nowT(),out:'',by:sess.n,u:sess.u});DB.set('d_'+k,d);crud(k)};
    $('#cout').onclick=()=>{const d=rows(k),r=d.find(x=>x.emp===sess.n&&x.date===today()&&!x.out);if(r){r.out=nowT();DB.set('d_'+k,d);crud(k)}};
  }
  $('#q').oninput=draw;$('#exp').onclick=()=>exportCsv(k);$('#prn').onclick=()=>print();draw();
  function draw(){
    const q=$('#q').value.trim(),list=data.filter(r=>!q||s.f.some(f=>String(r[f[0]]||'').includes(q)));
    $('#tb').innerHTML=list.length?`<table><thead><tr>${s.f.map(f=>`<th>${f[1]}</th>`).join('')}${k==='cams'?'<th>البث</th>':''}<th></th></tr></thead><tbody>${
      list.map(r=>`<tr class="${s.low&&s.low(r)?'low':''}">${s.f.map(f=>`<td>${f[0]==='st'||f[0]==='kind'?`<span class="tag">${esc(r[f[0]])}</span>`:esc(r[f[0]])}</td>`).join('')}${k==='cams'?`<td>${/^https?:\/\//.test(r.url)?`<a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">فتح</a>`:'—'}</td>`:''}<td>${isMgr()?`<button class="btn sm del" data-d="${r.id}">حذف</button>`:''}</td></tr>`).join('')}</tbody></table>`
      :'<div class="empty">لا توجد بيانات بعد. استخدم النموذج أعلاه للإضافة.</div>';
    document.querySelectorAll('[data-d]').forEach(b=>b.onclick=()=>{if(!isMgr())return;if(!b.dataset.c){b.dataset.c=1;b.textContent='تأكيد الحذف؟';return}DB.set('d_'+k,rows(k).filter(r=>String(r.id)!==b.dataset.d));crud(k)});
  }
}
function exportCsv(k){
  const s=SEC[k],c=[s.f.map(f=>f[1]).join(',')].concat(vis(k).map(r=>s.f.map(f=>'"'+safe(r[f[0]]).replace(/"/g,'""')+'"').join(',')));
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\ufeff'+c.join('\n')],{type:'text/csv'}));a.download=k+'.csv';a.click();
}

function empCard(){return `<div class="card"><h3 class="mb8">إضافة موظف</h3><p class="hint">يُنشأ الحساب مفعّلًا مباشرة بدون موافقة. أعطِ الموظف كلمة المرور المؤقتة، ويغيّرها من صفحة الحسابات والأمان.</p><form class="form" id="ef"><label>الاسم الكامل<input id="e_n" required maxlength="60"></label><label>اسم المستخدم<input id="e_u" required maxlength="30" dir="ltr" autocomplete="off"></label><label>كلمة مرور مؤقتة<input id="e_p" type="password" required minlength="8" maxlength="100" autocomplete="new-password"></label><label>رمز استرجاع<input id="e_r" required minlength="4" maxlength="60" autocomplete="off"></label><label>نوع الحساب<select id="e_t"><option>موظف</option><option>مستهلك</option></select></label><button class="btn">إضافة</button></form><div class="msg" id="em" role="alert"></div></div>`}
function accHtml(){return `<div class="card"><h3 class="mb8">الحسابات</h3><div class="tw"><table><thead><tr><th>الاسم</th><th>المستخدم</th><th>الصلاحية</th><th>الحالة</th><th></th></tr></thead><tbody>${DB.get('users',[]).map(u=>`<tr><td>${esc(u.n)}</td><td>${esc(u.u)}</td><td>${u.u===sess.u?esc(u.role):`<select data-rl="${esc(u.u)}">${['مدير','موظف','مستهلك'].map(r=>`<option${r===u.role?' selected':''}>${r}</option>`).join('')}</select>`}</td><td>${u.ok?'مفعّل':'بانتظار الموافقة'}</td><td>${u.u===sess.u?'':`${u.ok?'':`<button class="btn sm" data-ap="${esc(u.u)}">موافقة</button> `}<button class="btn sm del" data-rm="${esc(u.u)}">حذف</button>`}</td></tr>`).join('')}</tbody></table></div></div>`}
function security(){
  let h=`<div class="card"><h3 class="mb12">حسابي</h3><p>${esc(sess.n)} — ${esc(sess.u)} (${esc(sess.role)})</p><form class="form" id="pf"><label>كلمة المرور الحالية<input id="p_o" type="password" required maxlength="100" autocomplete="current-password"></label><label>كلمة المرور الجديدة<input id="p_n" type="password" required minlength="8" maxlength="100" autocomplete="new-password"></label><label>رمز استرجاع جديد (اختياري)<input id="p_r" maxlength="60"></label><button class="btn">تحديث</button></form><div class="msg" id="pm" role="alert"></div></div>`;
  if(isMgr()){
    const lg=DB.get('log',[]).slice(0,50),lm=lockMin();
    h+=permCard()+empCard()+accHtml()+`<div class="card"><h3 class="mb8">سجل الأمان</h3><div class="tw">${lg.length?`<table><thead><tr><th>الوقت</th><th>المستخدم</th><th>الحدث</th></tr></thead><tbody>${lg.map(e=>`<tr><td>${esc(new Date(e.t).toLocaleString('ar-EG'))}</td><td>${esc(e.u)}</td><td>${esc(e.e)}</td></tr>`).join('')}</tbody></table>`:'<div class="empty">لا توجد أحداث بعد.</div>'}</div><div class="bar"><span class="tag">${lm?'المحاولات موقوفة '+lm+' دقيقة':'لا يوجد إيقاف للمحاولات'}</span>${lm?'<button class="btn alt sm" id="ul">رفع الإيقاف</button>':''}</div></div>
    <div class="card"><h3 class="mb8">النسخ الاحتياطي</h3><p class="hint">النسخة تحتوي الحسابات والبيانات، فاحفظها في مكان آمن. الاسترجاع يستبدل البيانات الحالية.</p><div class="bar"><button class="btn alt" id="bk">تنزيل نسخة احتياطية</button><input type="file" id="rs" accept="application/json" aria-label="استرجاع نسخة احتياطية"></div><div class="msg" id="bm" role="alert"></div></div>`;
  }
  $('#view').innerHTML=h;
  $('#pf').onsubmit=async e=>{e.preventDefault();const m=$('#pm');m.className='msg';
    const lm=lockMin();if(lm){m.textContent=`تم إيقاف المحاولات مؤقتًا. حاول بعد ${lm} دقيقة.`;return}
    const us=DB.get('users',[]),me=us.find(u=>u.u===sess.u),np=$('#p_n').value,rc=$('#p_r').value.trim().toLowerCase();
    if(!me||me.h!==await hash($('#p_o').value,me.s)){failed(sess.u,'فشل تغيير كلمة المرور');m.textContent='كلمة المرور الحالية غير صحيحة.';return}
    if(!strong(np)){m.textContent='كلمة المرور الجديدة 8 أحرف على الأقل وتحتوي حروفًا وأرقامًا.';return}
    if(rc&&rc.length<4){m.textContent='رمز الاسترجاع 4 أحرف على الأقل.';return}
    me.s=rnd();me.h=await hash(np,me.s);if(rc){me.rs=rnd();me.r=await hash(rc,me.rs)}
    DB.set('users',us);logEv(sess.u,'تغيير كلمة المرور');$('#pf').reset();m.className='msg ok';m.textContent='تم تحديث بيانات الأمان.'};
  if(!isMgr())return;
  $('#ef').onsubmit=async e=>{e.preventDefault();const m=$('#em');m.className='msg';
    const us=DB.get('users',[]),u=$('#e_u').value.trim().toLowerCase(),p=$('#e_p').value,rc=$('#e_r').value.trim().toLowerCase();
    if(!/^[a-z0-9_.]{3,30}$/.test(u)){m.textContent='اسم المستخدم: حروف إنجليزية وأرقام فقط، من 3 إلى 30 حرفًا.';return}
    if(!strong(p)){m.textContent='كلمة المرور 8 أحرف على الأقل وتحتوي حروفًا وأرقامًا.';return}
    if(us.some(x=>x.u===u)){m.textContent='اسم المستخدم مستخدم بالفعل.';return}
    const s1=rnd(),s2=rnd(),role=$('#e_t').value==='مستهلك'?'مستهلك':'موظف';
    us.push({u,n:$('#e_n').value.trim(),s:s1,h:await hash(p,s1),rs:s2,r:await hash(rc,s2),role,ok:true});
    DB.set('users',us);logEv(sess.u,'إضافة '+role+' '+u);security();
    const n=$('#em');n.className='msg ok';n.textContent='تمت إضافة '+role+' ('+u+') وتفعيل حسابه.'};
  document.querySelectorAll('.pc').forEach(c=>c.onchange=()=>{if(!isMgr())return;const q=DB.get('perms',DEF);const np={'موظف':[...(q['موظف']||[])],'مستهلك':[...(q['مستهلك']||[])]};const a=np[c.dataset.r],i=a.indexOf(c.dataset.k);if(c.checked&&i<0)a.push(c.dataset.k);if(!c.checked&&i>=0)a.splice(i,1);DB.set('perms',np)});
  document.querySelectorAll('[data-rl]').forEach(sl=>sl.onchange=()=>{if(!isMgr())return;const us=DB.get('users',[]),x=us.find(y=>y.u===sl.dataset.rl);if(x&&['مدير','موظف','مستهلك'].includes(sl.value)){x.role=sl.value;DB.set('users',us);logEv(sess.u,'تغيير صلاحية '+x.u+' إلى '+x.role)}});
  document.querySelectorAll('[data-ap]').forEach(b=>b.onclick=()=>{if(!isMgr())return;const us=DB.get('users',[]);us.find(x=>x.u===b.dataset.ap).ok=true;DB.set('users',us);logEv(sess.u,'موافقة على حساب '+b.dataset.ap);security()});
  document.querySelectorAll('[data-rm]').forEach(b=>b.onclick=()=>{if(!isMgr())return;if(!b.dataset.c){b.dataset.c=1;b.textContent='تأكيد الحذف؟';return}DB.set('users',DB.get('users',[]).filter(x=>x.u!==b.dataset.rm));logEv(sess.u,'حذف حساب '+b.dataset.rm);security()});
  const ul=$('#ul');if(ul)ul.onclick=()=>{DB.set('lock',{n:0,until:0});logEv(sess.u,'رفع إيقاف المحاولات');security()};
  $('#bk').onclick=()=>{const o={users:DB.get('users',[]),cfg:DB.get('cfg',{}),perms:perms()};Object.keys(SEC).forEach(k=>{if(SEC[k].f)o['d_'+k]=rows(k)});const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(o)],{type:'application/json'}));a.download='moody-backup-'+today()+'.json';a.click();logEv(sess.u,'تنزيل نسخة احتياطية')};
  $('#rs').onchange=e=>{const f=e.target.files[0];if(!f)return;const bad=()=>{$('#bm').textContent='الملف غير صالح.'};if(f.size>5e6)return bad();const rd=new FileReader();rd.onload=()=>{try{const o=JSON.parse(rd.result);const ok=Object.entries(o).every(([k,v])=>k==='users'?Array.isArray(v):k==='cfg'||k==='perms'?v&&typeof v==='object':k.startsWith('d_')&&SEC[k.slice(2)]&&SEC[k.slice(2)].f&&Array.isArray(v));if(!ok||!Array.isArray(o.users)||!o.users.some(u=>u.role==='مدير'&&u.ok))throw 0;Object.entries(o).forEach(([k,v])=>DB.set(k,v));logEv(sess.u,'استرجاع نسخة احتياطية');enter()}catch(x){bad()}};rd.readAsText(f)};
}
function permCard(){
  const p=perms();
  return `<div class="card"><h3 class="mb8">التحكم في ظهور القوائم</h3><p class="hint">اختر القوائم التي تظهر لكل نوع حساب. المدير يرى كل القوائم دائمًا. المستهلك يرى حجوزاته وشكاواه فقط.</p><div class="tw"><table><thead><tr><th>القائمة</th><th>موظف</th><th>مستهلك</th></tr></thead><tbody>${Object.entries(SEC).filter(([k])=>k!=='sec').map(([k,s])=>`<tr><td>${s.t}</td>${['موظف','مستهلك'].map(r=>`<td><input type="checkbox" class="pc" data-k="${k}" data-r="${r}" aria-label="${s.t} - ${r}"${(p[r]||[]).includes(k)?' checked':''}></td>`).join('')}</tr>`).join('')}</tbody></table></div></div>`;
}
function home(){
  const c=DB.get('cfg',{name:'بيوتي سنتر مودي',phone:'',email:'',addr:'',hours:''});
  const t=today(),rev=rows('rep').filter(r=>r.date===t).reduce((a,r)=>a+(+r.rev||0),0);
  const st=[['الفروع',rows('branches').length],['حجوزات اليوم',rows('book').filter(r=>r.date===t&&r.st!=='ملغي').length],['أصناف تحتاج طلب',rows('stock').filter(SEC.stock.low).length],['شكاوى جديدة',rows('comp').filter(r=>r.kind==='شكوى'&&r.st==='جديد').length],['إيراد اليوم',rev+' ج.م']];
  if(sess.role==='مستهلك')st.length=0;
  $('#view').innerHTML=`<div class="stats">${st.map(x=>`<div class="stat"><b>${esc(x[1])}</b>${x[0]}</div>`).join('')}</div>
  <div class="card"><h3 class="mb12">بيانات المركز الأساسية</h3><form class="form" id="sf">
  <label>اسم المركز<input id="c_name" value="${esc(c.name)}"></label><label>الهاتف<input id="c_phone" type="tel" value="${esc(c.phone)}"></label>
  <label>البريد الإلكتروني<input id="c_email" type="email" value="${esc(c.email)}"></label><label>العنوان<input id="c_addr" value="${esc(c.addr)}"></label>
  <label>مواعيد العمل<input id="c_hours" value="${esc(c.hours)}"></label>${isMgr()?'<button class="btn">حفظ</button>':''}</form></div>
`;
  $('#sf').onsubmit=e=>{e.preventDefault();if(!isMgr())return;DB.set('cfg',{name:$('#c_name').value,phone:$('#c_phone').value,email:$('#c_email').value,addr:$('#c_addr').value,hours:$('#c_hours').value});home()};
  if(!isMgr())document.querySelectorAll('#sf input').forEach(i=>i.disabled=true);

}

function contact(){
  const c=DB.get('cfg',{});
  const line=(l,v)=>v?`<p><b>${l}:</b> ${esc(v)}</p>`:'';
  $('#view').innerHTML=`<div class="card"><h3 class="mb8">${esc(c.name||'بيوتي سنتر مودي')}</h3>${line('الهاتف',c.phone)+line('البريد',c.email)+line('العنوان',c.addr)+line('مواعيد العمل',c.hours)||'<p class="empty">لم تُضف بيانات التواصل بعد. يضيفها المدير من قسم الأساسيات.</p>'}</div>
  <div class="card"><h3 class="mb12">أرسل رسالة</h3><form class="form" id="mf"><label>الاسم<input id="m_n" value="${esc(sess.n)}" required></label><label>الهاتف<input id="m_p" type="tel"></label><label class="full">الرسالة<textarea id="m_t" required></textarea></label><button class="btn">إرسال</button></form><div class="msg ok" id="mm" role="status"></div></div>`;
  $('#mf').onsubmit=e=>{e.preventDefault();const d=rows('comp');d.unshift({id:Date.now(),kind:'مقترح',name:$('#m_n').value,phone:$('#m_p').value,text:'[رسالة تواصل] '+$('#m_t').value,st:'جديد',by:sess.n,u:sess.u});DB.set('d_comp',d);$('#mf').reset();$('#mm').textContent='تم إرسال رسالتك وستظهر في قسم الشكاوى والمقترحات.'};
}

let lastW=0;
['click','keydown','touchstart'].forEach(ev=>addEventListener(ev,()=>{if(!sess)return;const n=Date.now();sess.last=n;if(n-lastW>20000){lastW=n;DB.set('sess',{u:sess.u,last:n})}},{passive:true}));
setInterval(()=>{if(sess&&Date.now()-sess.last>IDLE)enter()},30000);
enter();
