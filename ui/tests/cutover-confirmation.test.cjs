const {test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {mount,tick}=require('./component-helper.cjs');
const messages=require('../public/i18n/en/translation.json');
const config={host:'git.test',setup_mode:'managed',sso_enabled:true,sso_idp_module:'idp1',sso_domain:'a.test',ad_enabled:false,central_auth:'legacy',central_auth_status:{state:'legacy',issues:[]}};
async function ready(mode='legacy') { const h=mount(path.resolve(__dirname,'../src/views/Settings.vue'),messages); await tick(); h.complete(h.requests[0],{...config,central_auth:mode}); await tick(); return h; }
function change(el,value){el.value=value;el.dispatchEvent(new window.Event(el.tagName==='SELECT'?'change':'input',{bubbles:true}));}
async function save(h){h.vm.$el.querySelector('form').dispatchEvent(new window.Event('submit',{bubbles:true,cancelable:true}));await tick();}
function writes(h){return h.requests.filter(t=>t.action==='configure-module');}
async function open(h){change(h.vm.$el.querySelector('select'),'idp_mfa');await tick();await save(h);}
function dialog(h){return h.vm.$el.querySelector('[role="dialog"]');}
const formFields=['centralAuth','host','setupMode','isLetsEncryptEnabled','isHttpToHttpsEnabled','mailerFrom','isSmarthostMailEnabled','isSsoEnabled','ssoIdpModule','ssoDomain','ssoAdminGroup','isSsoAutoRegistrationEnabled','isAdEnabled','adDomain','adUserGroup','adAdminGroup','adUserSearchBase','adNestedGroups'];
for(const field of formFields) test(`cutover acknowledgment invalidated by ${field} edit-and-revert before Vue flush`,async()=>{
 const h=await ready();try{await open(h);change(dialog(h).querySelector('input'),'idp_mfa');await tick();const old=h.vm[field];h.vm[field]=typeof old==='boolean'?!old:String(old)+'-edited';h.vm[field]=old;
 h.vm.confirmCentralCutover();await tick();assert.equal(writes(h).length,0,'stale typed acknowledgment must never authorize a changed form');assert.equal(dialog(h),null);
 await save(h);assert.equal(dialog(h).querySelector('input').value,'');
 }finally{h.vm.$destroy();}
});
for(const action of ['refresh','readback','navigation','destroy']) test(`cutover acknowledgment invalidated on ${action}`,async()=>{
 const h=await ready();try{await open(h);change(dialog(h).querySelector('input'),'idp_mfa');await tick();
 if(action==='refresh')h.vm.getConfiguration();
 if(action==='readback')h.vm.getConfigurationCompleted({}, {output:{...config,central_auth:'idp_mfa'}});
 if(action==='navigation')h.vm.$options.beforeRouteLeave.call(h.vm,{}, {},()=>{});
 if(action==='destroy')h.vm.$destroy();
 assert.equal(h.vm.centralCutoverInput,'','lifecycle must erase the typed acknowledgment before callbacks');assert.equal(h.vm.centralCutoverPending,false);
 h.vm.confirmCentralCutover();await tick();assert.equal(writes(h).length,0);
 }finally{h.vm.$destroy();}
});
test('already configured central mode and legacy updates save normally without migration dialog',async()=>{
 for(const mode of ['legacy','idp_mfa']){const h=await ready(mode);try{h.vm.host='updated.test';await tick();await save(h);assert.equal(writes(h).length,1);assert.equal(dialog(h),null);}finally{h.vm.$destroy();}}
});
test('cutover Save requires separate typed acknowledgment; cancel has zero writes',async()=>{
 const h=await ready();try{
 await open(h);assert.equal(writes(h).length,0,'ordinary Save must not dispatch the cutover task');
 const d=dialog(h);assert.ok(d);assert.match(d.textContent,/password.*web|web.*password/i);assert.match(d.textContent,/Basic/);assert.match(d.textContent,/recovery administrator/);assert.match(d.textContent,/browser sessions/);assert.match(d.textContent,/remember-me/);assert.match(d.textContent,/NS8.*CLI/);
 const confirm=d.querySelectorAll('button')[1];assert.equal(confirm.disabled,true);
 change(d.querySelector('input'),'wrong');await tick();assert.equal(confirm.disabled,true);
 d.querySelector('button').click();await tick();assert.equal(dialog(h),null);assert.equal(writes(h).length,0);
 await save(h);const again=dialog(h);assert.equal(again.querySelector('input').value,'');
 change(again.querySelector('input'),'idp_mfa');await tick();again.querySelectorAll('button')[1].click();await tick();
 assert.equal(writes(h).length,1);assert.equal(writes(h)[0].data.central_auth,'idp_mfa');assert.equal(Object.hasOwn(writes(h)[0].data,'confirm'),false);assert.equal(dialog(h),null);
 }finally{h.vm.$destroy();}
});
