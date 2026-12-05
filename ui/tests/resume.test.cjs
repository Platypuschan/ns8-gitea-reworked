const {test}=require('node:test');const assert=require('node:assert/strict');const path=require('node:path');const {mount,tick}=require('./component-helper.cjs');const messages=require('../public/i18n/en/translation.json');
const config={host:'git.test',setup_mode:'managed',sso_enabled:true,sso_idp_module:'idp1',sso_domain:'a.test',ad_enabled:false,central_auth:'idp_mfa',central_auth_status:{state:'ready',issues:[]}};
async function ready(){const h=mount(path.resolve(__dirname,'../src/views/Settings.vue'),messages);await tick();h.complete(h.requests[0],config);await tick();return h;}
test('changing settings rejects in-flight readback instead of restoring old ready realm',async()=>{
 const h=await ready();await h.vm.getConfiguration();await tick();const old=h.requests.at(-1);h.vm.ssoDomain='b.test';await tick();h.complete(old,config);await tick();assert.equal(h.vm.ssoDomain,'b.test');assert.equal(h.vm.centralAuthReadiness,'unknown');h.vm.$destroy();
});
test('reverting edited realm does not resurrect cached ready status',async()=>{
 const h=await ready();h.vm.ssoDomain='b.test';await tick();h.vm.ssoDomain='a.test';await tick();assert.equal(h.vm.centralAuthReadiness,'unknown');h.vm.$destroy();
});
