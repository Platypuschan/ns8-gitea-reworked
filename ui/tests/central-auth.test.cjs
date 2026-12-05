const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { mount, tick } = require('./component-helper.cjs');
const messages = require('../public/i18n/en/translation.json');
const target=path.resolve(__dirname,'../src/views/Settings.vue');
const config = (extra={}) => ({host:'git.test',setup_mode:'managed',sso_enabled:true,sso_idp_module:'idp1',sso_domain:'a.test',ad_enabled:false,...extra});
async function ready(extra={}) {
 const h=mount(target,messages); await tick(); h.complete(h.requests[0],config(extra)); await tick(); return h;
}
test('legacy is default, readiness unknown without backend report, exact central_auth save',async()=>{
 const h=await ready();
 assert.equal(h.vm.centralAuth,'legacy');
 assert.match(h.vm.$el.textContent,/Central authentication/);
 assert.match(h.vm.$el.textContent,/Unknown/);
 h.vm.centralAuth='idp_mfa'; await tick(); await h.vm.configureModule(); await tick();
 assert.equal(h.requests.filter(t=>t.action==='configure-module').length,0);
 const modal=h.vm.$el.querySelector('[role="dialog"]');
 const input=modal.querySelector('input'); input.value='idp_mfa'; input.dispatchEvent(new window.Event('input',{bubbles:true})); await tick();
 modal.querySelectorAll('button')[1].click(); await tick();
 assert.equal(h.requests.at(-1).data.central_auth,'idp_mfa');
 assert.match(h.vm.$el.textContent,/out.of.band/i);
 assert.match(h.vm.$el.textContent,/PAT.*SSH/);
 h.vm.$destroy();
});

test('ready only from coherent backend state and pending or changed inputs invalidate readiness',async()=>{
 const h=await ready({central_auth:'idp_mfa',central_auth_status:{state:'ready',issues:[]}});
 assert.equal(h.vm.centralAuthReadiness,'ready');
 h.vm.ssoDomain='other.test'; await tick(); assert.equal(h.vm.centralAuthReadiness,'unknown');
 h.vm.ssoDomain='a.test'; h.vm.loading.configureModule=true; await tick(); assert.equal(h.vm.centralAuthReadiness,'unknown');
 h.vm.loading.configureModule=false; await h.vm.getConfiguration(); await tick();
 h.complete(h.requests.at(-1),config({central_auth:'idp_mfa',central_auth_status:{state:'ready',issues:['unexpected-private-message']}})); await tick();
 assert.equal(h.vm.centralAuthReadiness,'blocked'); assert.doesNotMatch(h.vm.$el.textContent,/unexpected-private-message/);
 h.vm.$destroy();
});
test('AD, manual setup and disabled SSO block central MFA save without rewriting factors',async()=>{
 for (const override of [{ad_enabled:true},{sso_enabled:false},{setup_mode:'manual'}]) {
  const h=await ready(override); h.vm.centralAuth='idp_mfa'; await tick(); const count=h.requests.length; await h.vm.configureModule(); await tick();
  assert.equal(h.requests.length,count); assert.match(h.vm.$el.textContent,/requires managed setup/); h.vm.$destroy();
 }
});
test('blocked backend state is never green and password credentials warn about disabled web access',async()=>{
 const h=await ready({central_auth:'idp_mfa',central_auth_status:{state:'blocked',issues:['idp_mfa_not_ready']}});
 assert.equal(h.vm.centralAuthReadiness,'blocked'); assert.match(h.vm.$el.textContent,/Password web sign-in is disabled/); assert.match(h.vm.$el.textContent,/not operational/);
 h.vm.$destroy();
});
test('late and duplicate task completions cannot reopen readiness or reveal credentials after navigation',async()=>{
 const h=await ready({central_auth:'idp_mfa',central_auth_status:{state:'ready',issues:[]}});
 const load=h.vm.getConfiguration(); await tick(); const task=h.requests.at(-1);
 h.vm.isRecoverySectionOpen=true; const creds=h.vm.getRecoveryCredentials(); await tick(); const secret=h.requests.at(-1);
 [].concat(h.vm.$options.beforeRouteLeave)[0].call(h.vm,{}, {},()=>{});
 h.complete(task,config({central_auth:'idp_mfa',central_auth_status:{state:'ready',issues:[]}}));
 h.complete(secret,{username:'fixture',password:'SECRET_LATE',available:true}); await load; await creds; await tick();
 assert.equal(h.vm.centralAuthStatus,null); assert.equal(h.vm.recoveryPassword,''); assert.doesNotMatch(h.vm.$el.textContent,/SECRET_LATE/); assert.equal(h.vm.settingsTaskListeners.length,0); h.vm.$destroy();
});
test('configuration abort clears readiness and raw validation payloads do not render',async()=>{
 const h=await ready({central_auth:'idp_mfa',central_auth_status:{state:'ready',issues:[]}});
 await h.vm.configureModule(); await tick(); const task=h.requests.at(-1);
 h.core.$root.$emit(`${task.action}-validation-failed-${task.extra.eventId}`,[{parameter:'central_auth',error:'SECRET_TRACE'}]); await tick();
 assert.equal(h.vm.centralAuthReadiness,'unknown'); assert.doesNotMatch(h.vm.$el.textContent,/SECRET_TRACE/);
 h.vm.$destroy();
});
