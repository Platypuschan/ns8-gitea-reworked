// Isolated component fixture: real Vue 2 runtime/template; simulated NS8 transport.
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: 'http://localhost/' });
global.window = dom.window;
global.document = dom.window.document;
global.navigator = dom.window.navigator;
const Vue = require('vue/dist/vue.common.js');
Vue.config.productionTip = false;
Vue.config.devtools = false;
Vue.config.silent = true;
const Vuex = require('vuex');
Vue.use(Vuex);
let bridge = {};
const services = {
  TaskService: { methods: { createModuleTaskForApp(instance, task) { return bridge.send(task); }, createClusterTaskForApp(task) { return bridge.send(task); } } },
  UtilService: { methods: { getUuid() { return String(++bridge.sequence); }, focusElement() {}, clearErrors() {} } },
  QueryParamService: {}, IconService: {}, PageTitleService: {},
};
function load(file) {
  const source = fs.readFileSync(file, 'utf8');
  const script = file.endsWith('.vue') ? source.match(/<script>([\s\S]*?)<\/script>/)[1] : source;
  const code = script.replace(/import\s+\{([\s\S]*?)\}\s+from\s+["']([^"']+)["'];/g, 'const {$1} = require("$2");')
    .replace(/import\s+(\w+)\s+from\s+["']([^"']+)["'];/g, 'const $1 = require("$2");')
    .replace('export default', 'module.exports =');
  const module = { exports: {} };
  const localRequire = (name) => {
    const value = name === '@nethserver/ns8-ui-lib' ? services : name.startsWith('.') ? load(path.resolve(path.dirname(file), name)) : require(name);
    return value.default || value;
  };
  new Function('require', 'module', code)(localRequire, module);
  if (file.endsWith('.vue')) module.exports.template = source.slice(source.indexOf('<template>') + 10, source.lastIndexOf('</template>', source.indexOf('<script>')));
  return module.exports;
}
const passthrough = { functional: true, render(h, c) { return h('div', c.data, c.children); } };
for (const name of ['cv-grid','cv-row','cv-column','cv-tile','cv-radio-group','cv-accordion','cv-accordion-item']) Vue.component(name, passthrough);
Vue.component('cv-form', { functional: true, render(h,c) { return h('form', c.data, c.children); } });
Vue.component('NsButton', { functional: true, props: ['disabled','type'], render(h,c) { return h('button', { ...c.data, attrs: { ...c.data.attrs, disabled:c.props.disabled, type:c.props.type || 'submit' } },c.children); } });
Vue.component('NsInlineNotification', { props:['title','description'], template:'<div role="alert">{{title}} {{description}}</div>' });
Vue.component('cv-select', { props:['value','label','disabled'], template:'<label>{{label}}<select :disabled="disabled" :value="value" @change="$emit(\'input\',$event.target.value)"><slot /></select></label>' });
Vue.component('cv-select-option', { props:['value'], template:'<option :value="value"><slot /></option>' });
Vue.component('cv-text-input', { props:['value','label','disabled'], template:'<label>{{label}}<input :value="value" :disabled="disabled" @input="$emit(\'input\',$event.target.value)" /></label>' });
Vue.component('cv-toggle', { props:['value','label','disabled'], template:'<label>{{label}}<input type="checkbox" :disabled="disabled" /></label>' });
// Modal transport/render seam; Settings template and input events remain real Vue/DOM.
Vue.component('NsModal', { props:['visible','primaryButtonDisabled'], template:`<section v-if="visible" role="dialog"><h2><slot name="title" /></h2><slot name="content" /><button type="button" @click="$emit('secondary-click')"><slot name="secondary-button" /></button><button type="button" :disabled="primaryButtonDisabled" @click="$emit('primary-click')"><slot name="primary-button" /></button></section>` });
function mount(file, messages = {}) {
  bridge = { sequence: 0, requests: [], send(task) { this.requests.push(task); return Promise.resolve(); } };
  const core = { $root: new Vue() };
  const store = new Vuex.Store({state:{instanceName:'fixture1',core,appName:'Fixture'}});
  Vue.prototype.$t = (key) => String(key || '').split('.').reduce((o,k) => o && o[k],messages) || key;
  const vm = new (Vue.extend(load(file)))({store});
  vm.$mount(); document.body.appendChild(vm.$el);
  return { vm, requests:bridge.requests, core, complete(task, output) { core.$root.$emit(`${task.action}-completed-${task.extra.eventId}`, {}, {output}); }, fail(task) { core.$root.$emit(`${task.action}-aborted-${task.extra.eventId}`, {}, {}); } };
}
const tick = async () => { await Promise.resolve(); await Vue.nextTick(); await Promise.resolve(); await Vue.nextTick(); };
module.exports = { mount, tick, Vue, load };
