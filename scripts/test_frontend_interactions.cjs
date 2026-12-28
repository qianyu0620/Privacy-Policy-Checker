// Reproducible static interaction checks for privacy-compliance frontend.
const fs = require('fs');
const s = fs.readFileSync('webui/static/app.js','utf8');
const checks = [
  ['per-field paste binding', /ta1\.onpaste[\s\S]*processImages/.test(s) && /ta2\.onpaste[\s\S]*adviceImages/.test(s)],
  ['sequential uploads', /for \(const file of Array\.from\(files/.test(s)],
  ['large image compression', /prepareScreenshot[\s\S]*canvas\.toDataURL/.test(s)],
  ['text paste preserved', /保留浏览器原生文本粘贴/.test(s)],
  ['review payload only text rows', /reviewOnly: true, platform:[\s\S]*rows/.test(s)],
  ['review invalidates on edit', /function invalidateReview/.test(s) && /invalidateReview\(\)/.test(s)],
  ['zero advice message', /没有需要补全的建议/.test(s)],
  ['cross-generation guard', /generation !== viewGeneration/.test(s)],
];
for (const [name, ok] of checks) { if (!ok) throw new Error('FAIL: '+name); console.log('ok:', name); }
// Execute the production handlers against a small DOM + API double (no dependencies).
const vm = require('node:vm'), assert = require('node:assert/strict');
const ids = new Map();
function element() { return { value: '', textContent: '', style:{}, children:[], classList:{add(){},remove(){}}, setAttribute(){}, addEventListener(){}, appendChild(n){this.children.push(n)}, replaceChildren(){this.children=[]} }; }
const document = { addEventListener(){}, createElement:element, getElementById(id){if(!ids.has(id)) ids.set(id,element()); return ids.get(id)} };
const window = {addEventListener(){}}; window.parent=window;
let reply, bodies=[];
const ctx = {document, window, setTimeout(){}, clearTimeout(){}, fetch:async (u,q)=>{if(String(u).endsWith('/export')) bodies.push(JSON.parse(q.body)); return {json:async()=>await reply}}};
vm.runInNewContext(s.replace('document.addEventListener("DOMContentLoaded", boot);','globalThis.api={state,doExport,setOverride,pasteScreenshots};'),ctx);
(async()=>{
 const {state,doExport,setOverride,pasteScreenshots}=ctx.api, $=id=>document.getElementById(id);
 $('platform').value='weixin'; $('standard').value='strict';
 state.result={platform:'weixin',standard:'strict',rows:[{no:'1',conclusion:'不符合',process:'检查',processImages:['data:image/png;base64,YQ==']}]};
 pasteScreenshots({clipboardData:{items:[{kind:'string',type:'text/plain'}]},preventDefault(){assert.fail('intercepted text paste')}},'1','processImages');
 reply={ok:true,generatedAdvice:{1:'请补充联系方式'},nonconformCount:1};
 await doExport(false); assert.equal(state.review,true);assert.equal(state.overrides['1'].advice,'请补充联系方式');assert.deepEqual(Object.keys(bodies[0].rows[0]).sort(),['advice','conclusion','no','process']);assert.equal($('reviewAdvice').children[0].textContent,'1：请补充联系方式');
 reply={ok:true,docx:{name:'a.docx',path:'x',size:1}};await doExport(true);assert.equal(state.exported.ok,true);assert.equal(bodies[1].rows[0].processImages.length,1);
 setOverride('1',{process:'改过'},true);assert.equal(state.review,null);assert.equal(state.exported,null);await doExport(true);assert.equal(bodies.length,2);
 let release;reply=new Promise(r=>release=r);const pending=doExport(false);setOverride('1',{advice:'人工'},true);release({ok:true,generatedAdvice:{1:'过期'},nonconformCount:1});await pending;assert.equal(state.overrides['1'].advice,'人工');assert.equal(state.review,null);
 reply={ok:true,generatedAdvice:{},nonconformCount:1};await doExport(false);assert.match($('exportStatus').textContent,/没有需要补全/);
 console.log('ok: executed paste, review payload, generated advice, confirmation, invalidation and stale-response handlers');
})().catch(e=>{console.error(e);process.exitCode=1});
