const {chromium}=require('playwright');
const n=process.argv[2],out=process.argv[3]||'/tmp/shots',dark=process.argv[4]=='dark';
(async()=>{const fs=require('fs');fs.mkdirSync(out,{recursive:true});
const srv=require('http').createServer((q,r)=>{let p=require('path').join('/home/user/asliddin',decodeURI(q.url.split('?')[0]));if(p.endsWith('/'))p+='index.html';fs.readFile(p,(e,d)=>{if(e){r.statusCode=404;return r.end()}r.setHeader('Content-Type',p.endsWith('.html')?'text/html; charset=utf-8':p.endsWith('.js')?'text/javascript':p.endsWith('.css')?'text/css':'application/octet-stream');r.end(d)})}).listen(8120+(+n));
const b=await chromium.launch();const c=await b.newContext({viewport:{width:390,height:844},deviceScaleFactor:1,colorScheme:dark?'dark':'light'});const p=await c.newPage();
const errs=[];p.on('pageerror',e=>errs.push(e.message));
await p.goto(`http://localhost:${8120+(+n)}/demo/${n}/`);await p.waitForTimeout(1500);
const pre=dark?'d_':'';
async function s(name){await p.waitForTimeout(900);await p.screenshot({path:`${out}/${pre}${name}.png`,fullPage:false})}
async function sf(name){await p.waitForTimeout(900);await p.screenshot({path:`${out}/${pre}${name}.png`,fullPage:true})}
await sf('1_bosh');
await p.click('nav button[data-v=debts]');await sf('2_qarzlar');
await p.click('nav button[data-v=rep]');await sf('3_monitoring');
await p.click('nav button[data-v=more]');await sf('4_koproq');
await p.click('nav .fab');await s('5_qoshish');await p.keyboard.press('Escape');
await p.click('nav button[data-v=debts]');await p.waitForTimeout(500);
const pb=await p.$('#app [onclick^="payForm"]');if(pb){await pb.click();await s('6_tolov');await p.keyboard.press('Escape')}
const db=await p.$('#app [onclick^="debtForm"], #app [onclick^="dForm"]');if(db){await db.click();await s('7_qarz');await p.keyboard.press('Escape')}
console.log('errors',errs);await b.close();srv.close()})();
