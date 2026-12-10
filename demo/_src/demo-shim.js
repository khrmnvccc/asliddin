/* PULIM DEMO: haqiqiy serverga hech narsa yozilmaydi. Ma'lumotlar namuna, brauzerda alohida saqlanadi. */
(function(){
var P='pulim_demo_'+(document.documentElement.dataset.demo||'x')+'_';
function shim(real){return{getItem:function(k){return real.getItem(P+k)},setItem:function(k,v){real.setItem(P+k,String(v))},removeItem:function(k){real.removeItem(P+k)},clear:function(){},key:function(){return null},get length(){return 0}}}
try{var L=shim(window.localStorage),Ss=shim(window.sessionStorage);Object.defineProperty(window,'localStorage',{value:L,configurable:true});Object.defineProperty(window,'sessionStorage',{value:Ss,configurable:true})}catch(e){}
function d(off){var t=new Date();t.setDate(t.getDate()-off);return t.getFullYear()+'-'+String(t.getMonth()+1).padStart(2,'0')+'-'+String(t.getDate()).padStart(2,'0')}
function sample(){var tx=[],i=0;function T(type,amt,cat,note,method,off){tx.push({id:'t'+(++i),type:type,amt:amt,usd:0,rate:1,date:d(off),cat:cat,note:note,method:method})}
T('in',8500000,'Ish haqi','Oylik maosh','Karta',1);T('in',1200000,'Xizmat','Sayt dizayni','Naqd',3);T('out',85000,'🍔 Ovqat','Tushlik','Karta',0);T('out',32000,'🚕 Taksi','Yandex Go','Karta',0);T('out',420000,'🛒 Tovar','Korzinka','Karta',1);T('out',150000,'📱 Telefon/internet','Uzmobile','Karta',2);T('out',650000,'🧾 Kommunal','Gaz va svet','Bank',4);T('out',1800000,'🏠 Uy','Ijara','Naqd',5);T('out',230000,'🚗 Mashina','Benzin','Naqd',6);T('out',120000,'🍔 Ovqat','Oila bilan kechki ovqat','Naqd',7);T('in',650000,'Qarz qaytishi','Sardor qaytardi','Naqd',8);T('out',300000,'👨‍👩‍👦 Oila','Bolalarga kiyim','Karta',9);
T('in',8500000,'Ish haqi','Oylik maosh','Karta',31);T('in',900000,'Savdo','Eski telefon','Naqd',36);T('out',1800000,'🏠 Uy','Ijara','Naqd',35);T('out',980000,'🛒 Tovar','Bozor','Naqd',33);T('out',540000,'🧾 Kommunal','Kommunal','Bank',38);T('out',260000,'🚗 Mashina','Benzin','Naqd',40);T('out',410000,'🍔 Ovqat','Restoran','Karta',42);T('out',1500000,'💳 Kredit','Kredit to‘lovi','Bank',44);
T('in',8000000,'Ish haqi','Oylik maosh','Karta',62);T('out',1800000,'🏠 Uy','Ijara','Naqd',65);T('out',720000,'🛒 Tovar','Bozor','Naqd',66);T('out',350000,'🚕 Taksi','Taksi','Karta',70);
return{tx:tx,debts:[{id:'d1',kind:'g',name:'Sardor',amt:2000000,date:d(20),due:d(-10),note:'Telefon uchun',pays:[{id:'p1',a:650000,d:d(8)}]},{id:'d2',kind:'g',name:'Aziz aka',amt:500000,date:d(12),due:d(-3),note:'',pays:[]},{id:'d3',kind:'t',name:'Dilnoza opa',amt:3000000,date:d(40),due:d(-25),note:'Mashina ta’miri',pays:[{id:'p2',a:1000000,d:d(15)}]},{id:'d4',kind:'t',name:'Bank krediti',amt:12000000,date:d(90),due:d(-200),note:'',pays:[{id:'p3',a:4500000,d:d(30)}]},{id:'d5',kind:'g',name:'Jasur',amt:300000,date:d(50),due:'',note:'',pays:[{id:'p4',a:300000,d:d(25)}]}],
cats:[],rate:12850,rateUpdated:d(0),init:2500000,name:'Jasur',theme:'',tourSeen:99,budgets:{'🍔 Ovqat':1000000,'🛒 Tovar':1500000,'🚕 Taksi':300000},goals:[{id:'g1',name:'Yangi telefon',target:9000000,saved:3600000,log:[],ic:'smartphone',due:''},{id:'g2',name:'Ta’til',target:15000000,saved:2100000,log:[],ic:'plane',due:''}],rec:[{id:'r1',name:'Ijara',amt:1800000,day:5,cat:'🏠 Uy',method:'Naqd'},{id:'r2',name:'Internet',amt:150000,day:12,cat:'📱 Telefon/internet',method:'Karta'}]}}
var KEY='state';function getS(){try{var s=JSON.parse(window.localStorage.getItem(KEY)||'null');if(s&&s.tx)return s}catch(e){}return sample()}
window.__demoReset=function(){window.localStorage.removeItem(KEY);window.localStorage.removeItem('pulim_cache');location.reload()};
if(!window.localStorage.getItem('moliya_session'))window.localStorage.setItem('moliya_session',JSON.stringify({access_token:'demo',refresh_token:'demo',username:'jasur',remember:true}));
var rf=window.fetch.bind(window);
function J(o,st){return Promise.resolve(new Response(JSON.stringify(o),{status:st||200,headers:{'Content-Type':'application/json'}}))}
window.fetch=function(u,o){u=String(u&&u.url||u);if(u.indexOf('supabase.co')<0)return rf(u,o);var b={};try{b=JSON.parse(o&&o.body||'{}')}catch(e){}var a=b.action;
if(u.indexOf('/auth/')>=0)return J({access_token:'demo',refresh_token:'demo'});
if(a=='load')return J({ok:true,state:getS(),serverTime:Date.now(),telegramLinked:true,isAdmin:false,tour:null});
if(a=='save'){try{window.localStorage.setItem(KEY,JSON.stringify(b.state))}catch(e){}return J({ok:true})}
if(a=='referral_click')return J({ok:false});
return J({ok:false,error:'Demo rejimida bu amal ishlamaydi'})};
})();
