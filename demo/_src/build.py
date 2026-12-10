import sys,os,re
R=os.path.dirname(os.path.abspath(__file__));ROOT=os.path.join(R,'..','..')
src=open(os.path.join(ROOT,'index.html'),encoding='utf-8').read()
shim=open(os.path.join(R,'demo-shim.js'),encoding='utf-8').read()
NAMES={'1':'Yashil','2':'Tun','3':'Qog‘oz','0':'Hozirgi'}
def theme(n):
    t=open(os.path.join(R,f'theme{n}.css'),encoding='utf-8').read()
    L=t.split('/*L*/')[1].split('/*D*/')[0].strip();D=t.split('/*D*/')[1].split('/*X*/')[0].strip();X=t.split('/*X*/')[1]
    common=open(os.path.join(R,'common.css'),encoding='utf-8').read()
    return (':root[data-demo]{'+L+'}\n:root[data-demo][data-theme="dark"]{'+D+';color-scheme:dark}\n@media(prefers-color-scheme:dark){:root[data-demo]:not([data-theme="light"]){'+D+';color-scheme:dark}}\n'+common+'\n'+X)
def build(n,out):
    h=src
    h=h.replace('<link rel="manifest" href="manifest.webmanifest">','')
    h=h.replace('"img/','"../../img/').replace("'vendor/","'../../vendor/").replace('"vendor/','"../../vendor/')
    h=h.replace('<title>Pulim — shaxsiy hisob</title>',f'<title>Pulim demo {n} — {NAMES[n]}</title>')
    h=h.replace('<head>',f'<head><script>document.documentElement.dataset.demo="{n}"</script><script>{shim}</script>',1)
    css=theme(n) if n!='0' else ''
    if n!='0':
        font=re.search(r'/\*FONT (\S+) \*/',open(os.path.join(R,f'theme{n}.css')).read()).group(1)
        h=h.replace('<style>',f'<link href="{font}" rel="stylesheet"><style>',1)
    bar=''.join(f'<a href="../{k}/"{" class=on" if k==n else ""}>{k}·{NAMES[k]}</a>' for k in '123')
    css+='\n#demobar{position:fixed;z-index:50;left:50%;transform:translateX(-50%);top:calc(env(safe-area-inset-top,0px) + 6px);display:flex;gap:2px;padding:3px;border-radius:99px;background:rgb(0 0 0/.72);backdrop-filter:blur(8px);font:600 11px/1 system-ui,sans-serif}#demobar a{color:#fff;opacity:.7;text-decoration:none;padding:6px 9px;border-radius:99px}#demobar a.on{opacity:1;background:rgb(255 255 255/.22)}#demobar button{all:unset;color:#fff;opacity:.7;padding:6px 9px;cursor:pointer}'
    i=h.index('</style></head>')
    h=h[:i]+'\n/* ==== DEMO DIZAYN ==== */\n'+css+h[i:]
    h=h.replace('<body><div id="app"></div>',f'<body><div id="demobar">{bar}<button onclick="__demoReset()" title="Namuna ma’lumotlarni tiklash">↺</button></div><div id="app"></div>',1)
    pal={'1':"['#0b7a53','#3ee09a','#f5a524','#14b8a6','#e5484d','#84cc16','#0ea5e9','#a16207','#8b5cf6','#f472b6','#64748b','#94a3b8']",
         '2':"['#a8e000','#6366f1','#f97316','#06b6d4','#f43f5e','#eab308','#8b5cf6','#10b981','#ec4899','#0ea5e9','#78716c','#a1a1aa']",
         '3':"['#d9480f','#1d4ed8','#2b8a3e','#c77700','#7c3aed','#be185d','#0f766e','#92400e','#4d7c0f','#475569','#b45309','#a8a29e']"}.get(n)
    if pal: h=h.replace('startApp();setInterval',f'{pal}.forEach((c,i)=>COL[i]=c);startApp();setInterval',1)
    os.makedirs(out,exist_ok=True);open(os.path.join(out,'index.html'),'w',encoding='utf-8').write(h)
for n in sys.argv[1:]:
    build(n,os.path.join(ROOT,'demo',n))
