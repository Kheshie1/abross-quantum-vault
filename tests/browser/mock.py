import json, base64, struct
from playwright.sync_api import sync_playwright
B58='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58(b):
    n=int.from_bytes(b,'big'); s=''
    while n: n,r=divmod(n,58); s=B58[r]+s
    return '1'*(len(b)-len(b.lstrip(b'\0')))+s
PID='3BJALk81QS64d2fokk3FBx4QQ2is6W5xANiyzPYghacm'; PID2='AAgtGYqhccHHz2uBLYogooUtuSwHvbReKJQaM4RfY9YJ'; PROGS=(PID,PID2); SYS='1'*32; RENT=890880
LOADER='BPFLoaderUpgradeab1e11111111111111111111111'
accts={PID:{'owner':LOADER,'lamports':1,'executable':True},PID2:{'owner':LOADER,'lamports':1,'executable':True}}
hist={}; txs={}; sent=[]
def sv(b,i):
    n=0;s=0
    while True:
        x=b[i];i+=1;n|=(x&0x7f)<<s;s+=7
        if not x&0x80: return n,i
def apply(tx, sig):
    ns,i=sv(tx,0); i+=64*ns; msg=tx[i:]; j=3; nk,j=sv(msg,j); keys=[b58(msg[j+32*k:j+32*k+32]) for k in range(nk)]; j+=32*nk+32
    ni,j=sv(msg,j); ixs=[]
    for _ in range(ni):
        pi=msg[j]; p=keys[pi]; j+=1; na,j=sv(msg,j); idx=list(msg[j:j+na]); j+=na; dl,j=sv(msg,j); d=msg[j:j+dl]; j+=dl
        ixs.append({'programIdIndex':pi,'accounts':idx,'data':b58(d)}); a=[keys[k] for k in idx]
        if p==SYS and d[0]==2:
            lam=struct.unpack('<Q',d[4:12])[0]; accts[a[0]]['lamports']-=lam
            accts.setdefault(a[1],{'owner':SYS,'lamports':0,'executable':False})['lamports']+=lam
        elif p in PROGS and d[0]==0:
            assert a[1] not in accts, 'vault already exists'
            accts[a[0]]['lamports']-=RENT; accts[a[1]]={'owner':p,'lamports':RENT,'executable':False}
        elif p in PROGS and d[0]==1:
            assert len(d)==(910 if p==PID2 else 906)
            amt=struct.unpack('<Q',d[897:905])[0]; v=accts.pop(a[0])
            accts.setdefault(a[1],{'owner':SYS,'lamports':0,'executable':False})['lamports']+=amt
            accts[a[2]]['lamports']+=v['lamports']-amt
    txs[sig]={'transaction':{'message':{'accountKeys':keys,'instructions':ixs}},'meta':{'err':None}}
    for k in keys: hist.setdefault(k,[]).insert(0,{'signature':sig,'err':None})
def attacker_reopen(address, owner):   # anyone can re-open a spent vault PDA (root is public)
    accts[address]={'owner':owner,'lamports':RENT,'executable':False}; sig='attack%d'%len(txs)
    txs[sig]={'transaction':{'message':{'accountKeys':['Attacker111111111111111111111111111111111111',address,SYS,owner],'instructions':[{'programIdIndex':3,'accounts':[0,1,2],'data':b58(bytes([0])+bytes(33))}]}},'meta':{'err':None}}
    hist.setdefault(address,[]).insert(0,{'signature':sig,'err':None})
def rpc(route):
    body=json.loads(route.request.post_data); m=body['method']; p=body['params']
    if m=='getAccountInfo': res={'value':accts.get(p[0])}
    elif m=='getBalance': res={'value':accts.get(p[0],{'lamports':0})['lamports']}
    elif m=='getSignaturesForAddress': res=hist.get(p[0],[])[:p[1].get('limit',1000)]
    elif m=='getTransaction': res=txs.get(p[0])
    elif m=='getLatestBlockhash': res={'value':{'blockhash':'11111111111111111111111111111111'}}
    elif m=='getMinimumBalanceForRentExemption': res=RENT
    elif m=='requestAirdrop': accts.setdefault(p[0],{'owner':SYS,'lamports':0,'executable':False})['lamports']+=p[1]; res='air%d'%len(txs); txs[res]={'transaction':{'message':{'accountKeys':[p[0]],'instructions':[]}},'meta':{'err':None}}; hist.setdefault(p[0],[]).insert(0,{'signature':res,'err':None})
    elif m=='sendTransaction': tx=base64.b64decode(p[0]); sent.append(tx); res='sig%d'%len(sent); apply(tx,res)
    elif m=='getSignatureStatuses': res={'value':[{'confirmationStatus':'confirmed','err':None}]}
    route.fulfill(status=200, content_type='application/json', body=json.dumps({'jsonrpc':'2.0','id':body['id'],'result':res}))
HTML=open('index.html').read()
def router(r):
    u=r.request.url
    if 'devnet' in u: return rpc(r)
    if 'coingecko' in u: return r.fulfill(status=200, content_type='application/json', body='{"solana":{"zar":3000}}')
    if u.startswith('https://am.test'): return r.fulfill(status=200, body=HTML, content_type='text/html')
    r.abort()
def page(b):
    ctx=b.new_context(viewport={'width':390,'height':844}); ctx.grant_permissions(['clipboard-read','clipboard-write'],origin='https://am.test')
    pg=ctx.new_page(); errs=[]; pg.on('pageerror',lambda e: errs.append(str(e))); pg.route('**/*',router); pg.goto('https://am.test/'); return pg,errs
logs=lambda pg:[d.text_content()[11:] for d in pg.query_selector_all('#log div')][:4]
def new_wallet(pg):
    pg.click('#newBtn'); w=[s.text_content() for s in pg.query_selector_all('#newList span')]; pg.check('#wroteIt'); pg.click('#useNew'); pg.wait_for_timeout(2000); return w
def airdrop(pg):
    pg.click('#tabRow button[data-id=everyday]'); pg.click('#airdropBtn'); pg.wait_for_timeout(1500); pg.click('#tabRow button[data-id=vault]')
def add(pg,a):
    pg.click('#aAdd'); pg.fill('#addIn',a); pg.click('#addBtn'); pg.wait_for_timeout(2500); pg.click('#aAdd')
def send(pg,a):
    pg.click('#aSend'); pg.fill('#amtIn',a); pg.click('#toSelf'); pg.click('#sendBtn'); pg.wait_for_timeout(3500); pg.click('#aSend')
