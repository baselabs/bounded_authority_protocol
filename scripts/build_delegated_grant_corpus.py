#!/usr/bin/env python3
"""Independent real holder chains, attenuation counterexamples and signed withdrawals."""
from pathlib import Path
import copy,hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build_budget_window_corpus import b64,canonical,compact,compact_from_bytes,json_file,raw_public,tamper_signature
OUT=Path(__file__).resolve().parents[1]/'priv/conformance/application-profiles/delegated-grant'
FORMAT='io.bounded-authority/withdrawal-list'
def main():
 OUT.mkdir(parents=True,exist_ok=True)
 root,a,b,c,other=(Ed25519PrivateKey.generate() for _ in range(5))
 jwk=lambda k:{'crv':'Ed25519','kty':'OKP','x':b64(raw_public(k))}
 thumb=lambda k:b64(hashlib.sha256(canonical(jwk(k))).digest())
 digest=lambda s:hashlib.sha256(s.encode()).digest()
 limits={'cnt':3,'cur':'USD','max':5000,'win':240,'fresh':60}
 op={'name':'accept','selectors':[{'kind':'all'},{'kind':'gte','path':['amount'],'value':0}]}
 gp={'v':2,'iss':'issuer','jti':'root-grant','aud':['A','B'],'iat':100,'nbf':100,'exp':300,'cnf':{'jkt':thumb(a)},'operations':[op]}
 def rootgrant(offline=False,claims=None):return compact({'alg':'EdDSA','kid':'root','typ':'ba+cap-offline' if offline else 'ba+cap'},claims or {**gp,**({'ba_offline':limits} if offline else {})},root)
 def link(parent,holder,next_holder,depth,changes=None,offline=None,header=None,signer=None):
  p={**gp,'jti':'child-'+str(depth),'iat':110,'nbf':110,'exp':280,'aud':['A'],'cnf':{'jkt':thumb(next_holder)},'ba_dlg':b64(digest(parent)),'ba_depth':depth}
  if offline is not None:p['ba_offline']=offline
  p.update(changes or {})
  return compact(header or {'alg':'EdDSA','jwk':jwk(holder),'typ':'ba+cap-delegated'},p,signer or holder),p
 def withdrawal(grants,withdrawn=None,age=60,content=None,claims=None):
  raw=digest(grants[0])+b''.join(sorted(withdrawn or [])) if content is None else content
  p={'v':1,'iss':'issuer','jti':'withdrawal','aud':'A','sub':b64(digest(grants[0])),'profile':FORMAT,'profile_digest':b64(hashlib.sha256(FORMAT.encode()).digest()),'content_digest':b64(hashlib.sha256(b'BAP1-CONTENT\x00'+raw).digest()),'gen':1,'prev':b64(bytes(32)),'iat':200-age,'nbf':200-age,'exp':300}
  p.update(claims or {})
  return compact({'alg':'EdDSA','kid':'root','typ':'ba+content-assertion'},p,root),raw
 cases=[]
 def add(name,grants,valid=False,withdrawn=None,age=60,content=None,evidence=None,overrides=None,claims=None):
  assertion,raw=withdrawal(grants,withdrawn,age,content,claims)
  if evidence=='missing-assertion':assertion=''
  if evidence=='missing-content':raw=b''
  leaf=grants[-1]
  proof=compact({'alg':'EdDSA','jwk':jwk(c if len(grants)==3 else b),'typ':'dpop+jwt'},{'v':2,'jti':'proof','iat':200,'htm':'POST','htu':'https://endpoint.example/accept','ba_inv':'123e4567-e89b-42d3-a456-426614174000','ba_op':'accept','ath':b64(digest(leaf)),'ba_req':b64(hashlib.sha256(b'BAP2-REQUEST\x00'+canonical(['accept',['object',{'amount':['integer',10]}]])).digest())},c if len(grants)==3 else b)
  cases.append({'id':name,'grants':grants,'withdrawal_assertion':assertion,'withdrawal_content':b64(raw),'verify':valid,'expected_overrides':overrides or {},'proof':proof})
 online=rootgrant();off=rootgrant(True)
 leaf,p=link(online,a,b,0)
 add('online-depth-one',[online,leaf],True)
 offleaf,_=link(off,a,b,0,offline=limits);add('offline-depth-one',[off,offleaf],True)
 middle,_=link(off,a,b,1,offline=limits);last,_=link(middle,b,c,0,offline=limits);add('depth-two',[off,middle,last],True)
 for name,change in {
 'extra-operation':{'operations':[op,{'name':'other','selectors':[{'kind':'all'}]}]},
 'dropped-selector':{'operations':[{'name':'accept','selectors':[{'kind':'all'}]}]},
 'longer-exp':{'exp':301},'earlier-nbf':{'iat':99,'nbf':99},'extra-audience':{'aud':['A','C']},'deeper':{'ba_depth':2},'wrong-parent':{'ba_dlg':b64(digest('other'))},'missing-audience':{'aud':['B']},'added-offline':{'ba_offline':limits},'wrong-version':{'v':1},'unknown':{'extra':1},'negative-depth':{'ba_depth':-1},'depth-over':{'ba_depth':17}}.items():
  altered,_=link(online,a,b,0,change);add(name,[online,altered])
 for field,value in [('cnt',4),('max',5001),('win',241),('fresh',61),('cur','EUR')]:
  altered,_=link(off,a,b,0,offline={**limits,field:value});add('offline-'+field,[off,altered])
 for name,selectors in [('reordered',list(reversed(op['selectors']))),('duplicated',op['selectors']+op['selectors']),('narrowing',op['selectors']+[{'kind':'lte','path':['amount'],'value':100}])]:
  altered,_=link(online,a,b,0,{'operations':[{'name':'accept','selectors':selectors}]});add(name,[online,altered],True)
 root_held=rootgrant(claims={**gp,'cnf':{'jkt':thumb(root)}});rootlink,_=link(root_held,root,b,0);add('root-holder-refused',[root_held,rootlink])
 wrongholder,_=link(online,other,b,0);add('wrong-parent-holder',[online,wrongholder])
 add('tampered-link',[online,tamper_signature(leaf)])
 badroot=tamper_signature(online);badrootleaf,_=link(badroot,a,b,0);add('tampered-root',[badroot,badrootleaf])
 add('root-as-link',[online,online]);add('link-as-root',[leaf,leaf]);add('wrong-order',[leaf,online]);add('no-link',[online]);add('over-max-depth',[off,middle,last],overrides={'max_depth':1})
 for i in range(3):add('withdrawn-'+str(i),[off,middle,last],withdrawn=[digest([off,middle,last][i])])
 add('freshness-edge',[off,offleaf],True);add('stale-by-one',[off,offleaf],age=61)
 add('online-max-age-edge',[online,leaf],True,age=120);add('online-stale-by-one',[online,leaf],age=121)
 for evidence in ['missing-assertion','missing-content']:add(evidence,[online,leaf],evidence=evidence)
 d1,d2=sorted([digest('one'),digest('two')])
 for name,raw in [('wrong-root',digest('other')),('unsorted',digest(online)+d2+d1),('duplicate',digest(online)+d1+d1),('partial',digest(online)+b'x')]:add('withdrawal-'+name,[online,leaf],content=raw)
 for field,value in [('aud','B'),('sub',b64(digest('other'))),('profile','other'),('profile_digest',b64(digest('other'))),('content_digest',b64(digest('other')))]:add('assertion-'+field,[online,leaf],claims={field:value})
 # Closed parser cases independently re-signed.
 decode_cases=[{'id':'valid','compact':leaf,'decode':True}]
 lh={'alg':'EdDSA','jwk':jwk(a),'typ':'ba+cap-delegated'}
 def dec(name,claims=None,header=None,raw=None,valid=False):decode_cases.append({'id':name,'compact':raw or compact(header or lh,p if claims is None else claims,a),'decode':valid})
 for field in p:
  v=dict(p);del v[field];dec('missing-'+field,v)
  dec('mistyped-'+field,{**p,field:None})
 dec('noncanonical-header',raw=compact_from_bytes(b' '+canonical(lh),canonical(p),a))
 dec('noncanonical-payload',raw=compact_from_bytes(canonical(lh),b' '+canonical(p),a))
 dec('duplicate',raw=compact_from_bytes(canonical(lh),canonical(p).replace(b'"ba_depth":0',b'"ba_depth":0,"ba_depth":0'),a))
 dec('es256-reserved',header={**lh,'typ':'ba+cap-delegated-es256'})
 dec('extra-header',header={**lh,'kid':'root'})
 dec('zero-parent',{**p,'ba_dlg':b64(bytes(32))})
 for n in [0,16]:dec('depth-'+str(n),{**p,'ba_depth':n},valid=True)
 # Root-signed budget evidence per parent/child link.
 budget_header={'alg':'EdDSA','kid':'root','typ':'ba+budget-assertion'}
 def budget(wire,changes=None):
  claims={'v':2,'iss':'issuer','jti':'budget','aud':'A','iat':150,'seq':3,'window_start':150,'window_end':250,'digest':b64(digest(wire)),'cur':'USD','cap':5000,'spent':200}
  claims.update(changes or {})
  return compact(budget_header,claims,root)
 budget_cases=[]
 for name,changes,overrides,valid in [('equal',{}, {},True),('window-start',{'window_start':149},{},False),('window-end',{'window_end':251},{},False),('cap',{'cap':5001},{},False),('currency',{'cur':'EUR'},{},False),('audience',{'aud':'B'},{},False),('sequence',{'seq':2},{},False),('floor',{}, {'child_min_seq':2},False)]:
  budget_cases.append({'id':name,'parent_assertion':budget(online),'parent_grant':online,'child_assertion':budget(leaf,changes),'child_grant':leaf,'expected_overrides':overrides,'verify':valid})
 json_file(OUT/'budget-links.json',budget_cases)
 profile={'root_public_key':b64(raw_public(root)),'expected':{'issuer':'issuer','audience':'A','max_depth':2,'max_withdrawal_age':120,'evaluation_time':200,'clock_skew':0}}
 json_file(OUT/'profile.json',profile);json_file(OUT/'cases.json',cases);json_file(OUT/'decode.json',decode_cases)
 json_file(OUT/'index.json',{'files':[{'path':f.name,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()} for f in sorted(OUT.glob('*.json')) if f.name!='index.json']})
 print('delegated-grant chains='+str(len(cases))+' decode='+str(len(decode_cases)))
if __name__=='__main__':main()
