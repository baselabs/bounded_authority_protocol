#!/usr/bin/env python3
"""Independent canonical offline grant corpus; ephemeral signing keys never leave memory."""
from __future__ import annotations
import copy
import hashlib
import json
from pathlib import Path
from build_budget_window_corpus import b64, canonical, compact, compact_from_bytes, json_file, raw_public, tamper_signature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'priv/conformance/application-profiles/offline-grant'

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    root, holder = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    jwk = {'crv':'Ed25519','kty':'OKP','x':b64(raw_public(holder))}
    header = {'alg':'EdDSA','kid':'root','typ':'ba+cap-offline'}
    payload = {'v':2,'aud':['endpoint'],'cnf':{'jkt':b64(hashlib.sha256(canonical(jwk)).digest())},'iat':100,'nbf':100,'exp':200,'iss':'issuer','jti':'grant','operations':[{'name':'accept','selectors':[{'kind':'all'}]}],'ba_offline':{'cnt':3,'cur':'USD','fresh':60,'max':5000,'win':190}}
    cases = []
    def add(name, p=None, h=None, decode=False, verify=False, raw=None):
        p = payload if p is None else p
        h = header if h is None else h
        cases.append({'id':name,'compact':raw or compact(h,p,root),'decode':decode,'verify':verify})
    add('valid',decode=True,verify=True)
    for field in header:
        h = copy.deepcopy(header);del h[field];add('missing-header-'+field,h=h)
    for field in payload:
        p = copy.deepcopy(payload);del p[field];add('missing-'+field,p=p)
    for field in payload['ba_offline']:
        for mode in ['missing','null','array','boolean','float']:
            p=copy.deepcopy(payload)
            if mode == 'missing':del p['ba_offline'][field]
            else:p['ba_offline'][field]={'null':None,'array':[],'boolean':True,'float':1.5}[mode]
            add(field+'-'+mode,p=p)
    for field,values in {'cnt':[0,-1,9007199254740992],'max':[0,-1,9007199254740992],'fresh':[0,-1,9007199254740992],'cur':['usd','US','USDD','UŚD'],'win':[100,201]}.items():
        for i,value in enumerate(values):
            p=copy.deepcopy(payload);p['ba_offline'][field]=value;add(field+'-edge-'+str(i),p=p)
    p=copy.deepcopy(payload);p['ba_offline']['win']=200;add('expiry-edge',p=p,decode=True,verify=True)
    p=copy.deepcopy(payload);p['ba_offline']['cnt']=649657;p['ba_offline']['max']=9223372036854775807//649657
    add('exposure-edge',p=p,decode=True,verify=True)
    p['ba_offline']['max']+=1;add('exposure-over',p=p)
    for field in ['alg','typ']:
        for value in (['ES256','none'] if field == 'alg' else ['ba+cap','ba+cap-delegated','ba+cap-offline-es256']):
            h={**header,field:value};add(field+'-'+value,h=h)
    for field in ['ba_dlg','unknown']:
        add('extra-'+field,p={**payload,field:None})
    p=copy.deepcopy(payload);p['ba_offline']['unknown']=1;add('extra-limit',p=p)
    add('extra-header',h={**header,'jwk':jwk})
    add('wrong-version',p={**payload,'v':3})
    add('header-not-canonical',raw=compact_from_bytes(b' '+canonical(header),canonical(payload),root))
    add('payload-not-canonical',raw=compact_from_bytes(canonical(header),b' '+canonical(payload),root))
    add('duplicate',raw=compact_from_bytes(canonical(header),canonical(payload).replace(b'"cnt":3',b'"cnt":3,"cnt":3'),root))
    add('bad-signature',raw=tamper_signature(cases[0]['compact']),decode=True)
    ordinary={k:v for k,v in payload.items() if k != 'ba_offline'}
    add('ordinary',p=ordinary,h={**header,'typ':'ba+cap'})
    proof_payload={'ath':b64(hashlib.sha256(cases[0]['compact'].encode()).digest()),'ba_inv':'00112233-4455-4677-8899-aabbccddeeff','ba_op':'accept','ba_req':'','htm':'POST','htu':'https://endpoint.example/accept','iat':150,'jti':'proof','v':2}
    # Independent typed request projection and canonical request framing.
    frame=b'BAP2-REQUEST\0'+canonical(['accept',['object',{}]])
    proof_payload['ba_req']=b64(hashlib.sha256(frame).digest())
    profile={'root_public_key':b64(raw_public(root)),'holder_public_key':b64(raw_public(holder)),'expected':{'issuer':'issuer','audience':'endpoint','evaluation_time':150,'clock_skew':0},'proof':compact({'alg':'EdDSA','typ':'dpop+jwt','jwk':jwk},proof_payload,holder),'canonical_header':canonical(header).decode(),'canonical_payload':canonical(payload).decode()}
    json_file(OUT/'profile.json',profile);json_file(OUT/'cases.json',cases)
    json_file(OUT/'index.json',{'files':[{'path':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(OUT.iterdir()) if p.name!='index.json']})
    print('offline-grant cases='+str(len(cases)))
if __name__=='__main__':main()
