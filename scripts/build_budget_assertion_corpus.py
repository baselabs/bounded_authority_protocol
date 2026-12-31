#!/usr/bin/env python3
"""Independent root budget assertions; private signing keys remain ephemeral."""
from __future__ import annotations
import copy,hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build_budget_window_corpus import b64,canonical,compact,compact_from_bytes,json_file,raw_public,tamper_signature
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'priv/conformance/attestation-profiles/budget-assertion'
def main():
    OUT.mkdir(parents=True,exist_ok=True)
    root,holder,leaf,other=(Ed25519PrivateKey.generate() for _ in range(4))
    jwk=lambda key:{'crv':'Ed25519','kty':'OKP','x':b64(raw_public(key))}
    thumb=lambda key:b64(hashlib.sha256(canonical(jwk(key))).digest())
    gh={'alg':'EdDSA','kid':'root','typ':'ba+cap'}
    gp={'v':2,'iss':'issuer','jti':'grant','aud':['A','B'],'iat':100,'nbf':100,'exp':300,'cnf':{'jkt':thumb(holder)},'operations':[{'name':'accept','selectors':[{'kind':'all'}]}]}
    grant=compact(gh,gp,root)
    offline=compact({**gh,'typ':'ba+cap-offline'},{**gp,'ba_offline':{'cnt':3,'cur':'USD','fresh':60,'max':5000,'win':200}},root)
    delegated=compact({'alg':'EdDSA','jwk':jwk(holder),'typ':'ba+cap-delegated'},{**gp,'jti':'child','cnf':{'jkt':thumb(leaf)},'ba_dlg':b64(hashlib.sha256(grant.encode()).digest()),'ba_depth':0},holder)
    h={'alg':'EdDSA','kid':'root','typ':'ba+budget-assertion'}
    p={'v':2,'iss':'issuer','jti':'budget','aud':'A','iat':130,'seq':3,'window_start':120,'window_end':250,'digest':b64(hashlib.sha256(grant.encode()).digest()),'cur':'USD','cap':5000,'spent':200}
    expected={'issuer':'issuer','audience':'A','min_seq':3,'now':150}
    keys=[{'key_id':'root','public_key':b64(raw_public(root)),'valid_from':0,'valid_before':'unbounded'}]
    cases=[]
    def add(name,claims=None,header=None,bound=None,decode=False,verify=False,overrides=None,raw=None,roots=None):
        claims=p if claims is None else claims;header=h if header is None else header;bound=grant if bound is None else bound
        cases.append({'id':name,'compact':raw or compact(header,claims,root),'grant':bound,'decode':decode,'verify':verify,'expected_overrides':overrides or {},'root_keys':keys if roots is None else roots})
    add('valid',decode=True,verify=True)
    add('offline-root',claims={**p,'digest':b64(hashlib.sha256(offline.encode()).digest())},bound=offline,decode=True,verify=True)
    add('delegated-root-refused',claims={**p,'digest':b64(hashlib.sha256(delegated.encode()).digest())},bound=delegated,decode=True)
    for field in p:
        c=copy.deepcopy(p);del c[field];add('missing-'+field,claims=c)
        add('mistyped-'+field,claims={**p,field:None})
    for field in ['nbf','exp','allot','unit','ba_offline']:add('extra-'+field,claims={**p,field:0})
    for field,values in {'cap':[-1,9007199254740992,1.0],'spent':[-1,5001,1.0],'seq':[0,-1,9007199254740992],'window_start':[-1,250],'window_end':[120,130],'iat':[-1,250],'cur':['usd','US','USDD'],'aud':[['A'],[]],'v':[1,3],'digest':[b64(bytes(32)),b64(bytes(31))]}.items():
        for i,v in enumerate(values):add(field+'-edge-'+str(i),claims={**p,field:v})
    add('ceiling-M',claims={**p,'cap':9007199254740991,'spent':9007199254740991},decode=True,verify=True)
    add('zero-totals',claims={**p,'cap':0,'spent':0},decode=True,verify=True)
    for field,value,valid in [('now',120,True),('now',119,False),('now',250,False),('min_seq',3,True),('min_seq',4,False),('audience','B',False),('issuer','other',False)]:add('expected-'+field+'-'+str(value),decode=True,verify=valid,overrides={field:value})
    add('expiry-edge',claims={**p,'window_end':300},decode=True,verify=True)
    add('expiry-over',claims={**p,'window_end':301},decode=True)
    add('unknown-root-kid',header={**h,'kid':'unknown'},decode=True)
    add('wrong-assertion-key-window',decode=True,roots=[{**keys[0],'valid_from':131}])
    untrusted=compact({**gh,'kid':'other'},gp,other)
    add('grant-unpinned',claims={**p,'digest':b64(hashlib.sha256(untrusted.encode()).digest())},bound=untrusted,decode=True)
    bad_grant=tamper_signature(grant)
    add('grant-signature-refused',claims={**p,'digest':b64(hashlib.sha256(bad_grant.encode()).digest())},bound=bad_grant,decode=True)
    add('audience-not-in-grant',claims={**p,'aud':'C'},overrides={'audience':'C'},decode=True)
    add('empty-root-set',decode=True,roots=[])
    add('duplicate-root-set',decode=True,roots=keys+keys)
    add('key-upper-window',decode=True,roots=[{**keys[0],'valid_before':130}])
    add('wrong-grant-digest',claims={**p,'digest':b64(hashlib.sha256(b'other').digest())},decode=True)
    changed_issuer=compact(gh,{**gp,'iss':'other'},root)
    add('wrong-grant-issuer',claims={**p,'digest':b64(hashlib.sha256(changed_issuer.encode()).digest())},bound=changed_issuer,decode=True)
    old_grant=compact(gh,{**gp,'v':1},root)
    add('major-one-refused',claims={**p,'digest':b64(hashlib.sha256(old_grant.encode()).digest())},bound=old_grant,decode=True)
    for typ in ['ba+budget-window','ba+budget-assertion-es256']:add('type-'+typ,header={**h,'typ':typ})
    add('algorithm',header={**h,'alg':'ES256'});add('extra-header',header={**h,'jwk':jwk(holder)})
    add('noncanonical-header',raw=compact_from_bytes(b' '+canonical(h),canonical(p),root))
    add('noncanonical-payload',raw=compact_from_bytes(canonical(h),b' '+canonical(p),root))
    add('duplicate',raw=compact_from_bytes(canonical(h),canonical(p).replace(b'"spent":200',b'"spent":200,"spent":200'),root))
    add('tampered-signature',raw=tamper_signature(cases[0]['compact']),decode=True)
    protected,_,signature=cases[0]['compact'].split('.')
    changed=protected+'.'+b64(canonical({**p,'spent':201}))+'.'+signature
    add('tampered-spent',raw=changed,decode=True)
    profile={'expected':expected,'root_keys':keys,'canonical_header':canonical(h).decode(),'canonical_payload':canonical(p).decode()}
    json_file(OUT/'profile.json',profile);json_file(OUT/'cases.json',cases)
    json_file(OUT/'index.json',{'files':[{'path':f.name,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()} for f in sorted(OUT.glob('*.json')) if f.name!='index.json']})
    print('budget-assertion cases='+str(len(cases)))
if __name__=='__main__':main()
