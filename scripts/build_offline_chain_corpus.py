#!/usr/bin/env python3
"""Independent mixed-row archives, signed with ephemeral Ed25519 rollover keys."""
from __future__ import annotations
import copy
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build_budget_window_corpus import b64,canonical,compact,json_file,raw_public,tamper_signature
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'priv/conformance/application-profiles/offline-chain'

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    a,b,wrong=(Ed25519PrivateKey.generate() for _ in range(3))
    def fingerprint(key):return b64(hashlib.sha256(canonical({'crv':'Ed25519','kty':'OKP','x':b64(raw_public(key))})).digest())
    af,bf=fingerprint(a),fingerprint(b)
    keys=[{'key_id':'a','public_key':b64(raw_public(a)),'valid_from':0,'valid_before':1000},{'key_id':'b','public_key':b64(raw_public(b)),'valid_from':0,'valid_before':'unbounded'}]
    def signed_anchor(key,kid,fp,aid,when,sequence,head):
        fields={'anchor_id':aid,'anchored_at':when,'chain_hash':head,'chain_id':'chain','key_fingerprint':fp,'sequence':sequence}
        wire=compact({'alg':'EdDSA','kid':kid,'typ':'ba+chain-anchor'},{**fields,'v':1},key)
        return wire,{**fields,'key_id':kid}
    transition=compact({'alg':'EdDSA','kid':'a','typ':'ba+key-transition'},{'chain_id':'chain','effective_at':150,'from_key_fingerprint':af,'to_key_fingerprint':bf,'to_key_id':'b','transition_id':'rollover','v':1},a)
    expected_transition={'chain_id':'chain','effective_at':150,'current_key_id':'a','current_key_fingerprint':af,'next_key_id':'b','next_key_fingerprint':bf,'transition_id':'rollover'}
    frame=lambda data:len(data).to_bytes(4,'big')+data
    cases=[]
    def build(name,markers,valid=True,mutate=None,wrong_key=False,bad_anchor=False):
        previous=bytes(32);rows=[]
        for sequence,marker in enumerate(markers,1):
            row={'chain_id':'chain','commitment':b64(hashlib.sha256(str(sequence).encode()).digest()),'previous':b64(previous),'sequence':sequence,'v':1}
            if marker is not None:row['offline']=marker
            if name=='extra-row-member' and sequence==1:row['unknown']=None
            raw=canonical(row)
            if name=='noncanonical-row' and sequence==1:raw=b' '+raw
            rows.append(raw);previous=hashlib.sha256(b'BAP1-CHAIN\0'+raw).digest()
        chain={'chain_id':'chain','first_sequence':1,'last_sequence':len(rows),'row_count':len(rows),'previous_hash':b64(bytes(32)),'last_hash':b64(previous)}
        start,se=signed_anchor(a,'a',af,'start',100,0,b64(bytes(32)))
        end,ee=signed_anchor(b,'b',bf,'end',200,len(rows),b64(previous))
        if bad_anchor:end=tamper_signature(end)
        original=list(rows)
        if mutate:rows[0]=mutate(rows[0])
        header=canonical({**chain,'v':1,'transition_count':1})
        chunks=[b'BAP1-ARCHIVE\0EXPORT\0',frame(header),frame(start.encode()),frame(transition.encode()),*[frame(row) for row in rows],frame(end.encode())]
        digest=b64(hashlib.sha256(b''.join(chunks)).digest())
        expected={'chain':chain,'start_anchor':se,'end_anchor':ee,'transitions':[expected_transition],'digest':digest,'object_version':'object'}
        supplied=copy.deepcopy(keys)
        if wrong_key:supplied[0]['public_key']=b64(raw_public(wrong))
        cases.append({'id':name,'input':{'chunks':[b64(c) for c in chunks],'version':'object','keys':supplied,'expected':expected,'rows':[b64(r) for r in rows],'start_anchor':start,'end_anchor':end,'transitions':[transition]},'expected':{'verdict':'valid' if valid else 'invalid','offline_count':sum(m is True for m in markers)}})
    build('unmarked',[None,None]);build('mixed',[True,None]);build('all-marked',[True,True])
    build('false-marker',[False,None],False);build('integer-marker',[1,None],False);build('null-marker',[None,None],False,lambda r:r.replace(b'"previous":',b'"offline":null,"previous":'))
    build('extra-row-member',[True,None],False);build('noncanonical-row',[True,None],False)
    build('marker-removed',[True,None],False,lambda r:r.replace(b',"offline":true',b''))
    build('marker-flipped',[True,None],False,lambda r:r.replace(b'true',b'false'))
    build('wrong-key',[True,None],False,wrong_key=True);build('bad-end-signature',[True,None],False,bad_anchor=True)
    json_file(OUT/'cases.json',cases)
    json_file(OUT/'index.json',{'files':[{'path':'cases.json','sha256':hashlib.sha256((OUT/'cases.json').read_bytes()).hexdigest()}]})
    print('offline-chain cases='+str(len(cases)))
if __name__=='__main__':main()
