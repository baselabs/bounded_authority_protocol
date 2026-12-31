#!/usr/bin/env python3
"""Compact public recipes for real maximum-row archives; all signing keys are ephemeral."""
import argparse,hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build_budget_window_corpus import b64,canonical,compact,json_file,raw_public
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'sdks/rust/wasm/host/tests/data/maximum-archive.json'
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--slot',type=int,default=16777216);args=parser.parse_args()
 signer=Ed25519PrivateKey.generate();public=raw_public(signer);fp=b64(hashlib.sha256(canonical({'crv':'Ed25519','kty':'OKP','x':b64(public)})).digest())
 def build(name,chain):
  previous=bytes(32);rows=[]
  for n in range(1,65537):
   raw=canonical({'v':1,'chain_id':chain,'commitment':b64(hashlib.sha256(str(n).encode()).digest()),'previous':b64(previous),'sequence':n,'offline':True})
   rows.append(raw);previous=hashlib.sha256(b'BAP1-CHAIN\0'+raw).digest()
  context={'chain_id':chain,'first_sequence':1,'last_sequence':65536,'row_count':65536,'previous_hash':b64(bytes(32)),'last_hash':b64(previous)}
  anchors=[];expected=[]
  for id,time,sequence,digest in [('start',100,0,bytes(32)),('end',200,65536,previous)]:
   claims={'anchor_id':id,'anchored_at':time,'sequence':sequence,'chain_hash':b64(digest),'chain_id':chain,'key_fingerprint':fp,'v':1}
   anchors.append(compact({'alg':'EdDSA','kid':'root','typ':'ba+chain-anchor'},claims,signer));expected.append({k:v for k,v in claims.items() if k!='v'}|{'key_id':'root'})
  header={**context,'v':1,'transition_count':0};frame=lambda x:len(x).to_bytes(4,'big')+x
  raw=b'BAP1-ARCHIVE\0EXPORT\0'+frame(canonical(header))+frame(anchors[0].encode())+b''.join(frame(r) for r in rows)+frame(anchors[1].encode())
  e={'chain':context,'digest':b64(hashlib.sha256(raw).digest()),'start_anchor':expected[0],'end_anchor':expected[1],'transitions':[],'object_version':'object'}
  return {'id':name,'chain_id':chain,'row_count':65536,'offline_count':65536,'header':header,'start_anchor':anchors[0],'end_anchor':anchors[1],'keys':[{'key_id':'root','public_key':b64(public),'valid_from':0,'valid_before':'unbounded'}],'expected':e,'archive_bytes':len(raw),'row_recipe':'JCS true-marked rows; commitment=SHA256(ASCII decimal sequence), previous=BAP1-CHAIN hash of prior exact row'}
 minimal=build('maximum-minimal-rows','a');extra=max(0,(args.slot-minimal['archive_bytes']-4096)//65536);near=build('maximum-slot-rows','a'*(1+extra))
 assert minimal['archive_bytes']<=args.slot and near['archive_bytes']<=args.slot
 json_file(OUT,{'archive_slot':args.slot,'cases':[minimal,near]});print('maximum archive bytes='+str([x['archive_bytes'] for x in [minimal,near]]))
if __name__=='__main__':main()
