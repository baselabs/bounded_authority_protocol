#!/usr/bin/env python3
"""Independent canonical records and real issuer/holder signatures; ephemeral keys only."""
from pathlib import Path
import copy,hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build_budget_window_corpus import b64,canonical,compact,json_file,raw_public
OUT=Path(__file__).resolve().parents[1]/'priv/conformance/application-profiles/consumption-record'
def main():
 OUT.mkdir(parents=True,exist_ok=True)
 root,holder,other=(Ed25519PrivateKey.generate() for _ in range(3))
 jwk=lambda key:{'crv':'Ed25519','kty':'OKP','x':b64(raw_public(key))}
 record={'amount':10,'unit':'USD','endpoint':'endpoint','event_time':150,'grant_id':'grant','invocation_id':'123e4567-e89b-42d3-a456-426614174000','operation':'accept','sequence':1}
 gp={'v':2,'iss':'issuer','jti':'grant','aud':['A'],'iat':100,'nbf':100,'exp':300,'cnf':{'jkt':b64(hashlib.sha256(canonical(jwk(holder))).digest())},'operations':[{'name':'accept','selectors':[{'kind':'all'}]}]}
 cases=[]
 def add(name,kind='standard',r=None,raw=None,journal=None,signer=None,format=None,grant_id=None):
  r=record if r is None else r; signer=holder if signer is None else signer
  h={'alg':'EdDSA','kid':'root','typ':'ba+cap' if kind=='standard' else 'ba+cap-offline'}
  g=copy.deepcopy(gp)
  if kind=='offline':g['ba_offline']={'cnt':3,'cur':'USD','fresh':60,'max':5000,'win':200}
  if grant_id:g['jti']=grant_id
  grant=compact(h,g,root)
  artifact=canonical(r) if raw is None else raw
  proof=compact({'alg':'EdDSA','jwk':jwk(signer),'typ':'ba+artifact-proof'},{'v':2,'jti':'proof','iat':150,'ba_inv':record['invocation_id'],'ba_op':'accept','ath':b64(hashlib.sha256(grant.encode()).digest()),'ba_req':b64(hashlib.sha256(b'BAP2-REQUEST\x00'+canonical(['accept',['object',{}]])).digest()),'ba_art':b64(hashlib.sha256(b'BAP-ARTIFACT-PROOF\x00ARTIFACT\x00'+artifact).digest()),'ba_art_f':format or 'io.bounded-authority/consumption-record'},signer)
  cases.append({'id':name,'kind':kind,'grant':grant,'proof':proof,'artifact':artifact.decode(),'record':journal or record,'decode':r==record and raw is None,'check':name in ['standard','offline']})
 for kind in ['standard','offline']:add(kind,kind)
 for key,value in {'amount':11,'unit':'EUR','endpoint':'elsewhere','event_time':151,'grant_id':'other','invocation_id':'123e4567-e89b-42d3-a456-426614174001','operation':'other','sequence':2}.items():
  add('journal-'+key,journal={**record,key:value})
 for key in record:
  r=dict(record);del r[key];add('missing-'+key,r=r)
  add('type-'+key,r={**record,key:None})
 add('extra',r={**record,'extra':True});add('noncanonical',raw=b' '+canonical(record));add('wrong-holder',signer=other);add('wrong-format',format='other');add('wrong-grant-id',grant_id='other')
 json_file(OUT/'profile.json',{'public_key':b64(raw_public(root)),'record':record})
 json_file(OUT/'cases.json',cases)
 json_file(OUT/'index.json',{'files':[{'path':f.name,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()} for f in sorted(OUT.glob('*.json')) if f.name!='index.json']})
 print('consumption-record cases='+str(len(cases)))
if __name__=='__main__':main()
