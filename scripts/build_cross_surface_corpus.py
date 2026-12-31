#!/usr/bin/env python3
"""Independent cross-surface request digests from actual pinned engine observations."""
from pathlib import Path
import hashlib,json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build_budget_window_corpus import canonical,b64,compact,json_file,raw_public
ROOT=Path(__file__).resolve().parents[1];OUT=ROOT/'priv/conformance/application-profiles/cross-surface'
OBS=ROOT/'conformance/generators/cross-surface-engine-observations.json'
def main():
 OUT.mkdir(parents=True,exist_ok=True)
 issuer,holder=(Ed25519PrivateKey.generate() for _ in range(2))
 jwk={'crv':'Ed25519','kty':'OKP','x':b64(raw_public(holder))}
 cases=[]
 for capture in json.loads(OBS.read_bytes())['captures']:
  id=capture['id'];query=capture['query'];arg=capture['argument'];descriptor=dict(query['arguments'])[arg];kind,value=descriptor['kind'],descriptor['value']
  assert kind in ['integer','float','enumeration','string']
  typed=[('string' if kind=='enumeration' else kind),value]
  document='cross-surface-'+('float' if id=='changed-variable' else id)
  args={arg:value,'document':document,'selections':query['selections']}
  selections=['array',[['array',[['string',p] for p in path]] for path in query['selections']]]
  material=['object',{arg:typed,'document':['string',document],'selections':selections}]
  digest=b64(hashlib.sha256(b'BAP2-REQUEST\x00'+canonical(['read',material])).digest())
  grant=compact({'alg':'EdDSA','kid':'root','typ':'ba+cap'},{'v':2,'iss':'issuer','jti':document,'aud':['A'],'iat':100,'nbf':100,'exp':300,'cnf':{'jkt':b64(hashlib.sha256(canonical(jwk)).digest())},'operations':[{'name':'read','selectors':[{'kind':'all'}]}]},issuer)
  params={'name':'read','arguments':args}
  artifact=canonical(params)
  proof=compact({'alg':'EdDSA','jwk':jwk,'typ':'ba+artifact-proof'},{'v':2,'jti':'proof-'+id,'iat':150,'ba_inv':'123e4567-e89b-42d3-a456-426614174000','ba_op':'read','ath':b64(hashlib.sha256(grant.encode()).digest()),'ba_req':digest,'ba_art':b64(hashlib.sha256(b'BAP-ARTIFACT-PROOF\x00ARTIFACT\x00'+artifact).digest()),'ba_art_f':'io.bounded-authority/mcp-tool-call'},holder)
  params['_meta']={'io.bounded-authority/capability-authorization':{'grant':grant,'proof':proof},'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{}}
  raw=canonical({'jsonrpc':'2.0','id':1,'method':'tools/call','params':params}).decode()
  cases.append({'id':id,'operation':'read','canonical_typed':material,'request_digest':digest,'route':{'body_json':canonical({'input':{arg:value},'document':document,'fields':query['selections']}).decode(),'field_map':{'input':'merge_root','fields':'selections','document':'document'}},'tool_call':{'raw':raw},'registered_document':{'identity':document,'query':query,'argument':arg,'mapping':'bind selected argument and selection paths; all other arguments are fixed by the registered document'}})
 assert cases[1]['canonical_typed'][1]['document']==cases[-1]['canonical_typed'][1]['document']
 assert cases[1]['request_digest']!=cases[-1]['request_digest']
 json_file(OUT/'cases.json',cases)
 json_file(OUT/'profile.json',{'issuer_public_key':b64(raw_public(issuer)),'engine_observations_sha256':hashlib.sha256(OBS.read_bytes()).hexdigest(),'query_index_sha256':'c1d5798a67ac9e6e7cfb1b57b02fcf1990d83119c46199d7f863fbc744267cec','relation':{'kind':'unequal','left':'float','right':'changed-variable'},'mapping_rule':'Host-owned registered document identity fixes all nonselected query arguments. Bind the selected schema-coerced argument and normalized selections to the canonical typed request. Route input merges into the root; fields maps to selections. ToolCall.prepare supplies the same arguments directly. Enumeration descriptors map to their public name strings.'})
 json_file(OUT/'index.json',{'files':[{'path':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(OUT.glob('*.json')) if p.name!='index.json']})
 print('cross-surface cases='+str(len(cases)))
if __name__=='__main__':main()
