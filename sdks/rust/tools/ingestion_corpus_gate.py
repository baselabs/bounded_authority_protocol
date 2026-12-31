#!/usr/bin/env python3
"""Execute official ingestion vectors and separately attributed native type controls.

Compiler clients are generated from the pinned corpus, compiled against Cargo's
actual emitted rlib, and removed at creation scope. One aggregate execution log
and receipt retain commands, source/library hashes, and exact diagnostics.
"""
from pathlib import Path
import argparse,base64,collections,copy,hashlib,json,os,re,subprocess,tempfile
import tomllib
R=Path(__file__).resolve().parents[1]
PIN="e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3"
def sha(b):return hashlib.sha256(b).hexdigest()
def binary_identity(value):
 if isinstance(value,bytes):return {"native_bytes_hex":value.hex()}
 raise TypeError("unsupported receipt value: "+type(value).__name__)
FACTS=['version','issuer','grant_id','issuer_key_fingerprint','holder_thumbprint','matched_audience','issued_at','not_before','expires_at','authorization','proof_id','invocation_id','operation','grant_hash','request_hash','proof_issued_at','artifact_digest','artifact_format'];STRINGS={'issuer','grant_id','matched_audience','proof_id','invocation_id','operation','artifact_format'};INTS={'version','issued_at','not_before','expires_at','proof_issued_at'};DIGESTS={'issuer_key_fingerprint','holder_thumbprint','grant_hash','request_hash','artifact_digest'}
maxima={name.lower():int(value.replace('_',''))for name,value in re.findall(r'const MAX_([A-Z_]+): u64 = ([0-9_]+);',(R/'src/bounds.rs').read_text())};fixed={'digest_bytes':32,'public_key_bytes':32,'signature_bytes':64}
def ctor_bounds(v):
 if type(v)is not dict:return True
 for key,value in v.items():
  if type(value)is not int or value<=0:return True
  if key in fixed:
   if value!=fixed[key]:return True
  elif key not in maxima or value>maxima[key]:return True
 return False
def native_types(c):
 v=copy.deepcopy(c['input'])
 for recipe in c.get('runtime_recipes',[]):
  path=recipe['path'];target=v
  for k in path[:-1]:target=target[k]
  kind=recipe['kind']
  if kind=='integer_decimal':value=int(recipe['value'])
  elif kind=='float_lexeme':value=float(recipe['value'])
  elif kind in ['text_repeat','utf8_text_chunks']:value='authored-string-type'
  elif kind=='invalid_utf8_text':value=bytes.fromhex(''.join(recipe['hex_chunks']))
  elif kind=='raw_bytes':value=base64.urlsafe_b64decode(recipe['base64url']+'='*(-len(recipe['base64url'])%4))
  else:raise ValueError(kind)
  target[path[-1]]=value
 return v
def issue(kind,path,value=None,**kw):return dict(kind=kind,path=path,value=value,**kw)
def classify(c):
 if c.get('surface')=='json_boundary_before_ingestion':return 'decoder',None
 assert not c.get('surface'),'unmaterialized uint64 history is excluded'
 v=native_types(c)
 if any(x['kind']=='invalid_utf8_text'for x in c.get('runtime_recipes',[])):return'constructor-string',None
 if ctor_bounds(v['bounds']):return'constructor-bounds',None
 f=v['facts'];r=v['record']
 if type(f)is not dict:return'compiler',issue('root',['facts'],f)
 for k in FACTS:
  if k not in f:return'compiler',issue('missing-fact',['facts',k])
 for k in f:
  if k not in FACTS:return'compiler',issue('extra-fact',['facts',k])
 for k in STRINGS:
  if type(f[k])is not str:return'compiler',issue('scalar',['facts',k],f[k])
 for k in INTS:
  if type(f[k])is not int:return'compiler',issue('scalar',['facts',k],f[k])
 if f['authorization']!='not_evaluated':return'compiler',issue('marker',['facts','authorization'],f['authorization'])
 for k in DIGESTS:
  if type(f[k])is not str:return'compiler',issue('scalar',['facts',k],f[k])
  n=len(base64.urlsafe_b64decode(f[k]+'='*(-len(f[k])%4)))
  if n!=32:return'compiler',issue('width',['facts',k],n)
 if type(r)is not dict:return'compiler',issue('root',['record'],r)
 for k in['record_id','evaluation_time','retention']:
  if k not in r:return'compiler',issue('missing-record',['record',k])
 for k in r:
  if k not in['record_id','evaluation_time','retention']:return'compiler',issue('extra-record',['record',k])
 if type(r['record_id'])is not str:return'compiler',issue('scalar',['record','record_id'],r['record_id'])
 if type(r['evaluation_time'])is not int:return'compiler',issue('scalar',['record','evaluation_time'],r['evaluation_time'])
 t=r['retention']
 if type(t)is not dict:return'compiler',issue('scalar',['record','retention'],t)
 if t.get('tag')not in['bytes_digest','immutable_pointer']:return'compiler',issue('unknown-retention',['record','retention','tag'],t.get('tag'))
 if t['tag']=='bytes_digest':
  if 'digest'not in t:return'compiler',issue('missing-retained-digest',['record','retention','digest'])
  if set(t)!={'tag','digest'}:return'compiler',issue('mixed-retention',['record','retention'],sorted(set(t)-{'tag','digest'}))
  if type(t['digest'])is not str:return'compiler',issue('scalar',['record','retention','digest'],t['digest'])
  n=len(base64.urlsafe_b64decode(t['digest']+'='*(-len(t['digest'])%4)))
  if n!=32:return'compiler',issue('retained-width',['record','retention','digest'],n)
 else:
  for k in['location','generation']:
   if k not in t:return'compiler',issue('missing-pointer',['record','retention',k])
   if type(t[k])is not str:return'compiler',issue('scalar',['record','retention',k],t[k])
  if set(t)!={'tag','location','generation'}:return'compiler',issue('extra-pointer',['record','retention'],sorted(set(t)-{'tag','location','generation'}))
 return'api',None
IMPORTS='use bounded_authority_protocol as bap;\nuse bap::detached_artifact::{ArtifactFacts,IngestionRecord,Retention,RetainedPointer,ingestion_reference_digest};\nuse bap::{Bounds,Invalid,JsonValue};\n'
POSITIVE=IMPORTS+'''pub fn positive(f:ArtifactFacts,r:IngestionRecord,b:Bounds){
let _:fn(&ArtifactFacts,&IngestionRecord,&Bounds)->bap::Result<[u8;32]>=ingestion_reference_digest;
let _=ingestion_reference_digest(&f,&r,&b);let _:u64=b.retention_location_bytes();
let _=IngestionRecord{record_id:r.record_id.clone(),evaluation_time:r.evaluation_time,retention:r.retention.clone()};
let _=Retention::BytesDigest([1u8;32]);let _=Retention::ImmutablePointer(RetainedPointer{location:String::from("opaque"),generation:String::from("generation")});
}
'''
def literal(name,seed,fields,omit):return name+'{'+','.join(k+':'+seed+'.'+k+'.clone()'for k in fields if k!=omit)+'}'
def expr(v):
 if type(v)is bool:return str(v).lower()
 if type(v)is float:return repr(v)+'_f64'
 if type(v)is int:return str(v)+'_i64'
 if type(v)is str:return'String::from_utf8(Vec::from(['+','.join(str(b)+'_u8'for b in v.encode('utf-8'))+'])).unwrap()'
 if isinstance(v,bytes):return'Vec::from(['+','.join(str(b)+'_u8'for b in v)+'])'
 if type(v)is list:
  assert not v,"pinned wrong-kind arrays must retain their actual empty value"
  return'Vec::<JsonValue>::new()'
 assert v is None,"unknown compiler input kind cannot be substituted"
 return'JsonValue::Null'
def client(d):
 k=d['kind'];p=d['path'];v=d.get('value');f=p[-1]
 if k=='root':return 'let _=ingestion_reference_digest(&'+expr(v)+',&r,&b);'if p==['facts']else'let _=ingestion_reference_digest(&f,&'+expr(v)+',&b);','E0308'
 if k=='missing-fact':return'let _='+literal('ArtifactFacts','f',FACTS,f)+';','E0063'
 if k=='extra-fact':return'let _=ArtifactFacts{extra:true,..f};','E0560'
 if k=='missing-record':return'let _='+literal('IngestionRecord','r',['record_id','evaluation_time','retention'],f)+';','E0063'
 if k=='extra-record':return'let _=IngestionRecord{extra:true,..r};','E0560'
 if k=='marker':return'f.authorization='+expr(v)+';','E0308'
 if k=='width':return'f.'+f+'=[0u8;'+str(v)+'];','E0308'
 if k=='retained-width':return'r.retention=Retention::BytesDigest([0u8;'+str(v)+']);','E0308'
 if k=='unknown-retention':return'r.retention=Retention::Unknown;','E0599'
 if k=='missing-retained-digest':return'r.retention=Retention::BytesDigest();','E0061'
 if k=='mixed-retention':return'let _=Retention::BytesDigest{0:[1u8;32],extra:true};','E0559'
 if k=='missing-pointer':return'let _=RetainedPointer{'+('generation:String::new()'if f=='location'else'location:String::new()')+'};','E0063'
 if k=='extra-pointer':return'let _=RetainedPointer{location:String::new(),generation:String::new(),extra:true};','E0560'
 if k=='scalar':
  if p[0]=='facts':return'f.'+f+'='+expr(v)+';','E0308'
  if len(p)==2:return'r.'+f+'='+expr(v)+';','E0308'
  if f=='digest':return'r.retention=Retention::BytesDigest('+expr(v)+');','E0308'
  return'let _=RetainedPointer{'+('location:'+expr(v)+',generation:String::new()'if f=='location'else'location:String::new(),generation:'+expr(v))+'};','E0308'
 raise ValueError(d)

def identity(crate):
 paths=[crate/"Cargo.toml",crate/"Cargo.lock"]+list((crate/"src").rglob("*.rs"))+[crate/"tests/ingestion_reference.rs",Path(__file__)]
 return {str(p.relative_to(crate)):sha(p.read_bytes())for p in sorted(paths)}
def main():
 parser=argparse.ArgumentParser();parser.add_argument("--cargo",required=True);parser.add_argument("--rustc",required=True);parser.add_argument("--output",type=Path,required=True);a=parser.parse_args()
 crate=Path(__file__).resolve().parents[1];folder=crate/"conformance/priv/conformance/application-profiles/detached-artifact-digests"
 raw=(folder/"index.json").read_bytes();assert len(raw)<=65536 and sha(raw)==PIN
 index=json.loads(raw);cases=[]
 for row in index["files"]:
  name=row["path"];assert re.fullmatch(r"[a-z-]+(?:-[0-9]+)?\.json",name)
  data=(folder/name).read_bytes();assert len(data)==row["bytes"]<=65536 and sha(data)==row["sha256"]
  if name in index["ingestion"]["case_files"]:cases.extend(json.loads(data))
 assert len(cases)==278
 rows=[];groups=collections.Counter()
 for c in cases:
  category,detail=classify(c);groups[category]+=1
  if category=="compiler":rows.append(dict(case_id=c["id"],detail=detail,evidence_class="official-corpus-type"))
 assert groups=={"api":159,"compiler":96,"constructor-string":7,"constructor-bounds":14,"decoder":2},groups
 a.output.mkdir(parents=True,exist_ok=False);before=identity(crate);commands=[]
 env=dict(os.environ,RUSTUP_AUTO_INSTALL="0",CARGO_NET_OFFLINE="true",RUSTC=str(Path(a.rustc).resolve()),RUSTDOC=str(Path(a.rustc).resolve().with_name("rustdoc")))
 env["PATH"]=str(Path(a.rustc).resolve().parent)+os.pathsep+env["PATH"]
 def run(name,cmd,timeout):
  r=subprocess.run([str(v)for v in cmd],cwd=crate,env=env,capture_output=True,timeout=timeout)
  with(a.output/"execution.log").open("ab")as f:f.write((json.dumps(dict(name=name,argv=[str(v)for v in cmd],exit_code=r.returncode))+"\n").encode()+r.stdout+r.stderr)
  commands.append(dict(name=name,argv=[str(v)for v in cmd],exit_code=r.returncode,stdout_sha256=sha(r.stdout),stderr_sha256=sha(r.stderr)))
  return r
 msrv=tomllib.loads((crate/"Cargo.toml").read_text())["package"]["rust-version"]
 r=run("compiler",[a.rustc,"-vV"],30);assert r.returncode==0 and ("release: "+msrv+".0").encode() in r.stdout.splitlines()
 r=run("runtime",[a.cargo,"test","--locked","--offline","--test","ingestion_reference","--message-format=json","--","--nocapture"],240)
 assert r.returncode==0,r.stderr.decode()
 reports=[json.loads(x)for x in re.findall(r"BAP_INGESTION_RUNTIME (\{[^\n]+\})",r.stdout.decode())];assert len(reports)==1
 runtime=reports[0];assert(runtime["api_calls"],runtime["api_valid"],runtime["api_invalid"],runtime["constructor_obligations"],runtime["compiler_obligations_pending_separate_gate"])==(159,108,51,21,96)
 libraries=set()
 for line in r.stdout.splitlines():
  try:event=json.loads(line)
  except ValueError:continue
  if event.get("reason")=="compiler-artifact"and event.get("target",{}).get("kind")==["lib"]and Path(event.get("target",{}).get("src_path","")).resolve()==crate/"src/lib.rs":libraries.update(Path(n).resolve()for n in event["filenames"]if n.endswith(".rlib"))
 assert len(libraries)==1,"one actual Cargo-emitted SDK rlib";rlib=libraries.pop();library_hash=sha(rlib.read_bytes())
 results=[]
 with tempfile.TemporaryDirectory(prefix="bap-ingestion-compiler-")as temporary:
  work=Path(temporary)
  def compile_client(name,source,error=None,line=None):
   path=work/"client.rs";output=work/"client.rmeta";path.write_text(source)
   try:
    r=run(name,[a.rustc,"--edition=2021","--crate-name","ingestion_contract","--crate-type=lib","--emit=metadata","--error-format=json","--extern","bounded_authority_protocol="+str(rlib),"-L","dependency="+str(rlib.parent),path,"-o",output],30)
    if error is None:assert r.returncode==0,r.stderr.decode()
    else:
     assert r.returncode!=0,"negative compiler client accepted"
     errors=[json.loads(v)for v in r.stderr.splitlines()if v.startswith(b"{")]
     errors=[v for v in errors if v.get("level")=="error"and v.get("code")]
     assert len(errors)==1 and errors[0]["code"]["code"]==error,r.stderr.decode()
     assert any(v["is_primary"]and Path(v["file_name"])==path and v["line_start"]==line for v in errors[0]["spans"]),"intended assignment diagnostic required"
    return dict(name=name,source_sha256=sha(source.encode()),expected_error=error,target_line=line,exit_code=r.returncode)
   finally:
    path.unlink(missing_ok=True);output.unlink(missing_ok=True)
  positive=compile_client("positive",POSITIVE)
  for row in rows:
   statement,error=client(row["detail"]);source=POSITIVE+"pub fn negative(mut f:ArtifactFacts,mut r:IngestionRecord,mut b:Bounds){\n"+statement+"\n}\n"
   results.append(dict(row,**compile_client(row["case_id"],source,error,source.splitlines().index(statement)+1)))
  for field in ["version","issued_at","not_before","expires_at","proof_issued_at","evaluation_time"]:
   for value in ["NAN","INFINITY","NEG_INFINITY"]:
    statement=("r"if field=="evaluation_time"else"f")+"."+field+"=f64::"+value+";"
    source=POSITIVE+"pub fn negative(mut f:ArtifactFacts,mut r:IngestionRecord,mut b:Bounds){\n"+statement+"\n}\n"
    results.append(dict(evidence_class="supplemental-static-nonfinite",**compile_client(field+"-"+value,source,"E0308",source.splitlines().index(statement)+1)))
  statement="b.retention_location_bytes=8193;";source=POSITIVE+"pub fn negative(mut f:ArtifactFacts,mut r:IngestionRecord,mut b:Bounds){\n"+statement+"\n}\n"
  results.append(dict(evidence_class="supplemental-private-bound",**compile_client("private-bound",source,"E0616",source.splitlines().index(statement)+1)))
  assert not list(work.iterdir()),"client residue"
 assert not work.exists()
 assert len(results)==115 and identity(crate)==before and sha(rlib.read_bytes())==library_hash
 receipt=dict(verdict="passed",index_sha256=PIN,source=before,compiler_path=a.rustc,compiler_sha256=sha(Path(a.rustc).read_bytes()),rlib_path=str(rlib),rlib_sha256=library_hash,runtime=runtime,compiler_positive=positive,compiler_negative=results,official_compiler_cases=96,supplemental=19,temporary_clients_removed=True,commands=commands)
 (a.output/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,separators=(",",":"),default=binary_identity)+"\n")
 print("INGESTION_CONTRACT_GATE PASS: 159 API,21 constructors,96 official compiler+19 supplemental,2 raw; temporary clients removed")
if __name__=="__main__":main()
