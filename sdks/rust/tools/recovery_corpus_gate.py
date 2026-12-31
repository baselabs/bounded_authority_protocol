#!/usr/bin/env python3
"""Run the real Recovery corpus and separate native compiler-boundary controls.

No mock, unsafe native value, selector installation or application copy. Cargo's
actual compiler-artifact selects the rlib; expected compile errors are separate
from runtime API refusals. Run only after authorized Recovery integration.
"""
from __future__ import annotations
import argparse,base64,hashlib,json,os,re,shutil,signal,subprocess,tempfile,time
import tomllib
from pathlib import Path
PIN="e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3"
MEMBERS=["authority_scope","caller_identity","invocation_id","grant_hash","artifact_digest","artifact_format","operation","cast_arguments"]
CONTEXT=["authority_scope","caller_identity","cast_arguments"]
FACTS=["version","issuer","grant_id","issuer_key_fingerprint","holder_thumbprint","matched_audience","issued_at","not_before","expires_at","authorization","proof_id","invocation_id","operation","grant_hash","request_hash","proof_issued_at","artifact_digest","artifact_format"]
DIGESTS={"issuer_key_fingerprint","holder_thumbprint","grant_hash","request_hash","artifact_digest"}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def pairs(rows):
 out={}
 for k,v in rows:
  if k in out:raise ValueError("duplicate metadata key")
  out[k]=v
 return out
def decode(raw):return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda value:(_ for _ in ()).throw(ValueError(value)))
def un64(v):return base64.urlsafe_b64decode(v+"="*(-len(v)%4))
def corpus(folder):
 raw=(folder/"index.json").read_bytes();assert sha(raw)==PIN and len(raw)<=65536
 index=decode(raw);cases=[]
 for row in index["files"]:
  assert re.fullmatch(r"[a-z-]+(?:-[0-9]+)?\.json",row["path"])
  data=(folder/row["path"]).read_bytes();assert len(data)==row["bytes"]<=65536 and sha(data)==row["sha256"]
  value=decode(data)
  if row["path"].startswith("recovery-cases-"):cases.extend(value)
 assert len(cases)==134
 return cases
def obligations(cases):
 rows=[]
 def add(case,surface,kind,field,value=None):rows.append(dict(case_id=case["id"],surface=surface,kind=kind,field=field,value=value))
 for c in cases:
  if c["surface"]!="both":continue
  for surface,root in [("members","members"),("facts","context")]:
   for field in ["authority_scope","caller_identity"]:
    if field in c[root]and type(c[root][field])is not str:add(c,surface,"scalar-type",field,c[root][field])
  if "extra"in c["members"]:add(c,"members","extra-field","extra")
  if c.get("remove_member"):add(c,"members","missing-field",c["remove_member"])
  for field in ["grant_hash","artifact_digest"]:
   if field in c["members"]and len(un64(c["members"][field]))!=32:add(c,"members","array-width",field,len(un64(c["members"][field])))
  for field,value in c.get("facts_overrides",{}).items():
   if field=="extra":add(c,"facts","extra-field",field)
   elif field=="version"and type(value)is bool:add(c,"facts","scalar-type",field,value)
   elif field=="proof_issued_at"and type(value)is float:add(c,"facts","scalar-type",field,value)
   elif field=="authorization"and value!="not_evaluated":add(c,"facts","marker-type",field,value)
   elif field in DIGESTS and len(un64(value))!=32:add(c,"facts","array-width",field,len(un64(value)))
  if c.get("remove_fact"):add(c,"facts","missing-field",c["remove_fact"])
  if "extra"in c["context"]:add(c,"facts","context-extra","extra")
 assert len(rows)==35 and len({(r["case_id"],r["surface"])for r in rows})==35
 return rows
def literal(name,seed,fields,omit=None,extra=None):
 parts=[field+":"+seed+"."+field+".clone()"for field in fields if field!=omit]
 if extra:parts.append(extra)
 return name+"{"+",".join(parts)+"}"
IMPORTS="""use bounded_authority_protocol as bap;
use bap::detached_artifact::{RecoveryMembers,RecoveryContext,ArtifactFacts,recovery_fingerprint,recovery_fingerprint_for_facts,artifact_digest};
use bap::{Bounds,JsonValue};
"""
POSITIVE=IMPORTS+"pub fn positive(m:RecoveryMembers,f:ArtifactFacts,c:RecoveryContext,b:Bounds){\n"+\
 "let _:fn(&RecoveryMembers,&Bounds)->bap::Result<[u8;32]>=recovery_fingerprint;\n"+\
 "let _:fn(&ArtifactFacts,&RecoveryContext,&Bounds)->bap::Result<[u8;32]>=recovery_fingerprint_for_facts;\n"+\
 "let _:bap::Result<[u8;32]>=artifact_digest(b\"compiler control\",&b);\n"+\
 "let _=recovery_fingerprint(&m,&b);let _=recovery_fingerprint_for_facts(&f,&c,&b);\n"+\
 "let _="+literal("RecoveryMembers","m",MEMBERS)+";let _="+literal("RecoveryContext","c",CONTEXT)+";let _="+literal("ArtifactFacts","f",FACTS)+";\n}\n"
def client(row):
 field=row["field"];kind=row["kind"];surface=row["surface"]
 target="m"if surface=="members"else"c"if field in {"authority_scope","caller_identity"}else"f"
 if kind=="array-width":statement=target+"."+field+"=[0u8;"+str(row["value"])+"];";error="E0308"
 elif kind in {"scalar-type","marker-type"}:
  value="String::from(\"allowed\")"if kind=="marker-type"else"true"if type(row["value"])is bool else"1.5_f64"if type(row["value"])is float else"7_i64"
  statement=target+"."+field+"="+value+";";error="E0308"
 elif kind=="missing-field":statement="let _="+literal("RecoveryMembers"if surface=="members"else"ArtifactFacts",target,MEMBERS if surface=="members"else FACTS,omit=field)+";";error="E0063"
 elif kind=="context-extra":statement="let _="+literal("RecoveryContext","c",CONTEXT,extra="extra:true")+";";error="E0560"
 elif kind=="extra-field":statement="let _="+literal("RecoveryMembers"if surface=="members"else"ArtifactFacts",target,MEMBERS if surface=="members"else FACTS,extra="extra:true")+";";error="E0560"
 elif kind=="utf8-layout":statement=target+"."+field+"=Vec::from(["+",".join(str(v)+"_u8"for v in row["value"])+"]);";error="E0308"
 elif kind=="closed-transport":statement="let _="+literal("ArtifactFacts","f",FACTS,extra=field+":Vec::<u8>::new()")+";";error="E0560"
 else:raise ValueError(kind)
 code=POSITIVE+"pub fn negative(mut m:RecoveryMembers,mut f:ArtifactFacts,mut c:RecoveryContext){\n"+statement+"\n}\n"
 line=code.splitlines().index(statement)+1
 return code,error,line

def source_identity(crate):
 files=[crate/"Cargo.toml",crate/"Cargo.lock"]+list((crate/"src").rglob("*.rs"))+[crate/"tests/recovery_corpus.rs",crate/"tests/recovery_fingerprint.rs"]
 return {p.relative_to(crate).as_posix():sha(p.read_bytes())for p in sorted(files)}
def main():
 parser=argparse.ArgumentParser();parser.add_argument("--crate",type=Path,default=Path(__file__).resolve().parents[1]);parser.add_argument("--corpus",type=Path);parser.add_argument("--cargo",default="cargo");parser.add_argument("--rustc",default=os.environ.get("RUSTC","rustc"));parser.add_argument("--output",type=Path);args=parser.parse_args()
 crate=args.crate.resolve();folder=(args.corpus or crate/"conformance/priv/conformance/application-profiles/detached-artifact-digests").resolve();cases=corpus(folder);subjects=obligations(cases)
 base=crate/"target/evidence/recovery-fingerprint/rust/executions";base.mkdir(parents=True,exist_ok=True);job=args.output or Path(tempfile.mkdtemp(prefix="compiler-",dir=base));job.mkdir(parents=True,exist_ok=True)
 env=dict(os.environ,RUSTUP_AUTO_INSTALL="0",CARGO_NET_OFFLINE="true",BAP_RECOVERY_CORPUS=str(folder));before=source_identity(crate);commands=[]
 def run(name,argv,timeout):
  started=time.monotonic();process=subprocess.Popen([str(a)for a in argv],cwd=crate,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
  try:out,err=process.communicate(timeout=timeout)
  except subprocess.TimeoutExpired:
   os.killpg(process.pid,signal.SIGTERM)
   try:out,err=process.communicate(timeout=5)
   except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);out,err=process.communicate(timeout=5)
   raise RuntimeError("finite compiler/test timeout: "+name)
  with (job/"execution.log").open("ab")as f:
   f.write((json.dumps(dict(name=name,argv=[str(a)for a in argv],exit_code=process.returncode))+"\n").encode()+out+err)
  row=dict(name=name,argv=[str(a)for a in argv],exit_code=process.returncode,elapsed_seconds=round(time.monotonic()-started,3),stdout_sha256=sha(out),stderr_sha256=sha(err));commands.append(row)
  return process.returncode,out,err
 code,out,err=run("sysroot",[args.rustc,"--print","sysroot"],30);assert code==0,err
 tools=Path(out.decode().strip())/"bin";rustc=tools/"rustc";env.update(RUSTC=str(rustc),RUSTDOC=str(tools/"rustdoc"));env["PATH"]=str(tools)+os.pathsep+env["PATH"]
 msrv=tomllib.loads((crate/"Cargo.toml").read_text())["package"]["rust-version"]
 code,out,err=run("compiler",[rustc,"-vV"],30);assert code==0 and ("release: "+msrv+".0").encode() in out.splitlines(),err
 code,out,err=run("runtime",[args.cargo,"test","--locked","--offline","--test","recovery_fingerprint","--test","recovery_corpus","--message-format=json","--","--nocapture"],600);assert code==0,err.decode()
 reports=[decode(m.encode())for m in re.findall(r"BAP_RECOVERY_RUNTIME (\{[^\n]+\})",out.decode())];assert len(reports)==1
 supplemental=[decode(m.encode())for m in re.findall(r"BAP_RECOVERY_SUPPLEMENTAL (\{[^\n]+\})",out.decode())];assert supplemental==[{"api_calls":18}]
 result_blocks=[int(n)for n in re.findall(r"test result: ok\. ([0-9]+) passed; 0 failed;",out.decode())];assert sorted(result_blocks)==[3,18]
 runtime=reports[0];assert(runtime["api_calls"],runtime["api_valid"],runtime["api_invalid"],runtime["constructor_obligations"],runtime["compiler_obligations_pending_separate_gate"])==(215,146,69,14,35)
 libs=set()
 for line in out.splitlines():
  try:event=decode(line)
  except(ValueError,UnicodeError):continue
  if event.get("reason")=="compiler-artifact"and event.get("target",{}).get("name")=="bounded_authority_protocol"and event.get("target",{}).get("kind")==["lib"]and Path(event.get("target",{}).get("src_path","")).resolve()==crate/"src/lib.rs":libs.update(Path(p).resolve()for p in event.get("filenames",[])if p.endswith(".rlib"))
 assert len(libs)==1,"one actual emitted SDK rlib required";rlib=libs.pop();rlib_hash=sha(rlib.read_bytes());negative=[]
 def compile_client(name,source,error=None,target_line=None):
  path=job/(name+".rs");path.write_text(source);target=job/(name+".rmeta")
  code,out,err=run(name,[rustc,"--edition=2021","--crate-name","recovery_contract","--crate-type=lib","--emit=metadata","--error-format=json","--extern","bounded_authority_protocol="+str(rlib),"-L","dependency="+str(rlib.parent),path,"-o",target],30)
  if error is None:assert code==0,err.decode()
  else:
   assert code!=0,"negative compiler client accepted"
   diagnostics=[decode(line)for line in err.splitlines()if line.startswith(b"{")];errors=[d for d in diagnostics if d.get("level")=="error"and d.get("code")]
   assert len(errors)==1 and errors[0]["code"]["code"]==error,err.decode()
   assert any(s.get("is_primary")and Path(s["file_name"]).resolve()==path.resolve()and s["line_start"]==target_line for s in errors[0]["spans"]),"error must point to intended assignment"
   assert all(d.get("code")or(d.get("message","").startswith("aborting due to")and not d.get("spans"))for d in diagnostics if d.get("level")=="error"),err.decode()
  if target.exists():target.unlink()
  path.unlink()
  return dict(name=name,source_sha256=sha(source.encode()),expected_error=error,target_line=target_line,exit_code=code)
 positive=compile_client("positive",POSITIVE)
 expanded=[dict(row,evidence_class="corpus-type-obligation")for row in subjects]
 for case in cases:
  for recipe in case.get("programmatic_mutations",[]):
   if recipe["kind"]=="string_code_points":expanded.append(dict(case_id=case["id"],surface="members"if recipe["path"][0]=="members"else"facts",kind="utf8-layout",field=recipe["path"][1],value=list("".join(chr(n)for n in recipe["value"]).encode("utf-8","surrogatepass")),evidence_class="supplemental-String-layout"))
 for field in["nonce","transport_signature"]:expanded.append(dict(case_id="closed-facts-"+field,surface="facts",kind="closed-transport",field=field,evidence_class="supplemental-closed-transport"))
 assert len(expanded)==41
 for number,row in enumerate(expanded):
  source,error,line=client(row);name="control-"+sha(json.dumps(row,sort_keys=True).encode())[:20];receipt=compile_client(name,source,error,line);negative.append(dict(row,**receipt))
 assert source_identity(crate)==before and sha(rlib.read_bytes())==rlib_hash,"source/library changed during controls"
 payload=dict(state="executed",verdict="passed",corpus_index_sha256=PIN,source_identities=before,compiler_path=str(rustc),compiler_sha256=sha(rustc.read_bytes()),rlib_path=str(rlib),rlib_sha256=rlib_hash,runtime=runtime,supplemental_fact_value_API_calls=18,executed_native_test_functions=sum(result_blocks),compiler_positive=positive,compiler_negative_controls=negative,compiler_obligations_completed=35,supplemental_String_layout_controls=4,supplemental_closed_transport_controls=2,accounting=dict(runtime_API=215,constructor=14,compiler=35,total_reference_expectations=264),commands=commands,harness_sha256=sha(Path(__file__).read_bytes()),retention="Retain immutable receipts and cited source/log material through Recovery landing and green CI; receipt files are never pruned.")
 raw=json.dumps(payload,sort_keys=True,separators=(",",":")).encode()+b"\n";path=job/(sha(raw)+".json")
 with path.open("xb")as f:f.write(raw)
 path.chmod(0o444);print("RECOVERY_CONTRACT_GATE PASS "+str(path)+" "+sha(raw))
if __name__=="__main__":main()
