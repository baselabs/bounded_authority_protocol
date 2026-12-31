#!/usr/bin/env python3
"""Run public tool-call vectors and separate native closed-type controls.

Only Cargo-emitted libraries are used. Clients are positive-first, diagnostic-
specific, temporary, and removed at creation scope. No service or application copy.
"""
from pathlib import Path
import argparse,hashlib,json,os,re,subprocess,tempfile
import tomllib

CRATE=Path(__file__).resolve().parents[1]
PIN="1ae6eba15d2039983eb47ca367975b95f5fc71043bce1b485fe6fdd40e26a949"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity():
 paths=[CRATE/"Cargo.toml",CRATE/"Cargo.lock",CRATE/"README.md",Path(__file__)]+list((CRATE/"src").rglob("*.rs"))+[CRATE/"tests/tool_call_artifact.rs",CRATE/"tests/tool_call_corpus.rs"]
 return {str(p.relative_to(CRATE)):sha(p.read_bytes())for p in sorted(paths)}
CONTEXT=["artifact_format","operation","required_capabilities","transit_metadata_keys"]
PREPARED=["artifact","artifact_digest","artifact_format","operation","cast_arguments","credentials","dispatch_parameters","verification"]
IMPORTS="""use bounded_authority_protocol as bap;
use bap::tool_call_artifact::{prepare,PreparedToolCall,ToolCallContext};
use bap::detached_artifact::{ExpectedArtifact,RecoveryContext};
use bap::{Bounds,JsonValue};
"""
POSITIVE=IMPORTS+"""pub fn positive(raw:&[u8],c:&ToolCallContext,b:&Bounds)->bap::Result<PreparedToolCall>{
let _:fn(&[u8],&ToolCallContext,&Bounds)->bap::Result<PreparedToolCall>=prepare;
let _=serde_json::to_string(&"positive").unwrap();
prepare(raw,c,b)
}
"""
def controls():
 rows=[]
 def add(name,statement,error):rows.append((name,statement,error))
 def literal(name,seed,fields,omit):return name+"{"+",".join(k+":"+seed+"."+k+".clone()"for k in fields if k!=omit)+"}"
 for field in CONTEXT:add("missing-context-"+field,"let _="+literal("ToolCallContext","c",CONTEXT,field)+";","E0063")
 for field in PREPARED:add("missing-prepared-"+field,"let _="+literal("PreparedToolCall","p",PREPARED,field)+";","E0063")
 for field in ["authorization","protocol_revision"]:add("closed-context-"+field,"let _=ToolCallContext{"+field+":String::new(),..c};","E0560")
 add("capability-path-type","c.required_capabilities=Vec::from([String::new()]);","E0308")
 add("transit-key-type","c.transit_metadata_keys=Vec::from([true]);","E0308")
 add("operation-type","c.operation=true;","E0308")
 add("closed-prepared-authority","let _=PreparedToolCall{authorization:true,..p};","E0560")
 add("fixed-not-evaluated-marker","p.verification=true;","E0308")
 for n in [31,33]:add("fixed-digest-width-"+str(n),"p.artifact_digest=[0u8;"+str(n)+"];","E0308")
 add("artifact-bytes-type","p.artifact=String::new();","E0308")
 add("tagged-arguments-type","p.cast_arguments=Vec::<u8>::new();","E0308")
 add("raw-boundary","let _=prepare(&JsonValue::Null,&c,&b);","E0308")
 add("context-boundary","let _=prepare(b\"{}\",&p,&b);","E0308")
 add("bounds-boundary","let _=prepare(b\"{}\",&c,&JsonValue::Null);","E0308")
 add("prepared-is-not-credentials","let _=bap::detached_artifact::check_detached_artifact_envelope(&p,&e);","E0308")
 add("prepared-is-not-facts","let _=bap::detached_artifact::recovery_fingerprint_for_facts(&p,&rc,&b);","E0308")
 add("no-prepared-generic-encoder","let _=serde_json::to_string(&p);","E0277")
 add("no-context-generic-encoder","let _=serde_json::to_string(&c);","E0277")
 assert len(rows)==30
 return rows
def main():
 parser=argparse.ArgumentParser();parser.add_argument("--cargo",required=True);parser.add_argument("--rustc",required=True);parser.add_argument("--output",type=Path,required=True);a=parser.parse_args()
 a.output.mkdir(parents=True,exist_ok=False);before=identity();commands=[]
 env=dict(os.environ,RUSTUP_AUTO_INSTALL="0",RUSTC=str(Path(a.rustc).resolve()),RUSTDOC=str(Path(a.rustc).resolve().with_name("rustdoc")),CARGO_NET_OFFLINE="true")
 env["PATH"]=str(Path(a.rustc).resolve().parent)+os.pathsep+env["PATH"]
 def run(name,argv,timeout):
  r=subprocess.run([str(x)for x in argv],cwd=CRATE,env=env,capture_output=True,timeout=timeout)
  with(a.output/"execution.log").open("ab")as f:f.write((json.dumps(dict(name=name,argv=[str(x)for x in argv],exit_code=r.returncode))+"\n").encode()+r.stdout+r.stderr)
  commands.append(dict(name=name,argv=[str(x)for x in argv],exit_code=r.returncode,stdout_sha256=sha(r.stdout),stderr_sha256=sha(r.stderr)))
  return r
 msrv=tomllib.loads((CRATE/"Cargo.toml").read_text())["package"]["rust-version"]
 r=run("compiler",[a.rustc,"-vV"],30);assert r.returncode==0 and ("release: "+msrv+".0").encode() in r.stdout.splitlines()
 raw=(CRATE/"conformance/priv/conformance/application-profiles/tool-call-artifact/index.json").read_bytes();assert sha(raw)==PIN
 r=run("runtime",[a.cargo,"test","--locked","--offline","--test","tool_call_artifact","--test","tool_call_corpus","--message-format=json","--","--nocapture"],240)
 assert r.returncode==0,r.stderr.decode()
 assert re.findall(r"BAP_TOOL_CALL_CORPUS calls=(\d+) valid=(\d+) invalid=(\d+)",r.stdout.decode())==[("739","113","626")]
 assert sorted(int(n)for n in re.findall(r"test result: ok\. (\d+) passed; 0 failed;",r.stdout.decode()))==[1,17]
 libraries={"bounded_authority_protocol":set(),"serde_json":set()}
 for line in r.stdout.splitlines():
  try:event=json.loads(line)
  except ValueError:continue
  name=event.get("target",{}).get("name")
  if event.get("reason")=="compiler-artifact"and name in libraries and event.get("target",{}).get("kind")==["lib"]:
   if name=="bounded_authority_protocol":assert Path(event["target"]["src_path"]).resolve()==CRATE/"src/lib.rs"
   libraries[name].update(Path(x).resolve()for x in event["filenames"]if x.endswith(".rlib"))
 assert all(len(v)==1 for v in libraries.values()),"actual Cargo-emitted libraries required"
 libraries={k:next(iter(v))for k,v in libraries.items()};hashes={k:sha(p.read_bytes())for k,p in libraries.items()};negatives=[]
 with tempfile.TemporaryDirectory(prefix="bap-tool-call-compiler-")as temporary:
  folder=Path(temporary)
  def compile_client(name,source,error=None,line=None):
   path=folder/"client.rs";target=folder/"client.rmeta";path.write_text(source)
   argv=[a.rustc,"--edition=2021","--crate-name","tool_call_contract","--crate-type=lib","--emit=metadata","--error-format=json"]
   for name_,lib in libraries.items():argv+=["--extern",name_+"="+str(lib)]
   argv+=["-L","dependency="+str(libraries["bounded_authority_protocol"].parent),path,"-o",target]
   try:
    r=run(name,argv,30)
    if error is None:assert r.returncode==0,r.stderr.decode()
    else:
     errors=[json.loads(x)for x in r.stderr.splitlines()if x.startswith(b"{")];errors=[x for x in errors if x.get("level")=="error"and x.get("code")]
     assert r.returncode!=0 and len(errors)==1 and errors[0]["code"]["code"]==error,r.stderr.decode()
     assert any(s["is_primary"]and s["file_name"]==str(path)and s["line_start"]==line for s in errors[0]["spans"]),"intended source diagnostic required"
    return dict(name=name,source_sha256=sha(source.encode()),expected_error=error,target_line=line,exit_code=r.returncode)
   finally:path.unlink(missing_ok=True);target.unlink(missing_ok=True)
  positive=compile_client("positive",POSITIVE)
  for name,statement,error in controls():
   source=POSITIVE+"pub fn negative(mut c:ToolCallContext,mut p:PreparedToolCall,b:Bounds,e:ExpectedArtifact,rc:RecoveryContext){\n"+statement+"\n}\n"
   negatives.append(compile_client(name,source,error,source.splitlines().index(statement)+1))
  assert not list(folder.iterdir())
 assert not folder.exists()and identity()==before and hashes=={k:sha(p.read_bytes())for k,p in libraries.items()}
 payload=dict(verdict="passed",source=before,index_sha256=PIN,compiler_path=a.rustc,compiler_sha256=sha(Path(a.rustc).read_bytes()),libraries={k:dict(path=str(p),sha256=hashes[k])for k,p in libraries.items()},runtime=dict(cases=739,valid=113,invalid=626,test_functions=18),positive=positive,negative=negatives,commands=commands,temporary_clients_removed=True)
 (a.output/"receipt.json").write_text(json.dumps(payload,sort_keys=True,separators=(",",":"))+"\n")
 print("TOOL_CALL_CONTRACT PASS:739 cases113valid626invalid; positive1+30 specific compiler negatives; clients removed")
if __name__=="__main__":main()
