#!/usr/bin/env python3
"""Execute the query corpus runtime partition and positive-first compiler controls.

Cargo's actual emitted library is the only compiler input. Every disposable
client is removed at creation scope; one aggregate log/receipt remains.
"""
from pathlib import Path
import argparse,hashlib,json,os,re,subprocess,tempfile
import tomllib
CRATE=Path(__file__).resolve().parents[1]
PIN="c1d5798a67ac9e6e7cfb1b57b02fcf1990d83119c46199d7f863fbc744267cec"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity():
 paths=[CRATE/"Cargo.toml",CRATE/"Cargo.lock",CRATE/"README.md",Path(__file__)]+list((CRATE/"src").rglob("*.rs"))+[CRATE/"tests/query_projection.rs",CRATE/"tests/query_projection_corpus.rs"]
 return {p.relative_to(CRATE).as_posix():sha(p.read_bytes())for p in sorted(paths)}
FIELDS=["resource","field","arguments","filter","selections","sort","page"]
POSITIVE='''use bounded_authority_protocol as bap;
use bap::query_projection::{project,artifact,decode,NormalizedQuery,Page,Direction,Filter,SourceValue as S};
use bap::{Bounds,JsonValue as V};
fn query()->NormalizedQuery{NormalizedQuery{resource:"resource".into(),field:"field".into(),arguments:vec![],filter:Filter::True,selections:vec![],sort:vec![],page:Page::default()}}
pub fn positive()->bap::Result<V>{
let _:fn(&NormalizedQuery,&Bounds)->bap::Result<V>=project;
let _:fn(&V,&Bounds)->bap::Result<Vec<u8>>=artifact;
let _:fn(&[u8],&Bounds)->bap::Result<V>=decode;
let _=S::Float(3.0);let _=S::Integer(3);let _=S::Boolean(true);let _=S::Enumeration("PUBLIC_NAME".into());
let _=Page{limit:Some(0),offset:Some(0)};let _=Direction::Asc;let _=Direction::Desc;
project(&query(),&Bounds::maximum())
}
'''
def controls():
 rows=[]
 def add(name,body,error):rows.append((name,body,error))
 for name,key in [("float-from-integer-refused","n"),("sample-float-payload-is-not-guessed","amount")]:
  add(name,'let original:i64=3;q.arguments=vec![("'+key+'".into(),S::Float(original))];',"E0308")
 add("integer-from-boolean-refused",'let original:bool=true;q.arguments=vec![("n".into(),S::Integer(original))];',"E0308")
 add("unknown-descriptor",'q.arguments=vec![("n".into(),S::Custom("opaque".into()))];',"E0599")
 add("missing-enum-name",'q.arguments=vec![("n".into(),S::Enumeration())];',"E0061")
 add("unknown-direction",'q.sort=vec![(vec!["a".into()],Direction::ASC)];',"E0599")
 add("unknown-operator",'q.filter=Filter::Unknown;',"E0599")
 add("bad-arity",'q.filter=Filter::True(V::Null);',"E0618")
 add("page-float",'q.page=Page{limit:Some(1.0f64),offset:None};',"E0308")
 add("page-boolean",'q.page=Page{limit:Some(true),offset:None};',"E0308")
 add("page-unknown",'q.page=Page{cursor:String::from("x"),..Page::default()};',"E0560")
 for missing in FIELDS:
  add("missing-"+missing,'let _=NormalizedQuery{'+','.join(k+':q.'+k+'.clone()'for k in FIELDS if k!=missing)+'};',"E0063")
 add("unknown-query-member",'let _=NormalizedQuery{unknown:V::Null,..q};',"E0560")
 assert len(rows)==19 and len({n for n,_,_ in rows})==19
 return rows

def main():
 p=argparse.ArgumentParser();p.add_argument("--cargo",required=True);p.add_argument("--rustc",required=True);p.add_argument("--corpus",type=Path);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 corpus=(a.corpus or CRATE/"conformance/priv/conformance/application-profiles/query-projection").resolve()
 assert sha((corpus/"index.json").read_bytes())==PIN,"mandatory audited corpus pin"
 a.output.mkdir(parents=True,exist_ok=False);before=identity();commands=[]
 env=dict(os.environ,RUSTUP_AUTO_INSTALL="0",RUSTC=str(Path(a.rustc).resolve()),RUSTDOC=str(Path(a.rustc).resolve().with_name("rustdoc")),BAP_QUERY_CORPUS=str(corpus),CARGO_NET_OFFLINE="true");env["PATH"]=str(Path(a.rustc).resolve().parent)+os.pathsep+env["PATH"]
 def run(name,argv,timeout):
  argv=[str(x)for x in argv];r=subprocess.run(argv,cwd=CRATE,env=env,capture_output=True,timeout=timeout)
  with(a.output/"execution.log").open("ab")as f:f.write((json.dumps(dict(name=name,argv=argv,exit_code=r.returncode))+"\n").encode()+r.stdout+r.stderr)
  commands.append(dict(name=name,argv=argv,exit_code=r.returncode,stdout_sha256=sha(r.stdout),stderr_sha256=sha(r.stderr)));return r
 msrv=tomllib.loads((CRATE/"Cargo.toml").read_text())["package"]["rust-version"]
 r=run("compiler",[a.rustc,"-vV"],30);assert r.returncode==0 and ("release: "+msrv+".0").encode() in r.stdout.splitlines()
 r=run("actual-library",[a.cargo,"test","--locked","--offline","--test","query_projection","--test","query_projection_corpus","--no-run","--message-format=json"],180);assert r.returncode==0,r.stderr.decode()
 libraries=set()
 for line in r.stdout.splitlines():
  try:e=json.loads(line)
  except ValueError:continue
  if e.get("reason")=="compiler-artifact"and e.get("target",{}).get("name")=="bounded_authority_protocol"and e["target"]["kind"]==["lib"]:
   assert Path(e["target"]["src_path"]).resolve()==CRATE/"src/lib.rs"
   libraries.update(Path(x).resolve()for x in e["filenames"]if x.endswith(".rlib"))
 assert len(libraries)==1,"one actual Cargo-emitted current library"
 library=next(iter(libraries));library_hash=sha(library.read_bytes());negative=[]
 with tempfile.TemporaryDirectory(prefix="bap-query-compiler-")as temporary:
  directory=Path(temporary)
  def client(name,source,error=None,line=None):
   src=directory/"client.rs";out=directory/"client.rmeta";src.write_text(source)
   try:
    r=run(name,[a.rustc,"--edition=2021","--crate-name","query_contract","--crate-type=lib","--emit=metadata","--error-format=json","--extern","bounded_authority_protocol="+str(library),"-L","dependency="+str(library.parent),src,"-o",out],30)
    if error is None:assert r.returncode==0,r.stderr.decode()
    else:
     diagnostics=[json.loads(x)for x in r.stderr.splitlines()if x.startswith(b"{")];errors=[e for e in diagnostics if e.get("level")=="error"and e.get("code")]
     assert r.returncode!=0 and len(errors)==1 and errors[0]["code"]["code"]==error,r.stderr.decode()
     assert any(s["is_primary"]and s["file_name"]==str(src)and s["line_start"]==line for s in errors[0]["spans"]),"intended source diagnostic"
    return dict(id=name,source_sha256=sha(source.encode()),exit_code=r.returncode,expected_error=error,target_line=line)
   finally:src.unlink(missing_ok=True);out.unlink(missing_ok=True)
  positive=client("positive",POSITIVE)
  for name,body,error in controls():
   source=POSITIVE+"pub fn negative(){let mut q=query();\n"+body+"\n}\n"
   negative.append(client(name,source,error,source.splitlines().index(body)+1))
  assert not list(directory.iterdir())
 assert not directory.exists()
 r=run("runtime",[a.cargo,"test","--locked","--offline","--test","query_projection_corpus","--","--nocapture"],180);assert r.returncode==0,r.stderr.decode()
 output=r.stdout.decode();match=re.search(r"BAP_QUERY_CORPUS primary=(\d+) valid=(\d+) invalid=(\d+) bounds=(\d+) compiler_obligations=(\d+) relations=(\d+)",output);assert match and match.groups()==("130","69","61","3","19","31")
 ids=re.search(r"BAP_QUERY_STATIC_IDS ([^\n]+)",output).group(1).split(",");assert sorted(ids)==sorted(r["id"]for r in negative)
 assert sha(library.read_bytes())==library_hash and identity()==before
 receipt=dict(state="passed",source=before,index_sha256=PIN,corpus_path=str(corpus),compiler_path=a.rustc,compiler_sha256=sha(Path(a.rustc).read_bytes()),library=dict(path=str(library),sha256=library_hash),runtime=dict(primary=130,valid=69,invalid=61,bounds_constructor_refusals=3,relations=31),positive=positive,compiler_refusals=negative,temporary_clients_removed=True,commands=commands)
 (a.output/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,separators=(",",":"))+"\n")
 print("QUERY_CORPUS PASS:130 primary API(69valid61invalid)+3actual Bounds constructors+19specific compiler refusals;31relations; clients removed")
if __name__=="__main__":main()
