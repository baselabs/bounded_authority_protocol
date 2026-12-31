"""Draft focused guards over actual pinned Cargo archives and Rust notices."""
import os
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

WASM=Path(__file__).resolve().parents[1]
ROOT = Path(os.environ["BAP_WASM_SOURCE_ROOT"]).resolve()
sys.path.insert(0,str(WASM))
import execution_receipts as receipts
spec=importlib.util.spec_from_file_location("bundle",WASM/"bundle.py")
bundle=importlib.util.module_from_spec(spec);spec.loader.exec_module(bundle)

class ActualBundle(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.record_path=ROOT/"priv/wasm-verifier/build-record.json"
  cls.record=json.loads(cls.record_path.read_bytes())
  import os
  cls.material_path=Path(os.environ["BAP_WASM_BUILD_MATERIAL"])
  cls.metadata,cls.cargo_home,actual_sysroot,cls.receipt=bundle.load_build_material(ROOT,cls.material_path,cls.record_path)
  cls.commands={c["role"]:c for c in cls.receipt["commands"]}
  cls.sysroot=Path(os.environ.get("BAP_WASM_SYSROOT",str(actual_sysroot)))
 @staticmethod
 def files(folder):return {p.relative_to(folder).as_posix():p.read_bytes() for p in folder.rglob("*")if p.is_file()}
 def make(self,folder):return bundle.generate(ROOT,self.record_path,self.metadata,self.cargo_home,self.sysroot,folder)
 def test_actual_normal_closure_notices_and_determinism(self):
  with tempfile.TemporaryDirectory(dir=WASM/"guest/target")as temp:
   a=Path(temp)/"a";b=Path(temp)/"b";self.make(a);self.make(b)
   self.assertEqual(self.files(a),self.files(b));payload=bundle.validate(ROOT,self.record_path,a)
   names={c["name"]for c in payload["components"]}
   self.assertTrue({"bounded-authority-verifier-wasm","bounded-authority-protocol","p256","ryu-js","Rust standard library"}<=names)
   host=json.loads(receipts.read_blob(ROOT,self.commands["host_metadata"]["stdout_sha256"]))
   self.assertIn("wasmtime",{p["name"]for p in host["packages"]});self.assertNotIn("wasmtime",names)
   self.assertEqual(len(payload["components"]),31)
 def test_local_crates_keep_local_identity_without_registry_purls(self):
  with tempfile.TemporaryDirectory(dir=WASM/"guest/target")as temp:
   out=Path(temp)/"bundle";self.make(out);payload=bundle.validate(ROOT,self.record_path,out)
   identities={p["lock_entry_sha256"]:p for p in self.record["dependency_features"]["guest"]["packages"]}
   for component in payload["components"]:
    if component["name"]=="Rust standard library":continue
    props=bundle.values(component);identity=identities[props["bap:lock_entry_sha256"]]
    if identity["source"]["kind"]=="path":
     self.assertNotIn("purl",component);self.assertEqual(json.loads(props["bap:source"]),identity["source"])
     self.assertEqual(props["bap:source_tree_sha256"],self.record["source_tree_sha256"]);self.assertEqual(props["bap:publication"],"unpublished-local-crate")
     bad=copy.deepcopy(payload);next(c for c in bad["components"]if c["bom-ref"]==component["bom-ref"])["purl"]="pkg:cargo/"+component["name"]+"@"+component["version"]
     with self.assertRaises(ValueError):bundle.validate_payload(ROOT,self.record_path,out,bad)
    else:self.assertEqual(component["purl"],"pkg:cargo/"+component["name"]+"@"+component["version"])
 def test_actual_archive_checksum_and_upstream_text_are_verified(self):
  package=next(p for p in self.metadata["packages"]if p["name"]=="ryu-js")
  identity=next(p for p in self.record["dependency_features"]["guest"]["packages"]if p["name"]=="ryu-js")
  archive=bundle.archive_path(package,self.cargo_home)
  self.assertEqual(receipts.sha(archive.read_bytes()),identity["source"]["checksum"])
  self.assertEqual(bundle.verify_archive(archive,identity["source"]["checksum"]),archive.read_bytes())
  with tempfile.TemporaryDirectory(dir=WASM/"guest/target")as temp:
   bad=Path(temp)/"archive.crate";data=bytearray(archive.read_bytes());data[len(data)//2]^=1;bad.write_bytes(data)
   with self.assertRaises(ValueError):bundle.verify_archive(bad,identity["source"]["checksum"])
 def test_installed_notice_text_matches_the_actual_locked_archive(self):
  self.assertTrue(self.cargo_home.resolve().is_relative_to(ROOT.resolve()), "mutate only this checkout's dedicated Cargo cache")
  package=next(p for p in self.metadata["packages"]if p["name"]=="curve25519-dalek")
  identity=next(p for p in self.record["dependency_features"]["guest"]["packages"]if p["name"]=="curve25519-dalek")
  bundle.upstream_files(package,identity,self.cargo_home,ROOT)
  path=Path(package["manifest_path"]).with_name("LICENSE");original=path.read_bytes()
  try:
   path.write_bytes(original+b"\n")
   with self.assertRaises(ValueError):bundle.upstream_files(package,identity,self.cargo_home,ROOT)
  finally:path.write_bytes(original)
  self.assertEqual(path.read_bytes(),original)
 def test_missing_and_changed_actual_notice_fail_closed(self):
  with tempfile.TemporaryDirectory(dir=WASM/"guest/target")as temp:
   out=Path(temp)/"bundle";self.make(out);payload=bundle.validate(ROOT,self.record_path,out)
   component=next(c for c in payload["components"]if c["name"]=="curve25519-dalek");entry=next(e for e in json.loads(bundle.values(component)["bap:files"])if e["upstream"]["file"]=="LICENSE")
   path=out/entry["path"];original=path.read_bytes();self.assertIn(b"Go Authors",original)
   package=next(p for p in self.metadata["packages"]if p["name"]=="curve25519-dalek");self.assertEqual(original,Path(package["manifest_path"]).with_name("LICENSE").read_bytes())
   try:
    path.write_bytes(original+b"\n")
    with self.assertRaises(ValueError):bundle.validate(ROOT,self.record_path,out)
    path.unlink()
    with self.assertRaises((ValueError,FileNotFoundError)):bundle.validate(ROOT,self.record_path,out)
   finally:path.write_bytes(original)
 def test_spdx_or_selects_an_offered_branch_and_and_requires_both(self):
  actual=next(p["license"]for p in self.metadata["packages"]if p["name"]=="ryu-js")
  self.assertEqual(actual,"Apache-2.0 OR BSL-1.0")
  self.assertEqual(bundle.select_license(actual),"Apache-2.0")
  self.assertEqual(bundle.select_license("MIT/Apache-2.0"),"MIT")
  self.assertEqual(bundle.package_license("Apache-2.0", {"kind":"path"}), "Apache-2.0")
  with self.assertRaises(ValueError):bundle.package_license("Apache-2.0", {"kind":"registry"})
  with self.assertRaises(ValueError):bundle.package_license("Apache-2.0", {"kind":"path"})
  self.assertEqual(bundle.select_license("BSD-3-Clause AND MIT"),"BSD-3-Clause AND MIT")
  with self.assertRaises(ValueError):bundle.select_license("Apache-2.0 AND BSL-1.0")
  with self.assertRaises(ValueError):bundle.select_license("MIT OR")
 def test_missing_component_and_stale_complete_record_are_refused(self):
  with tempfile.TemporaryDirectory(dir=WASM/"guest/target")as temp:
   out=Path(temp)/"bundle";self.make(out);payload=bundle.validate(ROOT,self.record_path,out)
   bad=copy.deepcopy(payload);bad["components"].pop()
   with self.assertRaises(ValueError):bundle.validate_payload(ROOT,self.record_path,out,bad)
   bad=copy.deepcopy(payload);props=bad["metadata"]["properties"];next(p for p in props if p["name"]=="bap:release_record_sha256")["value"]="0"*64
   with self.assertRaises(ValueError):bundle.validate_payload(ROOT,self.record_path,out,bad)
 def test_actual_module_bytes_are_bound(self):
  with tempfile.TemporaryDirectory(dir=WASM/"guest/target")as temp:
   out=Path(temp)/"bundle";self.make(out);context=Path(temp)/"artifact-context";context.mkdir()
   record=context/"build-record.json";record.write_bytes(self.record_path.read_bytes())
   data=bytearray((self.record_path.parent/"bounded_authority_verifier.wasm").read_bytes())
   (context/"bounded_authority_verifier.wasm").write_bytes(data);bundle.validate(ROOT,record,out)
   data[len(data)//2]^=1
   (context/"bounded_authority_verifier.wasm").write_bytes(data)
   with self.assertRaises(ValueError):bundle.validate(ROOT,record,out)
 def test_library_notice_scope_and_version_free_bundle_paths(self):
  with tempfile.TemporaryDirectory(dir=WASM/"guest/target")as temp:
   out=Path(temp)/"bundle";self.make(out);payload=bundle.validate(ROOT,self.record_path,out)
   rust=next(c for c in payload["components"]if c["name"]=="Rust standard library")
   props={p["name"]:p["value"]for p in rust["properties"]}
   self.assertEqual(props["bap:scope"],"compiler-provided-library-notice-set; exact linked archive members not measured")
   self.assertEqual(props["bap:target_libraries_sha256"],self.record["compiler"]["target_libraries_sha256"])
   for entry in bundle.file_inventory(payload):
    self.assertRegex(Path(entry["path"]).name,r"^[0-9a-f]{64}\.(txt|html|toml)$")
    self.assertEqual(receipts.sha((out/entry["path"]).read_bytes()),entry["sha256"])

if __name__=="__main__":unittest.main()
