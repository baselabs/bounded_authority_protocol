#!/usr/bin/env python3
"""Real source-isolated mutations in the separately authorized verifier worktree.

This command never creates a checkout. Both paths must already exist, share HEAD,
and contain the exact same ruled source and wrapper snapshot. Primary bytes are
read only. Every mutation is restored in finally; compile errors never count.
This is provisional evidence until both paths hold the committed candidate.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
from execution_receipts import canonical, harness_manifest, image_context, sha, store_blob, validate_receipt, validate_mutation_receipt, validate_mutation_payload, write_once

HERE = Path(__file__).resolve().parent
ROOT = None
_AUDIT = []
_ACTIVE = "setup"


def load_builder(path):
    spec = importlib.util.spec_from_file_location("wasm_build", path / "sdks/rust/wasm/build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def command(args, cwd, env=None, timeout=300):
    result = subprocess.run([str(a) for a in args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    output = result.stdout + result.stderr
    selected = {key: env[key] for key in ["CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_ENCODED_RUSTFLAGS", "BAP_WASM_MODULE", "BAP_WASM_INSTRUMENTED"] if env and key in env}
    _AUDIT.append({"context": _ACTIVE, "arguments": list(map(str,args)), "cwd": str(cwd), "environment": selected, "exit_code": result.returncode, "output_sha256": store_blob(ROOT, output.encode())})
    return result.returncode, output


def require(args, cwd, env=None, timeout=300):
    code, output = command(args, cwd, env, timeout)
    if code: raise RuntimeError("command failed\n" + output)
    return output.strip()


def main():
    global _ACTIVE, ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--second", type=Path, required=True)
    parser.add_argument("--primary-receipt", type=Path, required=True)
    parser.add_argument("--second-receipt", type=Path, required=True)
    parser.add_argument("--build-context", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path, required=True)
    args = parser.parse_args()
    ROOT = args.root.resolve()
    second = args.second.resolve()
    if second == ROOT or not (second / ".git").is_file():
        raise ValueError("the separately authorized second worktree is required")
    if Path(require(["git","rev-parse","--show-toplevel"],second)).resolve() != second:
        raise ValueError("unexpected second worktree")
    head = require(["git","rev-parse","HEAD"],ROOT)
    if require(["git","rev-parse","HEAD"],second) != head:
        raise ValueError("different commit identities")
    builder = load_builder(ROOT)
    other = load_builder(second)
    primary_source = builder.source_manifest(ROOT)
    primary_wrapper = builder.wrapper_manifest(ROOT)
    if primary_source != other.source_manifest(second) or primary_wrapper != other.wrapper_manifest(second):
        raise ValueError("second worktree does not contain the exact provisional source snapshot")
    primary_execution = validate_receipt(ROOT, args.primary_receipt)
    second_execution = validate_receipt(second, args.second_receipt)
    record_path = Path(primary_execution["record_path"])
    second_record_path = Path(second_execution["record_path"])
    record = builder.check(ROOT, record_path)
    if record_path.read_bytes() != second_record_path.read_bytes():
        raise ValueError("complete release records differ")
    _, environment = image_context(ROOT, args.build_context, record["build"]["linux_image"]["image_id"])
    original_harness = sha(harness_manifest(ROOT))
    if original_harness != sha(harness_manifest(second)):
        raise ValueError("mutation harness snapshots differ")
    primary_distribution = {str(path):path.read_bytes() for path in [record_path, record_path.parent / "bounded_authority_verifier.wasm", ROOT / "priv/wasm-verifier/build-record.json", ROOT / "priv/wasm-verifier/bounded_authority_verifier.wasm"]}
    rows = []
    target = second / "sdks/rust/wasm/guest/target/mutations"
    cargo_home = args.cargo_home.resolve()
    if cargo_home == Path.home() / ".cargo": raise ValueError("dedicated Cargo home required")
    cargo_home.mkdir(parents=True, exist_ok=True)
    if not (cargo_home / "registry").exists():
        inherited_cache = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))) / "registry"
        if inherited_cache.exists(): shutil.copytree(inherited_cache,cargo_home / "registry")
    sysroot = require(["rustc","+1.99.1","--print","sysroot"],HERE)
    flags = ["-C","link-arg=--max-memory=67108864","--remap-path-prefix="+str(second)+"=/bap","--remap-path-prefix="+str(cargo_home)+"=/cargo","--remap-path-prefix="+sysroot+"=/rustc"]
    env = os.environ.copy()
    env.update(CARGO_HOME=str(cargo_home),CARGO_BUILD_JOBS="4",CARGO_INCREMENTAL="0",CARGO_TARGET_DIR=str(target))
    env.pop("RUSTFLAGS",None)
    env["CARGO_ENCODED_RUSTFLAGS"]="\x1f".join(flags)
    host_env = env.copy()
    host_env["CARGO_ENCODED_RUSTFLAGS"]="\x1f".join(flags[2:])
    guest = second / "sdks/rust/wasm/guest"
    host = second / "sdks/rust/wasm/host"
    release = target / "wasm32-unknown-unknown/release/bounded_authority_verifier_wasm.wasm"
    instrumented = target / "instrumented/wasm32-unknown-unknown/release/bounded_authority_verifier_wasm.wasm"
    host_env.update(BAP_WASM_MODULE=str(release),BAP_WASM_INSTRUMENTED=str(instrumented))
    for variable,folder in [("BAP_WASM_IMPORT_CONTROL","import-control"),("BAP_WASM_MEMORY_CONTROL","memory-control"),("BAP_WASM_TABLE_CONTROL","table-control"),("BAP_WASM_EXPORT_CONTROL","export-control"),("BAP_WASM_FEATURE_CONTROL","feature-control")]:
        host_env[variable]=second_execution["binaries"][folder]["path"]
    def compile_guest(instrument=False):
        require(["cargo","+1.99.1","build","--locked","--release","--target","wasm32-unknown-unknown"],guest,env)
        if instrument:
            control_env=env.copy();control_env["CARGO_TARGET_DIR"]=str(target / "instrumented")
            require(["cargo","+1.99.1","build","--locked","--release","--target","wasm32-unknown-unknown","--features","allocation-instrumentation"],guest,control_env)
    def test(name):
        return command(["cargo","+1.99.1","test","--locked","--lib",name],host,host_env)
    compile_guest(True)
    if builder.sha(release.read_bytes()) != record["artifact_sha256"]:
        raise ValueError("provisional two-path module mismatch; no flag/filter repair permitted")
    instrumented_sha256=builder.sha(instrumented.read_bytes())
    if instrumented_sha256 != second_execution["binaries"]["instrumented"]["sha256"]:
        raise ValueError("separately identified same-path instrumented control differs")
    code,output=test("behavior")
    initial_control = store_blob(ROOT, output.encode())
    if code: raise RuntimeError("real source-isolated baseline failed\n"+output)
    print("PROVISIONAL control: exact source snapshot; real engine baseline passed",flush=True)
    count=0
    # Exact ruled roots, actual files changed one byte with the reported record held constant.
    for relative in ["sdks/rust/Cargo.toml","sdks/rust/src/lib.rs","sdks/rust/wasm/rust-toolchain.toml","sdks/rust/wasm/guest/src/lib.rs"]:
        _ACTIVE = "source-identity:" + relative
        path=second / relative; original=path.read_bytes()
        try:
            path.write_bytes(original+b"\n")
            if other.source_manifest(second)==primary_source: raise RuntimeError("source manifest mutation survived: "+relative)
            code,output=command(["python3","sdks/rust/wasm/build.py","--root",str(second),"--check","--record",str(second_record_path)],second)
            if code==0 or "source_tree_sha256 mismatch" not in output: raise RuntimeError("source identity gate did not observe "+relative+"\n"+output)
        finally: path.write_bytes(original)
        rows.append({"name":_ACTIVE,"source_path":relative,"exit_code":code,"output_sha256":store_blob(ROOT,output.encode())})
        print("source identity: killed "+relative,flush=True);count+=1
    _ACTIVE = "artifact-identity"
    module=second_record_path.parent / "bounded_authority_verifier.wasm"
    original=module.read_bytes()
    try:
        changed=bytearray(original);changed[0]^=1;module.write_bytes(changed)
        code,output=command(["python3","sdks/rust/wasm/build.py","--root",str(second),"--check","--record",str(second_record_path)],second)
        if code==0 or "artifact_sha256 mismatch" not in output:raise RuntimeError("artifact identity mutation survived\n"+output)
    finally:module.write_bytes(original)
    rows.append({"name":_ACTIVE,"exit_code":code,"output_sha256":store_blob(ROOT,output.encode())})
    print("artifact identity: killed substituted module with fixed record",flush=True);count+=1
    for name, field, value, refusal in [("source-commit-identity", "source_commit", "0" * 40, "git source identity unavailable"), ("committed-manifest-identity", "source_tree_sha256", "0" * 64, "committed source manifest mismatch")]:
        _ACTIVE = name
        original = second_record_path.read_bytes()
        try:
            changed = json.loads(original)
            changed[field] = value
            second_record_path.write_bytes(builder.canonical(changed))
            code, output = command(["python3", "sdks/rust/wasm/build.py", "--root", str(second), "--check", "--record", str(second_record_path)], second)
            if code == 0 or refusal not in output: raise RuntimeError(name + " survived or wrong refusal")
        finally: second_record_path.write_bytes(original)
        rows.append({"name": name, "exit_code": code, "output_sha256": store_blob(ROOT, output.encode())})
        print(name + ": killed", flush=True); count += 1
    mutations=[]
    def add(name,file,needle,replacement,test_name,instrument=False):
        mutations.append((name,file,[(needle,replacement)],test_name,instrument))
    gl="sdks/rust/wasm/guest/src/lib.rs"; ga="sdks/rust/wasm/guest/src/abi.rs"; hl="sdks/rust/wasm/host/src/lib.rs"
    add("allocation-before-preflight",gl,"        let result = abi::preflight(route, request)","        let owned_before_preflight=request.to_vec(); std::hint::black_box(&owned_before_preflight);\n        let result = abi::preflight(route, request)","invalid_nested_frames",True)
    add("nonzero-artifact-preflight",ga,"            if digest.iter().all(|b| *b == 0) {","            if false {","raw_widths_tightened_limits",True)
    add("artifact-bytes-override-admission",ga,' || name == "artifact_bytes"',"","raw_widths_tightened_limits",True)
    add("widened-bound-before-allocation",ga,"                || value > max\n","","invalid_nested_frames",True)
    add("compact-json-before-allocation",ga,"    bounds_preflight::compact(grant, &limits)?;\n","","raw_widths_tightened_limits",True)
    add("arguments-before-allocation",ga,"        walk(&mut arg, &limits, 1, &mut 0)?;","        arg.at=arguments.len();","invalid_nested_frames",True)
    add("stale-response-length",gl,"        RESPONSE_LEN = 0;\n        std::ptr::write_bytes(addr_of_mut!(RESPONSE).cast::<u8>(), 0, RESPONSE_SLOT);\n        if ACTIVE || len == 0", "        std::ptr::write_bytes(addr_of_mut!(RESPONSE).cast::<u8>(), 0, RESPONSE_SLOT);\n        if ACTIVE || len == 0", "real_artifact_route_preserves")
    add("untrusted-major-dispatch",gl,"fn call(route: Route, len: u32) -> u32 {","fn call(route: Route, len: u32) -> u32 {\n let route=match route {Route::Grant(m) if !(1..=3).contains(&m)=>Route::Grant(1),Route::Http(m) if !(1..=3).contains(&m)=>Route::Http(1),r=>r};","raw_widths_tightened_limits")
    add("module-hash-binding",hl,"if <[u8; 32]>::from(Sha256::digest(bytes)) != expected_sha256 {","if false {","strict_inventory_and_hash")
    add("ambient-import-admission",hl,"if imports.into_imports().next().is_some() {","if false {","actual_called_import")
    add("extra-table-export-admission",hl,"            _ => return Err(EngineFailure::Inventory),","            ExternType::Table(_) => serde_json::json!({\"kind\":\"table\"}),\n            _ => return Err(EngineFailure::Inventory),","actual_linker_inventory_variants")
    mutations.append(("widened-memory-admission",hl,[("memory.maximum != Some(1024)","memory.maximum.is_none_or(|n|n>2048)"),("m.maximum() == Some(1024)","m.maximum().is_some_and(|n|n<=2048)")],"actual_linker_inventory_variants",False))
    add("growable-table-admission",hl,"                        || table.ty.maximum != Some(table.ty.initial)\n","","actual_linker_inventory_variants")
    add("simd-feature-admission",hl,"    WasmFeatures::FLOATS","    WasmFeatures::SIMD | WasmFeatures::FLOATS","actual_linker_inventory_variants")
    add("fuel-budget-bypass",hl,".set_fuel(if archive.is_some() {\n                self.archive_fuel\n            } else {\n                self.limits.fuel\n            })",".set_fuel(2_000_000_000)","fuel_startup_and_deadline")
    add("memory-limiter-bypass",hl,".memory_size(self.limits.memory_bytes)",".memory_size(MEMORY_MAXIMUM)","fuel_startup_and_deadline")
    add("deadline-bypass",hl,"        let deadline = self.limits.deadline;","        let deadline = Duration::from_secs(3600);","fuel_startup_and_deadline")
    add("native-artifact-fallback",hl,"        match self.execute(abi::Route::Artifact, &frame[..length])? {","        let execution=self.execute(abi::Route::Artifact,&frame[..length]);\n        if execution.is_err(){return Ok(bap::detached_artifact::check_detached_artifact_envelope(credentials,expected));}\n        match execution? {","fuel_startup_and_deadline")
    add("facts-marker-admission",ga,"    if r.byte()? != 0 {","    if { let _=r.byte()?; false } {","real_responses_have_closed")
    add("envelope-marker-admission",ga,"    if r.byte()? != 0 {\n        return Err(Invalid);\n    }\n    r.end()?;","    if { let _=r.byte()?; false } {\n        return Err(Invalid);\n    }\n    r.end()?;","real_responses_have_closed")
    ar="sdks/rust/wasm/guest/src/archive.rs"
    add("archive-allocation-before-length",gl,"        if ACTIVE\n            || archive_len == 0", "        let early=vec![0u8;1]; std::hint::black_box(&early);\n        if ACTIVE\n            || archive_len == 0", "every_raw_route_repeats_the_length_gate_before_allocation",True)
    add("archive-allocation-before-bound",ar,"    if archive.is_empty()", "    let early=archive.to_vec(); std::hint::black_box(&early);\n    if archive.is_empty()", "archive_preflight_refuses_malformed",True)
    add("archive-stale-response-length",gl,"        RESPONSE_LEN = 0;\n        std::ptr::write_bytes(addr_of_mut!(RESPONSE).cast::<u8>(), 0, RESPONSE_SLOT);\n        if ACTIVE\n", "        std::ptr::write_bytes(addr_of_mut!(RESPONSE).cast::<u8>(), 0, RESPONSE_SLOT);\n        if ACTIVE\n", "real_archive_host_preserves_facts")
    add("archive-facts-marker",ar,"    w.byte(0)?;\n", "    w.byte(1)?;\n", "real_archive_host_preserves_facts")
    add("archive-offline-count","sdks/rust/src/v1.rs","let count = parsed.iter().filter(|p| p.offline).count() as i64;", "let count = 0;", "maximum_archive_workloads")
    core=runpy.run_path(str(ROOT / "sdks/rust/tools/detached_artifact_mutations.py"))["MUTATIONS"]
    families={"artifact-binding","format-binding","request-binding","grant-binding","holder-binding","operation-binding","invocation-binding","selector-denial","proof-signature","grant-signature","grant-issued-at","grant-not-before","grant-expiration","proof-old-boundary","proof-future-boundary","nonce-surplus","nonce-challenge","header-type"}
    for name,file,old,new in core:
        if name in families:add("core-"+name,"sdks/rust/"+file,old,new,"certified_routes_agree_inside_engine")
    add("strict-ed25519-gate","sdks/rust/src/ed25519.rs","    if !strict_gate(signature, public_key) {","    if false {","certified_routes_agree_inside_engine")
    add("es256-low-s","sdks/rust/src/es256.rs","    if *s > HALF_N {","    if false {","certified_routes_agree_inside_engine")
    for name,relative,changes,test_name,instrument in mutations:
        _ACTIVE = name
        first_command = len(_AUDIT)
        path=second / relative;original=path.read_text(); changed=original
        for needle,replacement in changes:
            found=changed.count(needle)
            # read_grant and read_envelope have the same marker guard; this mutation targets the first.
            if found != 1 and not (name=="facts-marker-admission" and found==2):
                raise ValueError(name+" exact mutation target count "+str(found))
            changed=changed.replace(needle,replacement,1)
        path.write_text(changed)
        try:
            if not relative.startswith("sdks/rust/wasm/host/"):compile_guest(instrument)
            code,output=test(test_name)
        finally:path.write_text(original)
        output_identity = store_blob(ROOT,output.encode())
        if not relative.startswith("sdks/rust/wasm/host/"):
            compile_guest(instrument)
        if builder.sha(release.read_bytes()) != record["artifact_sha256"]:
            raise ValueError("restored module differs after "+name)
        if builder.sha(instrumented.read_bytes()) != instrumented_sha256:
            raise ValueError("restored instrumented control differs after "+name)
        if code==0 or "test result: FAILED" not in output or "could not compile" in output:
            raise RuntimeError(name+" survived or invalid run\n"+output)
        failures=[line.strip() for line in output.splitlines() if "... FAILED" in line]
        rows.append({"name":name,"source_path":relative,"source_before_sha256":sha(original.encode()),"mutation_sha256":sha(changed.encode()),"command_start":first_command,"command_end":len(_AUDIT),"exit_code":code,"output_sha256":output_identity})
        print(name+": killed; "+"; ".join(failures),flush=True);count+=1
    _ACTIVE = "restored-control"
    compile_guest(True)
    if builder.sha(release.read_bytes()) != record["artifact_sha256"]:raise ValueError("restored guest module differs")
    code,output=test("behavior")
    restored_control = store_blob(ROOT,output.encode())
    if code:raise RuntimeError("restored real-engine baseline failed\n"+output)
    if other.source_manifest(second)!=primary_source or other.wrapper_manifest(second)!=primary_wrapper:
        raise ValueError("second source restoration differs")
    if builder.source_manifest(ROOT)!=primary_source or builder.wrapper_manifest(ROOT)!=primary_wrapper:
        raise ValueError("primary bytes changed during isolated probes")
    if any(Path(path).read_bytes()!=data for path,data in primary_distribution.items()):
        raise ValueError("primary distribution bytes changed during isolated probes")
    validate_receipt(ROOT, args.primary_receipt)
    validate_receipt(second, args.second_receipt)
    if original_harness != sha(harness_manifest(ROOT)) or original_harness != sha(harness_manifest(second)):
        raise ValueError("mutation harness changed during execution")
    if count != len(mutations) + 7:
        raise ValueError("mutation census differs")
    receipt={"kind":"wasm-verifier-mutations","head":head,"record_sha256":sha(record_path.read_bytes()),"record_blob_sha256":store_blob(ROOT,record_path.read_bytes()),"bindings":primary_execution["bindings"],"mutation_harness_sha256":sha(Path(__file__).read_bytes()),"execution_receipts":{"primary":{"path":str(args.primary_receipt),"sha256":sha(args.primary_receipt.read_bytes())},"second":{"path":str(args.second_receipt),"sha256":sha(args.second_receipt.read_bytes())}},"binaries":{"release":{"path":str(release),"sha256":sha(release.read_bytes())},"instrumented":{"path":str(instrumented),"sha256":instrumented_sha256}},"controls":{"primary":primary_execution["binaries"],"second":second_execution["binaries"]},"mutations_killed":count,"mutations":rows,"commands":_AUDIT,"initial_control_sha256":initial_control,"restored_control_sha256":restored_control,"source_restored":True,"primary_bytes_stable":True,"environment":environment}
    validate_mutation_payload(ROOT,receipt)
    data=canonical(receipt)
    path=HERE / "evidence/mutation-executions" / (sha(data)+".json")
    write_once(path,data)
    validate_mutation_receipt(ROOT,path)
    print("MUTATION_RECEIPT "+str(path),flush=True)
    print("real mutation evidence: "+str(count)+" killed; source restored; primary bytes stable; no instrumentation reproducibility claim",flush=True)

if __name__=="__main__":main()
