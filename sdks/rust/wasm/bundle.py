"""Deterministic guest-only software and verbatim upstream notice bundle."""
import io
import json
from pathlib import Path
import re
import tarfile
import tomllib
from execution_receipts import builder,canonical,sha
from dependency_features import target_matches

SCOPE="compiler-provided-library-notice-set; exact linked archive members not measured"
PERMITTED={"Apache-2.0","MIT","BSD-3-Clause"}


def normalize_license(value):
    if not isinstance(value,str) or not value.strip():raise ValueError("license declaration required")
    return " ".join(value.replace("/"," OR ").split())


def select_license(value):
    expression=normalize_license(value)
    tokens=re.findall(r"[A-Za-z0-9][A-Za-z0-9.+-]*|[()]",expression)
    if re.sub(r"\s+","",expression)!="".join(tokens):raise ValueError("invalid license expression")
    at=0
    def atom():
        nonlocal at
        if at>=len(tokens):raise ValueError("truncated license expression")
        if tokens[at]=="(":
            at+=1;result=either()
            if at>=len(tokens)or tokens[at]!=")":raise ValueError("unclosed license expression")
            at+=1;return result
        name=tokens[at];at+=1
        if name in {"AND","OR","WITH",")"}:raise ValueError("license operand required")
        if at<len(tokens)and tokens[at]=="WITH":
            at+=1
            if at>=len(tokens)or tokens[at]in{"AND","OR","WITH","(",")"}:raise ValueError("license exception required")
            at+=1;return None
        return name if name in PERMITTED else None
    def both():
        nonlocal at
        left=atom()
        while at<len(tokens)and tokens[at]=="AND":
            at+=1;right=atom();left=(left+" AND "+right)if left and right else None
        return left
    def either():
        nonlocal at
        left=both()
        while at<len(tokens)and tokens[at]=="OR":
            at+=1;right=both();left=left or right
        return left
    result=either()
    if at!=len(tokens)or result is None:raise ValueError("license expression has no permitted distributor choice")
    return result


def package_license(value, source):
    if source["kind"] == "path":
        if value != "Apache-2.0":
            raise ValueError("local license declaration differs")
        return value
    return select_license(value)


def properties(values):
    return [{"name":name,"value":value if isinstance(value,str)else canonical(value).decode()}for name,value in sorted(values.items())]


def values(component):
    props=component["properties"]
    if len({p["name"]for p in props})!=len(props):raise ValueError("duplicate bundle property")
    return {p["name"]:p["value"]for p in props}


def archive_path(package,cargo_home):
    manifest=Path(package["manifest_path"])
    registry=manifest.parent.parent.name
    path=Path(cargo_home)/"registry/cache"/registry/(package["name"]+"-"+package["version"]+".crate")
    if not path.is_file():raise ValueError("actual locked crate archive unavailable: "+package["name"])
    return path


def verify_archive(path,checksum):
    data=Path(path).read_bytes()
    if sha(data)!=checksum:raise ValueError("locked crate archive checksum differs")
    return data


def upstream_files(package,identity,cargo_home,root):
    manifest=Path(package["manifest_path"])
    folder=manifest.parent
    permitted_root=Path(cargo_home)/"registry/src" if identity["source"]["kind"]=="registry" else root
    if not manifest.resolve().is_relative_to(permitted_root.resolve()):raise ValueError("package source escapes its pinned source root")
    if any(p.is_symlink() for p in folder.iterdir() if p.name.upper().startswith(("LICENSE","NOTICE","COPYRIGHT"))):raise ValueError("upstream notice symlink refused")
    candidates={p.name:p.read_bytes()for p in folder.iterdir()if p.is_file()and p.name.upper().startswith(("LICENSE","NOTICE","COPYRIGHT"))}
    if package.get("license_file"):
        path=Path(package["license_file"])
        if not path.is_absolute():path=folder/path
        candidates[path.relative_to(folder).as_posix()]=path.read_bytes()
    candidates["Cargo.toml"]=manifest.read_bytes()
    if identity["source"]["kind"]=="registry":
        archive=verify_archive(archive_path(package,cargo_home),identity["source"]["checksum"])
        prefix=package["name"]+"-"+package["version"]+"/"
        with tarfile.open(fileobj=io.BytesIO(archive),mode="r:gz")as source:
            archive_names={m.name[len(prefix):]:m for m in source.getmembers()if m.name.startswith(prefix)and m.isfile()}
            expected={name for name in archive_names if "/"not in name and name.upper().startswith(("LICENSE","NOTICE","COPYRIGHT"))}
            if package.get("license_file"):
                expected.add(Path(package["license_file"]).name if Path(package["license_file"]).is_absolute()else package["license_file"])
            expected.add("Cargo.toml")
            if set(candidates)!=expected:raise ValueError("actual installed notice roster differs from locked archive")
            for name,data in candidates.items():
                if source.extractfile(archive_names[name]).read()!=data:raise ValueError("installed notice text differs from locked archive")
        provenance={"kind":"cargo-registry-archive","archive_sha256":identity["source"]["checksum"],"package":package["name"],"version":package["version"]}
        return [(name,data,{**provenance,"file":name})for name,data in sorted(candidates.items())]
    # Both local crates share the core's internal notice.
    if not any(name.upper().startswith("LICENSE")for name in candidates):
        if package["license"]!="Apache-2.0":raise ValueError("local license text missing")
        candidates["LICENSE"]=(root/"sdks/rust/LICENSE").read_bytes()
    result=[]
    for name,data in sorted(candidates.items()):
        path=folder/name
        if not path.is_file():path=root/"sdks/rust/LICENSE"
        result.append((name,data,{"kind":"repository","file":path.relative_to(root).as_posix()}))
    return result


def target_library_identity(sysroot,target):
    paths=sorted((sysroot/"lib/rustlib"/target/"lib").glob("*.rlib"))
    if not paths:raise ValueError("pinned target libraries unavailable")
    return sha(b"".join(sha(p.read_bytes()).encode()+b"  "+p.name.encode()+b"\n"for p in paths))


def license_file(name,data,provenance,base):
    suffix=".toml"if name=="Cargo.toml"else".html"if name.endswith(".html")else".txt"
    path=base+"/"+sha(data)+suffix
    return {"path":path,"sha256":sha(data),"upstream":provenance,"purpose":"manifest"if name=="Cargo.toml"else"license"},data


def file_inventory(payload):
    result=[]
    for component in payload["components"]:result.extend(json.loads(values(component)["bap:files"]))
    if len({entry["path"]for entry in result})!=len(result):raise ValueError("duplicate bundle file identity")
    return sorted(result,key=lambda entry:entry["path"])


def notices(payload):
    props=values(payload["metadata"])
    lines=["Third-party notices for bounded_authority_verifier.wasm","", "Module SHA-256: "+props["bap:module_sha256"],"Complete release record SHA-256: "+props["bap:release_record_sha256"],"","Scope: resolved normal Cargo guest dependency closure. Surviving LTO instructions are not separately measured. The Rust library component retains the compiler-provided library notice set; its exact linked archive members are not measured.",""]
    for component in payload["components"]:
        p=values(component);lines.extend([component["name"]+" "+component["version"],"Scope: "+p["bap:scope"]])
        if "bap:publication"in p:lines.extend(["Source: "+json.loads(p["bap:source"])["path"]+" (unpublished local crate)","Source tree SHA-256: "+p["bap:source_tree_sha256"]])
        if "bap:declared_license"in p:lines.extend(["Declared license: "+p["bap:declared_license"],"Selected distributor choice: "+p["bap:selected_license"]])
        for entry in json.loads(p["bap:files"]):lines.append("  "+entry["path"]+"  SHA-256 "+entry["sha256"]+"  upstream "+entry["upstream"]["file"])
        lines.append("")
    return ("\n".join(lines)+"\n").encode()


def expected_bindings(record,record_raw):
    return {"bap:module_sha256":record["artifact_sha256"],"bap:release_record_sha256":sha(record_raw),"bap:source_tree_sha256":record["source_tree_sha256"],"bap:guest_lock_sha256":record["guest_lock_sha256"],"bap:host_lock_sha256":record["host_lock_sha256"],"bap:compiler_sha256":sha(canonical(record["compiler"])),"bap:scope":"normal Cargo guest closure plus compiler-provided Rust library notices; reference-host and build-only crates excluded","bap:bundle_generator_sha256":sha(Path(__file__).read_bytes())}


def generate(root,record_path,metadata,cargo_home,sysroot,output):
    root=Path(root);output=Path(output);sysroot=Path(sysroot)
    raw=Path(record_path).read_bytes();record=builder(root).check(root,record_path)
    if sha((root/"sdks/rust/Cargo.lock").read_bytes())!=record["guest_lock_sha256"]:raise ValueError("actual guest lock differs")
    if target_library_identity(sysroot,record["compiler"]["target"])!=record["compiler"]["target_libraries_sha256"]or sha((sysroot/"bin/rustc").read_bytes())!=record["build"]["tools"]["rustc"]:raise ValueError("actual pinned Rust distribution differs")
    packages={(p["name"],p["version"]):p for p in metadata["packages"]}
    if len(packages)!=len(metadata["packages"]):raise ValueError("ambiguous metadata package name/version identity")
    identifiers={(p["name"],p["version"]):p["id"]for p in metadata["packages"]}
    by_id={p["id"]:p for p in metadata["packages"]};nodes={n["id"]:n for n in metadata["resolve"]["nodes"]}
    inventory=record["dependency_features"]["guest"]
    components=[];files={};refs={};features={}
    for identity in inventory["packages"]:
        key=identity["name"],identity["version"];package=packages[key];ref="urn:sha256:"+identity["lock_entry_sha256"];refs[identifiers[key]]=ref;features[identifiers[key]]=identity["features"]
        entries=[]
        for name,data,provenance in upstream_files(package,identity,Path(cargo_home),root):
            entry,data=license_file(name,data,provenance,"licenses/"+identity["name"]+"/"+identity["lock_entry_sha256"]);entries.append(entry);files[entry["path"]]=data
        declaration=package["license"];normalized=normalize_license(declaration);choice=package_license(declaration,identity["source"])
        component={"type":"library","bom-ref":ref,"name":identity["name"],"version":identity["version"],"purl":"pkg:cargo/"+identity["name"]+"@"+identity["version"],"licenses":[{"expression":normalized}],"properties":properties({"bap:scope":"normal Cargo guest closure","bap:lock_entry_sha256":identity["lock_entry_sha256"],"bap:source":identity["source"],"bap:features":identity["features"],"bap:declared_license":declaration,"bap:selected_license":choice,"bap:files":entries})}
        if identity["source"]["kind"]=="registry":component["hashes"]=[{"alg":"SHA-256","content":identity["source"]["checksum"]}]
        else:
            component.pop("purl")
            component["properties"].extend(properties({"bap:publication":"unpublished-local-crate","bap:source_tree_sha256":record["source_tree_sha256"]}))
            component["properties"].sort(key=lambda p:p["name"])
        components.append(component)
    doc=sysroot/"share/doc/rust";entries=[]
    supplied=[doc/"COPYRIGHT-library.html"]+sorted((doc/"licenses").iterdir())
    for path in supplied:
        if not path.is_file():raise ValueError("nonregular compiler notice source")
        data=path.read_bytes();entry,data=license_file(path.name,data,{"kind":"rust-distribution","file":path.relative_to(sysroot).as_posix()},"licenses/rust-library");entries.append(entry);files[entry["path"]]=data
    rust_ref="urn:sha256:"+record["compiler"]["target_libraries_sha256"]
    components.append({"type":"framework","bom-ref":rust_ref,"name":"Rust standard library","version":record["compiler"]["release"],"licenses":[{"license":{"name":"Compiler-provided library notice set; see retained upstream texts"}}],"properties":properties({"bap:scope":SCOPE,"bap:target_libraries_sha256":record["compiler"]["target_libraries_sha256"],"bap:files":entries})})
    dependencies=[]
    for identifier,ref in refs.items():
        package=by_id[identifier];optional=set()
        for feature in features[identifier]:
            for value in package["features"].get(feature,[]):
                if value.startswith("dep:"):optional.add(value[4:].replace("-","_"))
                elif"/"in value and"?/"not in value:optional.add(value.split("/",1)[0].replace("-","_"))
        children=[]
        for dep in nodes[identifier]["deps"]:
            if dep["pkg"]not in refs or not any(d["kind"]is None for d in dep["dep_kinds"]):continue
            declared=[d for d in package["dependencies"]if d["kind"]is None and(d.get("rename")or d["name"]).replace("-","_")==dep["name"]and target_matches(d["target"],inventory["target"],inventory["target_cfg"])]
            if declared and(not all(d["optional"]for d in declared)or dep["name"]in optional):children.append(refs[dep["pkg"]])
        dependencies.append({"ref":ref,"dependsOn":sorted(set(children))})
    dependencies.extend([{"ref":rust_ref,"dependsOn":[]},{"ref":"urn:sha256:"+record["artifact_sha256"],"dependsOn":sorted([refs[metadata["resolve"]["root"]],rust_ref])}])
    payload={"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"file","bom-ref":"urn:sha256:"+record["artifact_sha256"],"name":"bounded_authority_verifier.wasm","hashes":[{"alg":"SHA-256","content":record["artifact_sha256"]}]},"properties":properties(expected_bindings(record,raw))},"components":sorted(components,key=lambda c:c["bom-ref"]),"dependencies":sorted(dependencies,key=lambda d:d["ref"])}
    notice=notices(payload);payload["metadata"]["properties"].append({"name":"bap:notices_sha256","value":sha(notice)});payload["metadata"]["properties"].sort(key=lambda p:p["name"])
    output.mkdir(parents=True,exist_ok=True)
    for relative,data in files.items():
        path=output/relative;path.parent.mkdir(parents=True,exist_ok=True)
        if path.exists()and path.read_bytes()!=data:raise ValueError("content-addressed notice replacement refused")
        path.write_bytes(data)
    (output/"THIRD-PARTY-NOTICES").write_bytes(notice);(output/"sbom.cdx.json").write_bytes(canonical(payload))
    return validate(root,record_path,output)


def validate_payload(root,record_path,output,payload):
    root=Path(root);output=Path(output);raw=Path(record_path).read_bytes();record=builder(root).check(root,record_path)
    if payload["bomFormat"]!="CycloneDX"or payload["specVersion"]!="1.6":raise ValueError("SBOM format differs")
    props=values(payload["metadata"])
    if any(props.get(k)!=v for k,v in expected_bindings(record,raw).items()):raise ValueError("SBOM complete release binding differs")
    expected={"urn:sha256:"+p["lock_entry_sha256"]:p for p in record["dependency_features"]["guest"]["packages"]}
    rust_ref="urn:sha256:"+record["compiler"]["target_libraries_sha256"]
    components={c["bom-ref"]:c for c in payload["components"]}
    if len(components)!=len(payload["components"])or set(components)!=set(expected)|{rust_ref}:raise ValueError("SBOM normal closure differs")
    entries=file_inventory(payload)
    for entry in entries:
        rel=Path(entry["path"])
        if rel.is_absolute()or".."in rel.parts or not rel.parts or rel.parts[0]!="licenses"or not re.fullmatch(r"[0-9a-f]{64}\.(txt|html|toml)",rel.name):raise ValueError("notice path differs")
        if sha((output/rel).read_bytes())!=entry["sha256"]:raise ValueError("verbatim notice text changed")
    for ref,identity in expected.items():
        component=components[ref];p=values(component)
        if(component["name"],component["version"])!=(identity["name"],identity["version"])or p["bap:scope"]!="normal Cargo guest closure"or json.loads(p["bap:features"])!=identity["features"]or json.loads(p["bap:source"])!=identity["source"]or p["bap:lock_entry_sha256"]!=identity["lock_entry_sha256"]:raise ValueError("SBOM package or lock identity differs")
        own=json.loads(p["bap:files"]);manifests=[e for e in own if e["purpose"]=="manifest"]
        if len(manifests)!=1 or not any(e["purpose"]=="license"for e in own):raise ValueError("package manifest or license omitted")
        manifest=tomllib.loads((output/manifests[0]["path"]).read_text())["package"]
        if(manifest["name"],manifest["version"],manifest["license"])!=(identity["name"],identity["version"],p["bap:declared_license"]):raise ValueError("upstream manifest license declaration differs")
        if component["licenses"]!=[{"expression":normalize_license(manifest["license"])}]or p["bap:selected_license"]!=package_license(manifest["license"],identity["source"]):raise ValueError("SPDX distributor choice differs")
        if identity["source"]["kind"]=="path":
            if "purl" in component or p.get("bap:publication")!="unpublished-local-crate" or p.get("bap:source_tree_sha256")!=record["source_tree_sha256"] or manifest.get("publish") is not False:raise ValueError("local unpublished source identity differs")
        if identity["source"]["kind"]=="registry":
            if component.get("purl")!="pkg:cargo/"+identity["name"]+"@"+identity["version"]:raise ValueError("registry package identity differs")
            checksum=identity["source"]["checksum"]
            if component["hashes"]!=[{"alg":"SHA-256","content":checksum}]or any(e["upstream"]["archive_sha256"]!=checksum for e in own):raise ValueError("SBOM locked archive identity differs")
    rust=components[rust_ref];p=values(rust)
    if rust["name"]!="Rust standard library"or rust["version"]!=record["compiler"]["release"]or p["bap:scope"]!=SCOPE or p["bap:target_libraries_sha256"]!=record["compiler"]["target_libraries_sha256"]:raise ValueError("compiler library notice provenance differs")
    if not any(e["upstream"]["file"]=="share/doc/rust/COPYRIGHT-library.html"for e in json.loads(p["bap:files"])):raise ValueError("compiler library copyright notice omitted")
    deps={d["ref"]:d["dependsOn"]for d in payload["dependencies"]};artifact="urn:sha256:"+record["artifact_sha256"]
    if len(deps)!=len(payload["dependencies"])or set(deps)!=set(components)|{artifact}or any(child not in components for children in deps.values()for child in children):raise ValueError("SBOM dependency graph differs")
    reached=set();pending=list(deps[artifact])
    while pending:
        node=pending.pop()
        if node not in reached:reached.add(node);pending.extend(deps[node])
    if reached!=set(components):raise ValueError("SBOM closure disconnected")
    actual=(output/"THIRD-PARTY-NOTICES").read_bytes()
    if actual!=notices(payload)or sha(actual)!=props["bap:notices_sha256"]:raise ValueError("distribution notices changed")
    paths={p.relative_to(output).as_posix()for p in output.rglob("*")if p.is_file()}
    if paths-{"bounded_authority_verifier.wasm","build-record.json"}!={e["path"]for e in entries}|{"THIRD-PARTY-NOTICES","sbom.cdx.json"}:raise ValueError("notice bundle file roster differs")
    return payload


def validate(root,record_path,output):
    raw=(Path(output)/"sbom.cdx.json").read_bytes();payload=json.loads(raw)
    if raw!=canonical(payload):raise ValueError("SBOM canonical bytes differ")
    return validate_payload(root,record_path,output,payload)


def load_build_material(root,path,record_path):
    from dependency_features import validate_record
    from execution_receipts import read_blob
    root=Path(root);path=Path(path);raw=path.read_bytes()
    if path.name!=sha(raw)+".json"or canonical(json.loads(raw))!=raw:raise ValueError("recorded build material content address differs")
    payload=json.loads(raw);record=builder(root).check(root,record_path)
    if payload["kind"]!="wasm-verifier-execution"or Path(payload["root"]).resolve()!=root.resolve()or payload["bindings"]["record_sha256"]!=sha(Path(record_path).read_bytes()):raise ValueError("recorded build material belongs to another artifact")
    commands=payload["commands"];validate_record(root,record,commands)
    by_role={command["role"]:command for command in commands}
    for role in ["guest_metadata","guest_release","sysroot"]:
        if by_role[role]["exit_code"]:raise ValueError("recorded build material command failed")
    # These are historical build inputs. This loader does not claim that an old
    # complete runtime receipt describes the current packaging/test harness.
    metadata=json.loads(read_blob(root,by_role["guest_metadata"]["stdout_sha256"]))
    cargo_home=Path(by_role["guest_release"]["environment"]["CARGO_HOME"])
    sysroot=Path(read_blob(root,by_role["sysroot"]["stdout_sha256"]).decode().strip())
    return metadata,cargo_home,sysroot,payload


def main():
    import argparse,os,subprocess,sys
    from execution_receipts import harness_manifest,image_context,read_blob,store_blob,write_once
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--record",type=Path)
    parser.add_argument("--build-material",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--build-image-digest",required=True)
    parser.add_argument("--build-context",type=Path,required=True)
    args=parser.parse_args();root=args.root.resolve();record_path=args.record or root/"priv/wasm-verifier/build-record.json";output=args.output or record_path.parent
    record=builder(root).check(root,record_path)
    if args.build_image_digest!=record["build"]["linux_image"]["image_id"]:raise ValueError("bundle build-image differs from release")
    _,context=image_context(root,args.build_context,args.build_image_digest)
    initial_harness=sha(harness_manifest(root));_,cargo_home,_,material=load_build_material(root,args.build_material,record_path)
    env=os.environ.copy();env["CARGO_HOME"]=str(cargo_home);commands=[]
    def run(arguments,cwd):
        result=subprocess.run(arguments,cwd=cwd,env=env,capture_output=True,timeout=120,check=False)
        commands.append({"arguments":arguments,"cwd":str(cwd),"exit_code":result.returncode,"stdout_sha256":store_blob(root,result.stdout),"stderr_sha256":store_blob(root,result.stderr)})
        if result.returncode:
            sys.stderr.buffer.write(result.stderr);result.check_returncode()
        return result.stdout
    sysroot=Path(run(["rustc","+1.99.1","--print","sysroot"],root/"sdks/rust/wasm").decode().strip())
    metadata=json.loads(run(["cargo","+1.99.1","metadata","--locked","--format-version=1","--filter-platform",record["compiler"]["target"]],root/"sdks/rust/wasm/guest"))
    from dependency_features import inventory
    source_commands={command["role"]:command for command in material["commands"]}
    actual=inventory(root,metadata,root/"sdks/rust/Cargo.lock",record["compiler"]["target"],"release",compiler_output=read_blob(root,source_commands["guest_release"]["stdout_sha256"]).decode(),target_dir=source_commands["guest_release"]["environment"]["CARGO_TARGET_DIR"],target_cfg=read_blob(root,source_commands["target_cfg"]["stdout_sha256"]).decode().splitlines(),host_target=record["compiler"]["host"],host_cfg=read_blob(root,source_commands["host_cfg"]["stdout_sha256"]).decode().splitlines())
    if actual!=record["dependency_features"]["guest"]:raise ValueError("fresh guest metadata differs from recorded actual compilation")
    payload=generate(root,record_path,metadata,cargo_home,sysroot,output)
    if sha(harness_manifest(root))!=initial_harness:raise ValueError("bundle harness changed during execution")
    receipt={"kind":"wasm-notice-bundle-execution","root":str(root),"record_sha256":sha(record_path.read_bytes()),"source_tree_sha256":record["source_tree_sha256"],"wrapper_schema_sha256":record["wrapper_schema_sha256"],"packaging_harness_sha256":initial_harness,"recorded_build_material_sha256":sha(args.build_material.read_bytes()),"environment":context,"arguments":sys.argv,"commands":commands,"sbom_sha256":sha((output/"sbom.cdx.json").read_bytes()),"notices_sha256":sha((output/"THIRD-PARTY-NOTICES").read_bytes()),"files":file_inventory(payload)}
    raw=canonical(receipt);path=root/"sdks/rust/wasm/evidence/notice-executions"/(sha(raw)+".json");write_once(path,raw)
    print("BUNDLE_EXECUTION_RECEIPT "+str(path));print("BUNDLE PASS components="+str(len(payload["components"]))+" files="+str(len(file_inventory(payload)))+" sbom="+receipt["sbom_sha256"])


if __name__=="__main__":main()
