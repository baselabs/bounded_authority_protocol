#!/usr/bin/env python3
"""Pinned Linux build, real-engine checks, and non-circular artifact identity.

Run only in the pinned Linux builder image from an independent checkout. Every compiler subprocess has a finite
 timeout. A second checkout must supply a different Cargo home and target path.
No target/toolchain installation or post-link transformation is performed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tomllib

TOOLCHAIN = "1.99.1"
TARGET = "wasm32-unknown-unknown"
MODULE = "bounded_authority_verifier_wasm.wasm"
FEATURES = ["runtime", "cranelift", "std", "reexport-wasmparser"]
CORPUS_PINS = "sdks/rust/wasm/host/tests/data/corpus-index-digests.json"
_RECORDER = None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    # Records contain only strings, booleans, arrays, objects and safe integers.
    def valid(v):
        if v is None or isinstance(v, (str, bool)):
            return
        if isinstance(v, int) and abs(v) <= 9007199254740991:
            return
        if isinstance(v, list):
            for x in v: valid(x)
            return
        if isinstance(v, dict) and all(isinstance(k, str) and k.isascii() for k in v):
            for x in v.values(): valid(x)
            return
        raise ValueError("record value is outside the canonical record schema")
    valid(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def regular_files(root, starts):
    paths = []
    for start in starts:
        path = root / start
        candidates = path.rglob("*") if path.is_dir() else [path]
        for candidate in candidates:
            relative = candidate.relative_to(root)
            if "target" in relative.parts:
                continue
            if stat.S_ISREG(candidate.lstat().st_mode):
                if "\n" in str(relative) or "\r" in str(relative):
                    raise ValueError("unrepresentable manifest path")
                paths.append(relative)
    return sorted(set(paths), key=lambda p: p.as_posix().encode())


def manifest(root, paths):
    return b"".join(sha((root / p).read_bytes()).encode() + b"  " + p.as_posix().encode() + b"\n" for p in paths)


SOURCE_ROOTS = ["sdks/rust/Cargo.toml", "sdks/rust/Cargo.lock", "sdks/rust/src", "sdks/rust/wasm/rust-toolchain.toml", "sdks/rust/wasm/guest"]


def source_manifest(root):
    return manifest(root, regular_files(root, SOURCE_ROOTS))


def git_output(root, arguments):
    try:
        result = subprocess.run(["git", "-C", str(root), *arguments], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    except subprocess.CalledProcessError:
        raise ValueError("git source identity unavailable") from None
    return result.stdout


def source_commit(root):
    commit = git_output(root, ["rev-parse", "--verify", "HEAD"]).decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid source commit")
    if git_output(root, ["status", "--porcelain", "--untracked-files=all", "--", *SOURCE_ROOTS]):
        raise ValueError("source manifest roots are dirty")
    return commit


def committed_source_manifest(root, commit):
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid source commit")
    entries = git_output(root, ["ls-tree", "-r", commit, "--", *SOURCE_ROOTS]).decode().splitlines()
    names = [entry.split("\t", 1)[1] for entry in entries if entry.split(" ", 1)[0] in ("100644", "100755")]
    names = sorted(name for name in names if "target" not in Path(name).parts)
    if not names:
        raise ValueError("empty committed source manifest")
    return b"".join(sha(git_output(root, ["show", commit + ":" + name])).encode() + b"  " + name.encode() + b"\n" for name in names)


def check_source_commit(root, record):
    commit = record.get("source_commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid source commit")
    if (root / ".git").exists() and sha(committed_source_manifest(root, commit)) != record["source_tree_sha256"]:
        raise ValueError("committed source manifest mismatch")


def wrapper_manifest(root):
    return manifest(root, regular_files(root, ["sdks/rust/wasm/host/src", "sdks/rust/wasm/host/Cargo.toml", "sdks/rust/wasm/host/build.rs", "sdks/rust/wasm/guest/abi.json", "sdks/rust/wasm/build.py", "sdks/rust/wasm/bundle.py", "sdks/rust/wasm/execution_receipts.py", "sdks/rust/wasm/dependency_features.py"]))


def check(root, record_path=None):
    from execution_receipts import RELEASE_FIELDS
    folder = root / "priv/wasm-verifier"
    record_path = Path(record_path) if record_path else folder / "build-record.json"
    raw = record_path.read_bytes()
    record = json.loads(raw)
    if set(record) != RELEASE_FIELDS: raise ValueError("complete frozen release schema differs")
    if raw != canonical(record): raise ValueError("build record is not canonical JCS")
    check_source_commit(root, record)
    for name, actual in {
        "artifact_sha256": sha((record_path.parent / "bounded_authority_verifier.wasm").read_bytes()),
        "source_tree_sha256": sha(source_manifest(root)),
        "wrapper_schema_sha256": sha(wrapper_manifest(root)),
        "guest_lock_sha256": sha((root / "sdks/rust/Cargo.lock").read_bytes()),
        "host_lock_sha256": sha((root / "sdks/rust/wasm/host/Cargo.lock").read_bytes()),
    }.items():
        if record[name] != actual: raise ValueError(name + " mismatch")
    for name, expected in record["corpora"].items():
        if sha((root / name).read_bytes()) != expected:
            raise ValueError("corpus digest mismatch: " + name)
    return record


def render_cargo_diagnostics(output):
    for line in output.splitlines(keepends=True):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            yield line
            continue
        if isinstance(event, dict) and event.get("reason") == "compiler-message":
            message = event.get("message")
            if isinstance(message, dict):
                rendered = message.get("rendered")
                if isinstance(rendered, str) and rendered:
                    yield rendered if rendered.endswith("\n") else rendered + "\n"
                    continue
        yield line


def run(arguments, cwd, env=None, timeout=600, role="auxiliary"):
    print("RUN " + role, flush=True)
    completed = subprocess.run([str(a) for a in arguments], cwd=cwd, env=env, timeout=timeout, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if _RECORDER is not None:
        _RECORDER.command(role, arguments, cwd, env or os.environ, completed)
    if completed.returncode:
        code = completed.returncode
        failure = f"build command failed: {role} (exit code {code}"
        if code < 0:
            try:
                sig = signal.Signals(-code).name
            except ValueError:
                sig = str(-code)
            failure += f", signal {sig}"
        failure += ")"
        print(failure, flush=True)
        print(completed.stderr.decode(errors="replace"), end="", flush=True)
        output = completed.stdout.decode(errors="replace")
        if "--message-format=json" in arguments:
            for line in render_cargo_diagnostics(output):
                print(line, end="", flush=True)
        else:
            print(output, end="", flush=True)
        raise ValueError(failure)
    output = completed.stdout.decode()
    print(completed.stderr.decode(), end="", flush=True)
    print(output, end="", flush=True)
    return output


def lock_versions(root, metadata):
    core = tomllib.loads((root / "sdks/rust/Cargo.lock").read_text())["package"]
    pinned = {}
    for package in core:
        pinned.setdefault(package["name"], set()).add(package["version"])
    graph = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    by_id = {p["id"]: p for p in metadata["packages"]}
    pending = [metadata["resolve"]["root"]]
    seen = set()
    while pending:
        node_id = pending.pop()
        if node_id in seen: continue
        seen.add(node_id)
        package = by_id[node_id]
        if package["name"] in pinned and package["version"] not in pinned[package["name"]]:
            raise ValueError("guest/core lock version mismatch: " + package["name"])
        for dep in graph[node_id]["deps"]:
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                pending.append(dep["pkg"])
    return len(seen)


def build(root, cargo_home, target_dir, output, image_digest, context_path):
    global _RECORDER
    from dependency_features import inventory as feature_inventory, validate_artifacts
    from execution_receipts import Recorder, image_context
    if platform.system() != "Linux":
        raise ValueError("build execution requires the approved Linux worker")
    if os.environ.get("RUSTC_WRAPPER") or os.environ.get("RUSTC_WORKSPACE_WRAPPER"):
        raise ValueError("unruled compiler wrapper refused")
    wasm = root / "sdks/rust/wasm"
    linux_image, environment = image_context(root, context_path, image_digest)
    _RECORDER = Recorder(root)
    commit = source_commit(root)
    original_source = source_manifest(root)
    original_wrapper = wrapper_manifest(root)
    engine_dependency = tomllib.loads((wasm / "host/Cargo.toml").read_text())["dependencies"]["wasmtime"]
    if engine_dependency != {"version": "50.0", "default-features": False, "features": FEATURES}:
        raise ValueError("engine dependency pin/features mismatch")
    cargo_home = cargo_home.resolve()
    target_dir = target_dir.resolve()
    inherited_home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
    if cargo_home == inherited_home:
        raise ValueError("a dedicated Cargo home is required")
    cargo_home.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)
    registry = inherited_home / "registry"
    if not (cargo_home / "registry").exists() and registry.exists():
        shutil.copytree(registry, cargo_home / "registry", symlinks=False)
    env = os.environ.copy()
    for name in list(env):
        if name.startswith("CARGO_PROFILE_") or name == "BAP_WASM_GENERATE":
            del env[name]
    env.update(CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(target_dir), CARGO_BUILD_JOBS="4", CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never")
    version = run(["rustc", "+" + TOOLCHAIN, "-vV"], wasm, env, role="rustc_version")
    compiler = dict(line.split(": ", 1) for line in version.splitlines() if ": " in line)
    if compiler["release"] != TOOLCHAIN:
        raise ValueError("compiler pin mismatch")
    sysroot = Path(run(["rustc", "+" + TOOLCHAIN, "--print", "sysroot"], wasm, env, role="sysroot").strip())
    host_cfg = run(["rustc", "+" + TOOLCHAIN, "--print", "cfg", "--target", compiler["host"]], wasm, env, role="host_cfg").splitlines()
    tool_paths = {"python3": Path(sys.executable), "rustc": sysroot / "bin/rustc", "cargo": sysroot / "bin/cargo", "rust-lld": sysroot / "lib/rustlib" / compiler["host"] / "bin/rust-lld"}
    original_tools = {name: sha(path.read_bytes()) for name, path in tool_paths.items()}
    flags = ["-C", "link-arg=--max-memory=67108864", "--remap-path-prefix=" + str(root) + "=/bap", "--remap-path-prefix=" + str(cargo_home) + "=/cargo", "--remap-path-prefix=" + str(sysroot) + "=/rustc"]
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    env.pop("RUSTFLAGS", None)
    metadata_command = ["cargo", "+" + TOOLCHAIN, "metadata", "--locked", "--format-version=1", "--filter-platform", TARGET]
    metadata = json.loads(run(metadata_command, wasm / "guest", env, role="guest_metadata"))
    packages = lock_versions(root, metadata)
    cfg = run(["rustc", "+" + TOOLCHAIN, "--print", "cfg", "--target", TARGET], wasm, env, role="target_cfg")
    target_features = sorted(line.split('"')[1] for line in cfg.splitlines() if line.startswith("target_feature="))
    built = run(["cargo", "+" + TOOLCHAIN, "build", "--locked", "--release", "--target", TARGET, "--message-format=json"], wasm / "guest", env, role="guest_release")
    guest_features = feature_inventory(root, metadata, root / "sdks/rust/Cargo.lock", TARGET, "release", compiler_output=built, target_dir=target_dir, target_cfg=cfg.splitlines(), host_target=compiler["host"], host_cfg=host_cfg)
    if len(guest_features["packages"]) != packages:
        raise ValueError("normal guest inventory count differs")
    module = target_dir / TARGET / "release" / MODULE
    binary_paths = {"release": module}
    binary_features = {"release": guest_features}
    binary_flags = {"release": {"flags": ["-C link-arg=--max-memory=67108864"], "remapping": {"checkout": "/bap", "cargo_home": "/cargo", "sysroot": "/rustc"}}}
    initial_binary_hashes = {"release": sha(module.read_bytes())}
    host_env = env.copy()
    host_env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags[2:])
    host_metadata = json.loads(run(["cargo", "+" + TOOLCHAIN, "metadata", "--locked", "--format-version=1", "--filter-platform", compiler["host"]], wasm / "host", host_env, role="host_metadata"))
    engine_package = next(package for package in host_metadata["packages"] if package["name"] == "wasmtime")
    engine_features = next(node["features"] for node in host_metadata["resolve"]["nodes"] if node["id"] == engine_package["id"])
    if engine_package["version"] != "50.0.5" or set(engine_features) != set(FEATURES + ["once_cell", "wasmtime-jit-icache-coherence"]):
        raise ValueError("resolved engine feature closure mismatch")
    host_built = run(["cargo", "+" + TOOLCHAIN, "build", "--locked", "--target", compiler["host"], "--bin", "inventory", "--message-format=json"], wasm / "host", host_env, role="host_build")
    host_features = feature_inventory(root, host_metadata, wasm / "host/Cargo.lock", compiler["host"], "dev", compiler_output=host_built, target_dir=target_dir, target_cfg=host_cfg, host_target=compiler["host"], host_cfg=host_cfg)
    inspected = run(["cargo", "+" + TOOLCHAIN, "run", "--locked", "--target", compiler["host"], "--quiet", "--bin", "inventory", "--", module], wasm / "host", host_env, role="inventory")
    inv = json.loads(inspected.strip().splitlines()[-1])
    pins = json.loads((root / CORPUS_PINS).read_text())
    corpora = {}
    for local_name, digest in pins.items():
        name = "sdks/rust/" + local_name
        if sha((root / name).read_bytes()) != digest:
            raise ValueError("corpus pin mismatch " + name)
        corpora[name] = digest
        if local_name.startswith("conformance/priv/conformance/application-profiles/"):
            shipped = local_name.removeprefix("conformance/")
            if sha((root / shipped).read_bytes()) != digest:
                raise ValueError("shipped corpus pin mismatch " + shipped)
            corpora[shipped] = digest
    generated = "sdks/rust/wasm/host/tests/data/maximum-workloads.json"
    corpora[generated] = sha((root / generated).read_bytes())
    archive_fixture = "sdks/rust/wasm/host/tests/data/maximum-archive.json"
    corpora[archive_fixture] = sha((root / archive_fixture).read_bytes())
    metrics = target_dir / "fuel-metrics.json"
    host_env.update(BAP_WASM_MODULE=str(module), BAP_WASM_METRICS=str(metrics))
    run(["cargo", "+" + TOOLCHAIN, "test", "--locked", "--target", compiler["host"], "--lib", "certified_routes_agree_inside_engine"], wasm / "host", host_env, role="parity")
    for feature, directory in [("allocation-instrumentation", "instrumented"), ("inventory-negative-control", "import-control")]:
        control_env = env.copy()
        control_env["CARGO_TARGET_DIR"] = str(target_dir / directory)
        control_metadata = json.loads(run(metadata_command + ["--features", feature], wasm / "guest", control_env, role=directory + "_metadata"))
        emitted = run(["cargo", "+" + TOOLCHAIN, "build", "--locked", "--release", "--target", TARGET, "--features", feature, "--message-format=json"], wasm / "guest", control_env, role=directory + "_build")
        selected = feature_inventory(root, control_metadata, root / "sdks/rust/Cargo.lock", TARGET, "release", [feature], compiler_output=emitted, target_dir=control_env["CARGO_TARGET_DIR"], target_cfg=cfg.splitlines(), host_target=compiler["host"], host_cfg=host_cfg)
        path = target_dir / directory / TARGET / "release" / MODULE
        binary_paths[directory] = path
        binary_features[directory] = selected
        binary_flags[directory] = binary_flags["release"]
        initial_binary_hashes[directory] = sha(path.read_bytes())
    for directory, extra, variable in [
        ("memory-control", ["-C", "link-arg=--max-memory=134217728"], "BAP_WASM_MEMORY_CONTROL"),
        ("table-control", ["-C", "link-arg=--growable-table"], "BAP_WASM_TABLE_CONTROL"),
        ("export-control", ["-C", "link-arg=--export-table"], "BAP_WASM_EXPORT_CONTROL"),
        ("feature-control", ["-C", "target-feature=+simd128"], "BAP_WASM_FEATURE_CONTROL"),
    ]:
        control_env = env.copy()
        control_env["CARGO_TARGET_DIR"] = str(target_dir / directory)
        control_flags = (flags[2:] if directory == "memory-control" else flags) + extra
        control_env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(control_flags)
        emitted = run(["cargo", "+" + TOOLCHAIN, "build", "--locked", "--release", "--target", TARGET, "--message-format=json"], wasm / "guest", control_env, role=directory + "_build")
        validate_artifacts(metadata, emitted, TARGET, control_env["CARGO_TARGET_DIR"], cfg.splitlines(), compiler["host"], host_cfg)
        path = target_dir / directory / TARGET / "release" / MODULE
        binary_paths[directory] = path
        binary_features[directory] = guest_features
        binary_flags[directory] = {"flags": ([] if directory == "memory-control" else ["-C link-arg=--max-memory=67108864"]) + [" ".join(extra)], "remapping": binary_flags["release"]["remapping"]}
        initial_binary_hashes[directory] = sha(path.read_bytes())
        host_env[variable] = str(path)
    host_env.update(BAP_WASM_INSTRUMENTED=str(binary_paths["instrumented"]), BAP_WASM_IMPORT_CONTROL=str(binary_paths["import-control"]), BAP_WASM_ALLOCATION_METRICS=str(target_dir))
    run(["cargo", "+" + TOOLCHAIN, "test", "--locked", "--target", compiler["host"], "--lib", "--", "--skip", "certified_routes_agree_inside_engine"], wasm / "host", host_env, role="behavior")
    fuel = json.loads(metrics.read_text())
    if fuel["budget"] != 395669028 or fuel["maximum_consumed"] > fuel["budget"] or fuel["archive_budget"] != 4 * fuel["archive_maximum_consumed"]:
        raise ValueError("fuel budget mismatch")
    if original_source != source_manifest(root) or original_wrapper != wrapper_manifest(root):
        raise ValueError("source changed during the actual build/check run")
    for name, path in binary_paths.items():
        if sha(path.read_bytes()) != initial_binary_hashes[name]:
            raise ValueError("binary changed during real execution: " + name)
    target_libraries = sorted((sysroot / "lib/rustlib" / TARGET / "lib").glob("*.rlib"))
    target_manifest = b"".join(sha(path.read_bytes()).encode() + b"  " + path.name.encode() + b"\n" for path in target_libraries)
    if not target_libraries:
        raise ValueError("installed target libraries unavailable")
    if original_tools != {name: sha(path.read_bytes()) for name, path in tool_paths.items()}:
        raise ValueError("build tool changed during execution")
    if source_commit(root) != commit:
        raise ValueError("source commit changed during build")
    record = {
        "source_commit": commit,
        "artifact_sha256": initial_binary_hashes["release"], "source_tree_sha256": sha(source_manifest(root)),
        "guest_lock_sha256": sha((root / "sdks/rust/Cargo.lock").read_bytes()), "host_lock_sha256": sha((wasm / "host/Cargo.lock").read_bytes()),
        "wrapper_schema_sha256": sha(wrapper_manifest(root)),
        "compiler": {"release": compiler["release"], "commit_hash": compiler["commit-hash"], "host": compiler["host"], "target": TARGET, "target_features": target_features, "target_libraries_sha256": sha(target_manifest)},
        "build": {"profile": {"opt_level": 3, "lto": True, "codegen_units": 1, "panic": "abort", "debug": False, "strip": "symbols", "incremental": False}, "flags": ["-C link-arg=--max-memory=67108864"], "path_remapping": {"checkout": "/bap", "cargo_home": "/cargo", "sysroot": "/rustc"}, "tools": original_tools, "linux_image": linux_image, "guest_normal_packages": packages},
        "engine": {"name": "Wasmtime", "version": "50.0.5", "default_features": False, "features": FEATURES, "resolved_features": engine_features},
        "dependency_features": {"guest": guest_features, "host": host_features},
        "inventory": inv, "corpora": corpora, "fuel": fuel,
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "bounded_authority_verifier.wasm").write_bytes(module.read_bytes())
    record_path = output / "build-record.json"
    record_path.write_bytes(canonical(record))
    from bundle import generate
    generate(root, record_path, metadata, cargo_home, sysroot, output)
    (target_dir / "source-manifest.txt").write_bytes(source_manifest(root))
    binaries = {name: {"path": str(path), "sha256": initial_binary_hashes[name], "dependency_features": binary_features[name], "build_flags": binary_flags[name]} for name, path in binary_paths.items()}
    receipt = _RECORDER.finish(record_path, binaries, target_dir, environment)
    print("BUILD_RECORD " + sha(canonical(record)) + " MODULE " + record["artifact_sha256"], flush=True)
    print("EXECUTION_RECEIPT " + str(receipt), flush=True)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--record", type=Path)
    parser.add_argument("--execution-receipt", type=Path)
    parser.add_argument("--cargo-home", type=Path)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--build-image-digest")
    parser.add_argument("--build-context", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    if args.execution_receipt:
        from execution_receipts import validate_receipt
        payload = validate_receipt(root, args.execution_receipt)
        print("WASM execution receipt PASS " + payload["bindings"]["record_sha256"])
    elif args.check:
        result = check(root, args.record)
        print("WASM identity PASS " + result["artifact_sha256"] + " " + result["source_tree_sha256"])
    else:
        if not all([args.cargo_home, args.target_dir, args.build_image_digest, args.build_context]):
            parser.error("--cargo-home, --target-dir, --build-image-digest and --build-context are required")
        build(root, args.cargo_home, args.target_dir, args.output or root / "priv/wasm-verifier", args.build_image_digest, args.build_context)


if __name__ == "__main__":
    main()
