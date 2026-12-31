"""Lock-backed feature identities for the actual target-filtered normal closure."""
import hashlib
import json
import re
from pathlib import Path
import tomllib


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def normal_ids(metadata):
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    root = metadata["resolve"]["root"]
    if root not in nodes:
        raise ValueError("dependency resolution root missing")
    pending = [root]
    result = set()
    while pending:
        package = pending.pop()
        if package in result:
            continue
        result.add(package)
        for dependency in nodes[package]["deps"]:
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                pending.append(dependency["pkg"])
    return result


def target_matches(expression, target, facts):
    if expression is None:
        return True
    if not expression.startswith("cfg("):
        return expression == target
    tokens = re.findall(r'[A-Za-z_][A-Za-z0-9_]*|"(?:[^"\\]|\\.)*"|[(),=]', expression)
    at = 0
    def parse():
        nonlocal at
        name = tokens[at]; at += 1
        if at < len(tokens) and tokens[at] == "=":
            value = tokens[at+1]; at += 2
            return name + "=" + value in facts
        if at >= len(tokens) or tokens[at] != "(":
            return name in facts
        at += 1
        values = []
        while tokens[at] != ")":
            values.append(parse())
            if tokens[at] == ",": at += 1
            elif tokens[at] != ")": raise ValueError("invalid Cargo target expression")
        at += 1
        if name in {"cfg", "not"} and len(values) != 1:
            raise ValueError("invalid Cargo target predicate arity")
        if name == "cfg": return values[0]
        if name == "not": return not values[0]
        if name == "all": return all(values)
        if name == "any": return any(values)
        raise ValueError("unsupported Cargo target predicate")
    result = parse()
    if at != len(tokens): raise ValueError("Cargo target predicate trailing input")
    return result


def package_identity(root, package, locked):
    source = package["source"]
    entries = [entry for entry in locked if entry["name"] == package["name"] and entry["version"] == package["version"] and entry.get("source") == source]
    if len(entries) != 1:
        raise ValueError("dependency lacks unique lock-backed identity: " + package["name"])
    entry = entries[0]
    if source is None:
        folder = Path(package["manifest_path"]).resolve().parent
        try:
            relative = folder.relative_to(root.resolve()).as_posix()
        except ValueError as error:
            raise ValueError("local dependency is outside the declared repository") from error
        identity = {"kind": "path", "path": relative}
    elif source.startswith(("registry+", "sparse+")):
        checksum = entry.get("checksum")
        if not isinstance(checksum, str) or len(checksum) != 64:
            raise ValueError("registry dependency checksum missing")
        identity = {"kind": "registry", "source": source, "checksum": checksum}
    elif source.startswith("git+"):
        identity = {"kind": "git", "source": source}
    else:
        raise ValueError("dependency source identity unsupported")
    return {"name": package["name"], "version": package["version"], "source": identity, "lock_entry_sha256": hashlib.sha256(canonical(entry)).hexdigest()}


def inventory(root, metadata, lock_path, target, profile, requested_features=(), default_features=True, compiler_output=None, target_dir=None, target_cfg=None, host_target=None, host_cfg=None):
    locked = tomllib.loads(Path(lock_path).read_text())["package"]
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    compiled = validate_artifacts(metadata, compiler_output, target, target_dir, target_cfg, host_target, host_cfg) if compiler_output is not None else None
    if compiled is None:
        raise ValueError("actual compiler feature evidence required")
    result = []
    for identifier in compiled:
        package = package_identity(root, packages[identifier], locked)
        package["features"] = compiled[identifier]
        result.append(package)
    result.sort(key=lambda package: (package["name"].encode(), package["version"].encode(), canonical(package["source"])))
    root_identity = package_identity(root, packages[metadata["resolve"]["root"]], locked)
    return {"target": target, "target_cfg": sorted(target_cfg), "profile": profile, "selection": {"root": root_identity, "default_features": default_features, "requested_features": sorted(requested_features), "resolved_root_features": compiled[metadata["resolve"]["root"]]}, "packages": result}


def validate_artifacts(metadata, compiler_output, target, target_dir, target_cfg, host_target, host_cfg):
    # Cargo metadata unions normal, dev and build-tool feature resolution. Recover
    # the normal unit graph from actual emitted target/proc-macro artifacts and
    # each unit's enabled optional-dependency features, never from that union.
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    packages = {package["id"]: package for package in metadata["packages"]}
    units = {}
    finished = False
    for line in compiler_output.splitlines():
        if not line.strip():
            continue
        message = json.loads(line)
        if message.get("reason") == "build-finished":
            finished = message["success"]
        if message.get("reason") != "compiler-artifact" or message["target"]["kind"] == ["custom-build"]:
            continue
        identifier = message["package_id"]
        kind = "target" if any(Path(filename).is_relative_to(Path(target_dir) / target) for filename in message["filenames"]) else "host"
        features = sorted(message["features"])
        if not set(features) <= set(nodes[identifier]["features"]):
            raise ValueError("actual compiler features exceed locked resolution")
        key = (identifier, kind)
        if key in units and units[key] != features:
            raise ValueError("normal compiler units have conflicting feature selections")
        units[key] = features
    if not finished:
        raise ValueError("successful actual compiler resolution output omitted")
    pending = [(metadata["resolve"]["root"], "target")]
    observed = {}
    visited = set()
    while pending:
        identifier, kind = pending.pop()
        package = packages[identifier]
        if any("proc-macro" in item["kind"] for item in package["targets"]):
            kind = "host"
        key = identifier, kind
        if key in visited:
            continue
        visited.add(key)
        if key not in units:
            raise ValueError("actual normal dependency compiler artifact omitted: " + package["name"])
        enabled = units[key]
        if identifier in observed and observed[identifier] != enabled:
            raise ValueError("normal package has distinct host and target feature sets")
        observed[identifier] = enabled
        optional = set()
        for feature in enabled:
            for value in package["features"].get(feature, []):
                if value.startswith("dep:"):
                    optional.add(value[4:].replace("-", "_"))
                elif "/" in value and "?/" not in value:
                    optional.add(value.split("/", 1)[0].replace("-", "_"))
        facts = host_cfg if kind == "host" else target_cfg
        platform = host_target if kind == "host" else target
        for dependency in nodes[identifier]["deps"]:
            if not any(item["kind"] is None for item in dependency["dep_kinds"]):
                continue
            declarations = [item for item in package["dependencies"] if item["kind"] is None and (item.get("rename") or item["name"]).replace("-", "_") == dependency["name"] and target_matches(item["target"], platform, facts)]
            if not declarations:
                continue
            if all(item["optional"] for item in declarations) and dependency["name"] not in optional:
                continue
            pending.append((dependency["pkg"], kind))
    return observed


def validate_record(root, record, commands):
    from execution_receipts import read_blob
    for scope, metadata_role, build_role, target, profile in [
        ("guest", "guest_metadata", "guest_release", record["compiler"]["target"], "release"),
        ("host", "host_metadata", "host_build", record["compiler"]["host"], "dev"),
    ]:
        meta = [command for command in commands if command["role"] == metadata_role]
        build = [command for command in commands if command["role"] == build_role]
        if len(meta) != 1 or len(build) != 1:
            raise ValueError("dependency feature command evidence missing")
        for command in [meta[0], build[0]]:
            arguments = command["arguments"]
            if command["exit_code"] != 0 or "--locked" not in arguments or "--no-default-features" in arguments or "--features" in arguments:
                raise ValueError("release root/default feature selection differs")
        arguments = meta[0]["arguments"]
        if "--filter-platform" not in arguments or arguments[arguments.index("--filter-platform") + 1] != target:
            raise ValueError("dependency feature target filter differs")
        arguments = build[0]["arguments"]
        if scope == "guest" and ("--target" not in arguments or arguments[arguments.index("--target") + 1] != target or "--release" not in arguments):
            raise ValueError("guest release target/profile differs")
        if scope == "host" and "--release" in arguments:
            raise ValueError("host profile differs")
        metadata = json.loads(read_blob(root, meta[0]["stdout_sha256"]))
        compiler_output = read_blob(root, build[0]["stdout_sha256"]).decode()
        cfg_role = "target_cfg" if scope == "guest" else "host_cfg"
        cfg = next(command for command in commands if command["role"] == cfg_role)
        host_cfg = next(command for command in commands if command["role"] == "host_cfg")
        lock = root / ("sdks/rust/Cargo.lock" if scope == "guest" else "sdks/rust/wasm/host/Cargo.lock")
        actual = inventory(root, metadata, lock, target, profile, compiler_output=compiler_output, target_dir=build[0]["environment"]["CARGO_TARGET_DIR"], target_cfg=read_blob(root, cfg["stdout_sha256"]).decode().splitlines(), host_target=record["compiler"]["host"], host_cfg=read_blob(root, host_cfg["stdout_sha256"]).decode().splitlines())
        if record["dependency_features"][scope] != actual:
            raise ValueError("dependency feature inventory differs")

