"""Content-addressed execution evidence bound to the complete release identity."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat

RELEASE_FIELDS = {"source_commit", "artifact_sha256", "source_tree_sha256", "guest_lock_sha256", "host_lock_sha256", "wrapper_schema_sha256", "compiler", "build", "engine", "inventory", "corpora", "fuel", "dependency_features"}
BINARY_ROLES = {"release", "instrumented", "import-control", "memory-control", "table-control", "export-control", "feature-control"}
COMMAND_ROLES = {"rustc_version", "sysroot", "target_cfg", "host_cfg", "guest_metadata", "guest_release", "host_metadata", "host_build", "inventory", "parity", "instrumented_metadata", "instrumented_build", "import-control_metadata", "import-control_build", "memory-control_build", "table-control_build", "export-control_build", "feature-control_build", "behavior"}
BEHAVIOR_TESTS = {"archive_preflight_refuses_malformed_and_tightened_frames_before_allocation", "real_archive_host_preserves_facts_and_refuses_stale_response", "maximum_archive_workloads_fit_real_memory_and_measured_fuel", "strict_inventory_and_hash_identity_use_the_actual_release_module", "real_artifact_route_preserves_exact_facts_and_refuses_stale_outputs", "fuel_startup_and_deadline_failures_are_outer_errors_without_native_fallback", "every_raw_route_repeats_the_length_gate_before_allocation", "invalid_nested_frames_and_refused_bounds_have_zero_real_allocator_calls", "actual_called_import_is_observed_then_refused", "raw_widths_tightened_limits_and_unknown_majors_refuse_before_allocation", "maximum_workload_fixture_contains_only_public_signed_inputs", "unrelated_epoch_ticks_do_not_cancel_another_calls_deadline", "one_wrapper_never_returns_previous_facts_after_real_engine_failures", "actual_linker_inventory_variants_are_observed_then_refused", "real_responses_have_closed_markers_widths_and_exact_eof", 'tagged_binary_arguments_keep_json_byte_limits_for_json', 'reported_features_follow_the_validator_bitset', 'native_valid_compact_depth32_and_nodes4096_execute_inside_guest', 'reviewed_byte_bounds_have_exact_and_tightened_real_route_controls', 'binary_arguments_are_bounded_by_the_frame_on_every_envelope_route'}
ALLOCATION_FILES = {"length-allocations.json", "nested-allocations.json", "route-allocations.json"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def builder(root):
    spec = importlib.util.spec_from_file_location("receipt_build", root / "sdks/rust/wasm/build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_once(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    except FileExistsError:
        if path.read_bytes() != data:
            raise ValueError("immutable evidence replacement refused")
        return
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def store_blob(root, data):
    digest = sha(data)
    write_once(root / "sdks/rust/wasm/evidence/blobs" / (digest + ".blob"), data)
    return digest


def read_blob(root, digest):
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid evidence blob identity")
    data = (root / "sdks/rust/wasm/evidence/blobs" / (digest + ".blob")).read_bytes()
    if sha(data) != digest:
        raise ValueError("evidence output blob changed")
    return data


def harness_manifest(root):
    folder = root / "sdks/rust/wasm"
    paths = [Path("sdks/rust/tools/detached_artifact_mutations.py")]
    for path in folder.rglob("*"):
        relative = path.relative_to(root)
        if any(segment in {"target", "evidence", "__pycache__"} for segment in relative.parts):
            continue
        if any(part.startswith(".env") for part in relative.parts):
            raise ValueError("environment file refused in harness source")
        if path.is_symlink():
            raise ValueError("harness source symlink refused")
        if stat.S_ISREG(path.lstat().st_mode):
            paths.append(relative)
    paths.sort(key=lambda value: value.as_posix().encode())
    return b"".join(sha((root / path).read_bytes()).encode() + b"  " + path.as_posix().encode() + b"\n" for path in paths)


def case_files(root, record):
    result = {}
    for relative, digest in record["corpora"].items():
        path = root / relative
        data = path.read_bytes()
        if sha(data) != digest:
            raise ValueError("corpus identity changed")
        result[relative] = digest
        parsed = json.loads(data)
        if not isinstance(parsed, dict) or "files" not in parsed:
            continue
        for entry in parsed["files"]:
            child = (path.parent / entry["path"]).resolve()
            try:
                name = child.relative_to(root.resolve()).as_posix()
            except ValueError as error:
                raise ValueError("corpus path escapes repository") from error
            actual = sha(child.read_bytes())
            if "sha256" in entry:
                expected = entry["sha256"]
            else:
                encoded = entry["sha256_base64url"]
                expected = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).hex()
            if actual != expected:
                raise ValueError("corpus case file changed")
            result[name] = actual
    return dict(sorted(result.items()))


def image_context(root, proof_path, expected_digest):
    if not re.fullmatch("sha256:[0-9a-f]{64}", expected_digest or ""):
        raise ValueError("actual build-image digest is required")
    raw = Path(proof_path).read_bytes()
    proof = json.loads(raw)
    container = proof["container_inspect"]
    image = proof["image_inspect"]
    if isinstance(container, list):
        if len(container) != 1:
            raise ValueError("one inspected build container required")
        container = container[0]
    if isinstance(image, list):
        if len(image) != 1:
            raise ValueError("one inspected build image required")
        image = image[0]
    if image["Id"] != expected_digest or container["Image"] != expected_digest or image["Os"] != "linux":
        raise ValueError("actual Docker image identity differs")
    if image["Architecture"] != "amd64" or os.uname().machine != "x86_64":
        raise ValueError("build image architecture differs")
    hostname = socket.gethostname()
    if not Path("/.dockerenv").is_file() or hostname != container["Config"]["Hostname"]:
        raise ValueError("build process is outside the inspected container")
    if Path(proof["root"]).resolve() != root.resolve():
        raise ValueError("controller checkout context differs")
    b = builder(root)
    if proof["source_tree_sha256"] != sha(b.source_manifest(root)) or proof["harness_sha256"] != sha(harness_manifest(root)):
        raise ValueError("controller source or harness context changed")
    mounted = False
    for mount in container["Mounts"]:
        if mount.get("Type") != "bind" or mount.get("Source") != mount.get("Destination"):
            continue
        try:
            root.resolve().relative_to(Path(mount["Destination"]).resolve())
            mounted = True
        except ValueError:
            pass
    if not mounted:
        raise ValueError("same-path checkout mount not observed")
    command = proof["command"]
    if not isinstance(command, list) or len(command) < 3 or Path(command[0]).name != "docker" or command[1] != "exec":
        raise ValueError("controller Docker execution context missing")
    import sys
    entrypoint = Path(sys.argv[0]).name
    if entrypoint not in {Path(argument).name for argument in command if isinstance(argument, str)}:
        raise ValueError("controller execution entrypoint differs")
    return {"image_id": expected_digest, "digest_kind": "docker-image-id", "architecture": image["Architecture"], "os_release_sha256": sha(Path("/etc/os-release").read_bytes())}, {"proof_blob_sha256": store_blob(root, raw), "runtime": {"hostname": hostname, "uid": os.getuid(), "docker_environment_observed": True}, "image_id": expected_digest}


def passed_tests(output):
    return {line[5:].rsplit(" ... ", 1)[0].split("::")[-1] for line in output.splitlines() if line.startswith("test ") and line.endswith(" ... ok")}


def expected_bindings(root, record, record_raw, allocations):
    b = builder(root)
    files = case_files(root, record)
    return {"record_sha256": sha(record_raw), "source_tree_sha256": sha(b.source_manifest(root)), "wrapper_schema_sha256": sha(b.wrapper_manifest(root)), "harness_sha256": sha(harness_manifest(root)), "guest_lock_sha256": sha((root / "sdks/rust/Cargo.lock").read_bytes()), "host_lock_sha256": sha((root / "sdks/rust/wasm/host/Cargo.lock").read_bytes()), "compiler_sha256": sha(canonical(record["compiler"])), "dependency_features_sha256": sha(canonical(record["dependency_features"])), "build_sha256": sha(canonical(record["build"])), "corpora_sha256": sha(canonical(record["corpora"])), "case_set_sha256": sha(canonical({"files": files, "allocation_cases": allocations, "fuel": record["fuel"]}))}


def validate_payload(root, payload):
    from dependency_features import validate_record
    if payload["kind"] != "wasm-verifier-execution" or Path(payload["root"]).resolve() != root.resolve():
        raise ValueError("execution receipt context differs")
    record_path = Path(payload["record_path"])
    try:
        record_path.resolve().relative_to(root.resolve())
    except ValueError as error:
        raise ValueError("execution record is outside this checkout") from error
    record_raw = record_path.read_bytes()
    record = json.loads(record_raw)
    if set(record) != RELEASE_FIELDS or record_raw != canonical(record):
        raise ValueError("complete frozen release schema differs")
    if read_blob(root, payload["record_blob_sha256"]) != record_raw:
        raise ValueError("complete release record changed")
    b = builder(root)
    b.check(root, record_path)
    if set(payload["binaries"]) != BINARY_ROLES:
        raise ValueError("required control binary omitted")
    for role, binary in payload["binaries"].items():
        try:
            Path(binary["path"]).resolve().relative_to(root.resolve())
        except ValueError as error:
            raise ValueError("execution binary is outside this checkout") from error
        if sha(Path(binary["path"]).read_bytes()) != binary["sha256"]:
            raise ValueError("actual execution binary changed: " + role)
    if payload["binaries"]["release"]["sha256"] != record["artifact_sha256"]:
        raise ValueError("execution release binary swapped")
    if payload["binaries"]["instrumented"]["sha256"] == record["artifact_sha256"]:
        raise ValueError("instrumented build not separately identified")
    commands = payload["commands"]
    roles = [command["role"] for command in commands]
    if any(roles.count(role) != 1 for role in COMMAND_ROLES):
        raise ValueError("required execution output omitted")
    for command in commands:
        if command["exit_code"] != 0:
            raise ValueError("execution command failed")
        read_blob(root, command["stdout_sha256"])
        read_blob(root, command["stderr_sha256"])
    behavior = next(command for command in commands if command["role"] == "behavior")
    output = read_blob(root, behavior["stdout_sha256"]).decode()
    if not BEHAVIOR_TESTS <= passed_tests(output) or "test result: ok." not in output:
        raise ValueError("mandatory real control output omitted")
    parity = next(command for command in commands if command["role"] == "parity")
    if "certified_routes_agree_inside_engine_with_exact_facts_and_measured_fuel" not in passed_tests(read_blob(root, parity["stdout_sha256"]).decode()):
        raise ValueError("real in-engine parity output omitted")
    metrics = payload["allocation_metrics"]
    if {metric["name"] for metric in metrics} != ALLOCATION_FILES:
        raise ValueError("allocation case-set output omitted")
    allocations = {}
    for metric in metrics:
        data = Path(metric["path"]).read_bytes()
        if sha(data) != metric["sha256"] or read_blob(root, metric["sha256"]) != data:
            raise ValueError("allocation output changed")
        count = json.loads(data)["case_count"]
        if type(count) is not int or count <= 0 or count != metric["case_count"]:
            raise ValueError("allocation count differs")
        allocations[metric["name"]] = count
    fuel_metric = payload["fuel_metrics"]
    fuel_data = Path(fuel_metric["path"]).read_bytes()
    if sha(fuel_data) != fuel_metric["sha256"] or read_blob(root, fuel_metric["sha256"]) != fuel_data or json.loads(fuel_data) != record["fuel"]:
        raise ValueError("actual fuel measurement differs")
    if payload["summary"]["parity_cases"] != record["fuel"]["case_count"]:
        raise ValueError("parity summary count differs")
    if payload["summary"]["zero_allocation_cases"] != sum(allocations.values()):
        raise ValueError("allocation summary count differs")
    if payload["bindings"] != expected_bindings(root, record, record_raw, allocations):
        raise ValueError("source record harness tool feature or case binding stale")
    validate_record(root, record, commands)
    validate_controls(root, record, payload)
    proof = json.loads(read_blob(root, payload["environment"]["proof_blob_sha256"]))
    container = proof["container_inspect"]
    image = proof["image_inspect"]
    if isinstance(container, list): container = container[0]
    if isinstance(image, list): image = image[0]
    identity = record["build"]["linux_image"]["image_id"]
    if container["Image"] != identity or image["Id"] != identity or payload["environment"]["image_id"] != identity:
        raise ValueError("execution build-image binding differs")
    if Path(proof["root"]).resolve() != root.resolve() or proof["source_tree_sha256"] != payload["bindings"]["source_tree_sha256"] or proof["harness_sha256"] != payload["bindings"]["harness_sha256"]:
        raise ValueError("execution controller source context differs")
    command = proof["command"]
    expected_entry = str(root / "sdks/rust/wasm/build.py")
    if not isinstance(command, list) or len(command) < 7 or command[:2] != ["docker", "exec"] or expected_entry not in command or "--build-image-digest" not in command or command[command.index("--build-image-digest")+1] != identity:
        raise ValueError("execution controller command differs")
    if not any(mount.get("Type") == "bind" and mount.get("Source") == mount.get("Destination") and root.resolve().is_relative_to(Path(mount["Destination"]).resolve()) for mount in container["Mounts"]):
        raise ValueError("execution checkout mount differs")
    runtime = payload["environment"]["runtime"]
    if not runtime["docker_environment_observed"] or runtime["hostname"] != container["Config"]["Hostname"]:
        raise ValueError("execution runtime context differs")
    return payload



def validate_controls(root, record, payload):
    from dependency_features import inventory, validate_artifacts
    commands = {command["role"]: command for command in payload["commands"]}
    output = read_blob(root, commands["rustc_version"]["stdout_sha256"]).decode()
    version = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    for actual, expected in [("release", "release"), ("commit-hash", "commit_hash"), ("host", "host")]:
        if version[actual] != record["compiler"][expected]:
            raise ValueError("actual compiler identity differs")
    cfg = read_blob(root, commands["target_cfg"]["stdout_sha256"]).decode()
    enabled = sorted(line.split('"')[1] for line in cfg.splitlines() if line.startswith("target_feature="))
    if enabled != record["compiler"]["target_features"]:
        raise ValueError("actual target feature inventory differs")
    sysroot = read_blob(root, commands["sysroot"]["stdout_sha256"]).decode().strip()
    inventory_output = read_blob(root, commands["inventory"]["stdout_sha256"]).decode()
    if json.loads(inventory_output.strip().splitlines()[-1]) != record["inventory"]:
        raise ValueError("actual release inventory differs")
    for role, binary in payload["binaries"].items():
        behavior_env = commands["behavior"]["environment"]
        variable = {"release": "BAP_WASM_MODULE", "instrumented": "BAP_WASM_INSTRUMENTED", "import-control": "BAP_WASM_IMPORT_CONTROL", "memory-control": "BAP_WASM_MEMORY_CONTROL", "table-control": "BAP_WASM_TABLE_CONTROL", "export-control": "BAP_WASM_EXPORT_CONTROL", "feature-control": "BAP_WASM_FEATURE_CONTROL"}[role]
        if behavior_env.get(variable) != binary["path"]:
            raise ValueError("tested control binary selection differs")
        build_role = "guest_release" if role == "release" else role + "_build"
        command = commands[build_role]
        environment = command["environment"]
        remaps = ["--remap-path-prefix=" + str(root) + "=/bap", "--remap-path-prefix=" + environment["CARGO_HOME"] + "=/cargo", "--remap-path-prefix=" + sysroot + "=/rustc"]
        flags = ["-C", "link-arg=--max-memory=67108864"] + remaps
        declared = {"flags": ["-C link-arg=--max-memory=67108864"], "remapping": {"checkout": "/bap", "cargo_home": "/cargo", "sysroot": "/rustc"}}
        feature = {"instrumented": "allocation-instrumentation", "import-control": "inventory-negative-control"}.get(role)
        if role == "memory-control":
            flags = remaps + ["-C", "link-arg=--max-memory=134217728"]
            declared["flags"] = ["-C link-arg=--max-memory=134217728"]
        for control, extra in [("table-control", "link-arg=--growable-table"), ("export-control", "link-arg=--export-table"), ("feature-control", "target-feature=+simd128")]:
            if role == control:
                flags += ["-C", extra]
                declared["flags"].append("-C " + extra)
        if environment["CARGO_ENCODED_RUSTFLAGS"].split("\x1f") != flags or binary["build_flags"] != declared:
            raise ValueError("actual binary compiler flags differ")
        arguments = command["arguments"]
        if "--no-default-features" in arguments or (feature and ("--features" not in arguments or arguments[arguments.index("--features") + 1] != feature)) or (not feature and "--features" in arguments):
            raise ValueError("actual control feature selection differs")
        metadata_role = role + "_metadata" if feature else "guest_metadata"
        metadata = json.loads(read_blob(root, commands[metadata_role]["stdout_sha256"]))
        compiler_output = read_blob(root, command["stdout_sha256"]).decode()
        actual = inventory(root, metadata, root / "sdks/rust/Cargo.lock", record["compiler"]["target"], "release", [feature] if feature else [], compiler_output=compiler_output, target_dir=environment["CARGO_TARGET_DIR"], target_cfg=cfg.splitlines(), host_target=record["compiler"]["host"], host_cfg=read_blob(root, commands["host_cfg"]["stdout_sha256"]).decode().splitlines())
        if binary["dependency_features"] != actual:
            raise ValueError("actual control dependency features differ")



def validate_receipt(root, path):
    path = Path(path)
    raw = path.read_bytes()
    if path.name != sha(raw) + ".json":
        raise ValueError("immutable receipt content address differs")
    payload = json.loads(raw)
    if canonical(payload) != raw:
        raise ValueError("execution receipt not canonical")
    return validate_payload(root, payload)


class Recorder:
    def __init__(self, root):
        self.root = root
        b = builder(root)
        self.initial = (sha(b.source_manifest(root)), sha(b.wrapper_manifest(root)), sha(harness_manifest(root)))
        self.commands = []

    def command(self, role, arguments, cwd, env, result):
        selected = {key: env[key] for key in ["CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_ENCODED_RUSTFLAGS", "CARGO_INCREMENTAL", "BAP_WASM_MODULE", "BAP_WASM_INSTRUMENTED", "BAP_WASM_IMPORT_CONTROL", "BAP_WASM_MEMORY_CONTROL", "BAP_WASM_TABLE_CONTROL", "BAP_WASM_EXPORT_CONTROL", "BAP_WASM_FEATURE_CONTROL", "BAP_WASM_METRICS", "BAP_WASM_ALLOCATION_METRICS"] if key in env}
        self.commands.append({"role": role, "arguments": list(map(str, arguments)), "cwd": str(cwd), "environment": selected, "exit_code": result.returncode, "stdout_sha256": store_blob(self.root, result.stdout), "stderr_sha256": store_blob(self.root, result.stderr)})

    def finish(self, record_path, binaries, target, environment):
        root = self.root
        b = builder(root)
        if self.initial != (sha(b.source_manifest(root)), sha(b.wrapper_manifest(root)), sha(harness_manifest(root))):
            raise ValueError("build/test harness or source changed during execution")
        raw = record_path.read_bytes()
        record = json.loads(raw)
        metrics = []
        allocations = {}
        for name in sorted(ALLOCATION_FILES):
            path = target / name
            data = path.read_bytes()
            count = json.loads(data)["case_count"]
            allocations[name] = count
            metrics.append({"name": name, "path": str(path), "sha256": store_blob(root, data), "case_count": count})
        payload = {"kind": "wasm-verifier-execution", "root": str(root), "record_path": str(record_path), "record_blob_sha256": store_blob(root, raw), "bindings": expected_bindings(root, record, raw, allocations), "binaries": binaries, "allocation_metrics": metrics, "fuel_metrics": {"path": str(target / "fuel-metrics.json"), "sha256": store_blob(root, (target / "fuel-metrics.json").read_bytes())}, "commands": self.commands, "summary": {"zero_allocation_cases": sum(allocations.values()), "parity_cases": record["fuel"]["case_count"]}, "environment": environment}
        validate_payload(root, payload)
        data = canonical(payload)
        path = root / "sdks/rust/wasm/evidence/executions" / (sha(data) + ".json")
        write_once(path, data)
        validate_receipt(root, path)
        return path


def mutation_names():
    names = {"source-identity:" + path for path in ["sdks/rust/Cargo.toml", "sdks/rust/src/lib.rs", "sdks/rust/wasm/rust-toolchain.toml", "sdks/rust/wasm/guest/src/lib.rs"]}
    names.update({"artifact-identity", "source-commit-identity", "committed-manifest-identity", "archive-allocation-before-length", "archive-allocation-before-bound", "archive-stale-response-length", "archive-facts-marker", "archive-offline-count"})
    names.update({"allocation-before-preflight", "nonzero-artifact-preflight", "artifact-bytes-override-admission", "widened-bound-before-allocation", "compact-json-before-allocation", "arguments-before-allocation", "stale-response-length", "untrusted-major-dispatch", "module-hash-binding", "ambient-import-admission", "extra-table-export-admission", "widened-memory-admission", "growable-table-admission", "simd-feature-admission", "fuel-budget-bypass", "memory-limiter-bypass", "deadline-bypass", "native-artifact-fallback", "facts-marker-admission", "envelope-marker-admission", "strict-ed25519-gate", "es256-low-s"})
    names.update("core-" + name for name in {"artifact-binding", "format-binding", "request-binding", "grant-binding", "holder-binding", "operation-binding", "invocation-binding", "selector-denial", "proof-signature", "grant-signature", "grant-issued-at", "grant-not-before", "grant-expiration", "proof-old-boundary", "proof-future-boundary", "nonce-surplus", "nonce-challenge", "header-type"})
    return names


def validate_mutation_payload(root, payload):
    if payload["kind"] != "wasm-verifier-mutations":
        raise ValueError("mutation receipt kind differs")
    executions = {}
    for role in ["primary", "second"]:
        descriptor = payload["execution_receipts"][role]
        path = Path(descriptor["path"])
        raw = path.read_bytes()
        if sha(raw) != descriptor["sha256"]:
            raise ValueError("mutation execution receipt changed")
        actual_root = Path(json.loads(raw)["root"])
        if (role == "primary") != (actual_root.resolve() == root.resolve()):
            raise ValueError("mutation checkout identities swapped")
        executions[role] = validate_receipt(actual_root, path)
    primary, second = executions["primary"], executions["second"]
    if primary["bindings"]["record_sha256"] != second["bindings"]["record_sha256"] or payload["record_sha256"] != primary["bindings"]["record_sha256"] or payload["record_blob_sha256"] != payload["record_sha256"]:
        raise ValueError("mutation complete release record differs")
    read_blob(root, payload["record_blob_sha256"])
    if payload["bindings"] != primary["bindings"] or payload["mutation_harness_sha256"] != sha((root / "sdks/rust/wasm/mutations.py").read_bytes()):
        raise ValueError("mutation harness source or record binding stale")
    if payload["controls"] != {role: execution["binaries"] for role, execution in executions.items()}:
        raise ValueError("mutation control binary identities differ")
    if not payload["source_restored"] or not payload["primary_bytes_stable"]:
        raise ValueError("mutation source restoration absent")
    for role, binary in payload["binaries"].items():
        if sha(Path(binary["path"]).read_bytes()) != binary["sha256"] or binary["sha256"] != second["binaries"][role]["sha256"]:
            raise ValueError("mutation restored binary differs")
    if set(payload["binaries"]) != {"release", "instrumented"}:
        raise ValueError("mutation restored binary omitted")
    names = mutation_names()
    rows = payload["mutations"]
    if len(rows) != len(names) or {row["name"] for row in rows} != names or payload["mutations_killed"] != len(names):
        raise ValueError("mutation census differs")
    commands = payload["commands"]
    for command in commands:
        read_blob(root, command["output_sha256"])
    for row in rows:
        output = read_blob(root, row["output_sha256"]).decode()
        if row["exit_code"] == 0 or not any(command["context"] == row["name"] and command["exit_code"] == row["exit_code"] and command["output_sha256"] == row["output_sha256"] for command in commands):
            raise ValueError("mutation failed command evidence absent")
        if row["name"].startswith("source-identity:"):
            if "source_tree_sha256 mismatch" not in output:
                raise ValueError("source mutation did not observe protected identity")
        elif row["name"] == "artifact-identity":
            if "artifact_sha256 mismatch" not in output:
                raise ValueError("artifact mutation did not observe protected identity")
        elif row["name"] in {"source-commit-identity", "committed-manifest-identity"}:
            expected = {"source-commit-identity": "git source identity unavailable", "committed-manifest-identity": "committed source manifest mismatch"}[row["name"]]
            if expected not in output:
                raise ValueError("record mutation did not observe committed identity")
        elif "test result: FAILED" not in output or "could not compile" in output:
            raise ValueError("mutation lacks actual engine test RED")
    for field in ["initial_control_sha256", "restored_control_sha256"]:
        output = read_blob(root, payload[field]).decode()
        if not BEHAVIOR_TESTS <= passed_tests(output) or "test result: ok." not in output or not any(command["exit_code"] == 0 and command["output_sha256"] == payload[field] for command in commands):
            raise ValueError("mutation real engine control output absent")
    proof = json.loads(read_blob(root, payload["environment"]["proof_blob_sha256"]))
    if proof["source_tree_sha256"] != primary["bindings"]["source_tree_sha256"] or proof["harness_sha256"] != primary["bindings"]["harness_sha256"] or str(root / "sdks/rust/wasm/mutations.py") not in proof["command"]:
        raise ValueError("mutation controller source or command differs")
    return payload


def validate_mutation_receipt(root, path):
    path = Path(path)
    raw = path.read_bytes()
    if path.name != sha(raw) + ".json" or canonical(json.loads(raw)) != raw:
        raise ValueError("immutable mutation receipt content address differs")
    return validate_mutation_payload(root, json.loads(raw))
