#!/usr/bin/env python3
"""Execute verifier builds in an existing inspected tool container."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from execution_receipts import canonical, harness_manifest, sha, store_blob, write_once
from build import source_manifest

CONTAINER_FORMAT = '{"Id":{{json .Id}},"Image":{{json .Image}},"Config":{"Hostname":{{json .Config.Hostname}},"User":{{json .Config.User}}},"Mounts":{{json .Mounts}},"State":{"Running":{{json .State.Running}}}}'
IMAGE_FORMAT = '{"Id":{{json .Id}},"Os":{{json .Os}},"Architecture":{{json .Architecture}},"RootFS":{{json .RootFS}}}'


def execute(arguments):
    root = arguments.root.resolve()
    if not (root / ".git").exists():
        raise ValueError("existing checkout required")
    env = os.environ.copy()
    env["DOCKER_CONFIG"] = str(arguments.docker_config.resolve())
    def inspect(command):
        result = subprocess.run(command, env=env, capture_output=True, timeout=30, check=False)
        if result.returncode:
            sys.stderr.buffer.write(result.stderr)
            result.check_returncode()
        return json.loads(result.stdout)
    container = inspect(["docker", "inspect", "--format", CONTAINER_FORMAT, arguments.container])
    image = inspect(["docker", "image", "inspect", "--format", IMAGE_FORMAT, arguments.image])
    if not container["State"]["Running"] or container["Image"] != arguments.image or image["Id"] != arguments.image:
        raise ValueError("existing running tool-image identity differs")
    folder = root / "sdks/rust/wasm"
    identity = sha(harness_manifest(root))
    source_identity = sha(source_manifest(root))
    job_identity = sha(canonical({"root": str(root), "container": container["Id"], "image": arguments.image, "harness": identity, "source": source_identity, "operation": arguments.operation, "arguments": arguments.command_arguments}))
    context = folder / "evidence/controller-contexts" / (job_identity + ".json")
    script = folder / {"build": "build.py", "mutations": "mutations.py", "bundle": "bundle.py"}[arguments.operation]
    command = ["docker", "exec", "--workdir", str(folder), arguments.container, "python3", str(script)] + arguments.command_arguments
    if arguments.operation in {"build", "bundle"}:
        command += ["--build-image-digest", arguments.image]
    command += ["--root", str(root), "--build-context", str(context)]
    proof = {"root": str(root), "source_tree_sha256": source_identity, "harness_sha256": identity, "container_inspect": container, "image_inspect": image, "command": command, "container_inspect_format": CONTAINER_FORMAT, "image_inspect_format": IMAGE_FORMAT}
    write_once(context, canonical(proof))
    print("CONTROLLER_OPERATION " + arguments.operation, flush=True)
    result = subprocess.run(command, env=env, capture_output=True, timeout=arguments.timeout, check=False)
    sys.stdout.buffer.write(result.stdout)
    sys.stderr.buffer.write(result.stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    receipt = {"kind": "wasm-controller-execution", "root": str(root), "controller_sha256": sha(Path(__file__).read_bytes()), "harness_sha256": identity, "context_sha256": store_blob(root, canonical(proof)), "arguments": command, "exit_code": result.returncode, "stdout_sha256": store_blob(root, result.stdout), "stderr_sha256": store_blob(root, result.stderr)}
    data = canonical(receipt)
    path = folder / "evidence/controller-executions" / (sha(data) + ".json")
    write_once(path, data)
    print("CONTROLLER_RECEIPT " + str(path), flush=True)
    return result.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--container", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--docker-config", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("operation", choices=["build", "mutations", "bundle"])
    parser.add_argument("command_arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.timeout <= 0 or args.timeout > 7200:
        parser.error("finite timeout between 1 and 7200 seconds required")
    raise SystemExit(execute(args))


if __name__ == "__main__":
    main()
