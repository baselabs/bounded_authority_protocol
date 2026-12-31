#!/usr/bin/env python3
"""Controller for the manually dispatched, Docker-only WASM rebuild."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

IMAGE = "ghcr.io/baselabs/bounded_authority_protocol/wasm-builder"
DIGEST = r"sha256:[0-9a-f]{64}"
REFERENCE = re.compile(re.escape(IMAGE) + r":[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}@" + DIGEST)
REQUIRED_OUTPUTS = {
    "bounded_authority_verifier.wasm", "build-record.json",
    "sbom.cdx.json", "THIRD-PARTY-NOTICES",
}


def reference(path):
    value = json.loads(Path(path).read_bytes())
    if set(value) != {"_comment", "image_ref", "image_id"}:
        raise ValueError("image.ref schema differs")
    if not value["image_ref"] or not value["image_id"]:
        raise ValueError(
            "image.ref is pending; dispatch wasm-builder-image on the default branch "
            "and commit its identities first"
        )
    if not isinstance(value["image_ref"], str) or not REFERENCE.fullmatch(value["image_ref"]):
        raise ValueError("image.ref requires the builder's readable tag and registry sha256 digest")
    if not isinstance(value["image_id"], str) or not re.fullmatch(DIGEST, value["image_id"]):
        raise ValueError("image.ref requires the expected Docker image ID")
    return value


def run(command, *, capture=False, timeout=120):
    result = subprocess.run(
        [str(arg) for arg in command], check=True, timeout=timeout,
        stdout=subprocess.PIPE if capture else None,
    )
    return result.stdout.decode().strip() if capture else None


def inspect_image(image_ref, image_id):
    image = json.loads(run(["docker", "image", "inspect", image_ref], capture=True))
    if len(image) != 1 or image[0]["Id"] != image_id:
        raise ValueError("pulled Docker image ID differs from image.ref")
    if image[0]["Os"] != "linux" or image[0]["Architecture"] != "amd64":
        raise ValueError("the builder must be Linux amd64")
    return image


def clean_checkouts(first, second, head):
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("invalid dispatched head SHA")
    if first.is_relative_to(second) or second.is_relative_to(first):
        raise ValueError("two independent checkouts are required")
    git_dirs = []
    for root in (first, second):
        if run(["git", "-C", root, "rev-parse", "HEAD"], capture=True) != head:
            raise ValueError("checkout differs from the dispatched commit")
        if run(["git", "-C", root, "status", "--porcelain", "--untracked-files=all"], capture=True):
            raise ValueError("rebuild checkout is dirty")
        git_dirs.append(run(["git", "-C", root, "rev-parse", "--absolute-git-dir"], capture=True))
    if Path(git_dirs[0]).resolve() == Path(git_dirs[1]).resolve():
        raise ValueError("checkouts share a Git directory")
    if (first / "sdks/rust/src/lib.rs").samefile(second / "sdks/rust/src/lib.rs"):
        raise ValueError("checkouts share source files")


def output_files(folder):
    files = {}
    for path in sorted(folder.rglob("*")):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError("nonregular rebuild output")
        if path.is_file():
            files[path.relative_to(folder).as_posix()] = path.read_bytes()
    if not REQUIRED_OUTPUTS <= files.keys() or not any(name.startswith("licenses/") for name in files):
        raise ValueError("module, record or complete notice bundle missing")
    if any(not data for data in files.values()):
        raise ValueError("empty rebuild output")
    return files


def compare_outputs(first, second):
    files = output_files(first)
    other = output_files(second)
    if files.keys() != other.keys():
        raise ValueError("rebuild output file sets differ")
    for name, data in files.items():
        if data != other[name]:
            raise ValueError("rebuild output bytes differ: " + name)
    return files


def summary(text):
    print(text, flush=True)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as stream:
        stream.write(text + "\n")


def image_summary(image, head):
    if not re.fullmatch(r"[0-9a-f]{40}", head) or image != IMAGE + ":rustc-1.99.1-" + head:
        raise ValueError("builder tag must identify the toolchain and full source commit")
    built = json.loads(run(["docker", "image", "inspect", image], capture=True))[0]
    digests = [ref for ref in built["RepoDigests"] if ref.startswith(IMAGE + "@")]
    if len(digests) != 1:
        raise ValueError("one pushed registry digest required")
    digest = digests[0].split("@", 1)[1]
    # Record the ID a rebuild sees: drop the locally built image, pull the pushed
    # manifest by digest, and read that image's ID under this runner's image store.
    pulled_ref = IMAGE + "@" + digest
    run(["docker", "image", "rm", image])
    run(["docker", "pull", "--platform", "linux/amd64", pulled_ref], timeout=1200)
    pulled = json.loads(run(["docker", "image", "inspect", pulled_ref], capture=True))
    if len(pulled) != 1:
        raise ValueError("the pushed digest must name one image")
    value = {"_comment": "Built by wasm-builder-image at " + head,
             "image_ref": image + "@" + digest, "image_id": pulled[0]["Id"]}
    if not REFERENCE.fullmatch(value["image_ref"]) or not re.fullmatch(DIGEST, value["image_id"]):
        raise ValueError("invalid pushed image identity")
    # The rebuild's own identity check, run on the real pulled image before anything is recorded.
    inspect_image(pulled_ref, value["image_id"])
    summary("Head SHA: `" + head + "`\n\nRegistry digest: `" + digest
            + "`\n\nImage ID after pulling by digest: `" + value["image_id"]
            + "`\n\nCommit these identities to builder/image.ref before rebuilding:\n\n```json\n"
            + json.dumps(value, indent=2) + "\n```")


def build_once(root, work, image_ref, image_id, image):
    # Match image_context's same-path bind, real container hostname and exact
    # Docker exec command. No token, Docker socket or host toolchain is mounted.
    sys.path.insert(0, str(root / "sdks/rust/wasm"))
    import build
    from execution_receipts import harness_manifest

    container = run([
        "docker", "create", "--mount", f"type=bind,source={root},target={root}",
        "--user", f"{os.getuid()}:{os.getgid()}", "--env", f"HOME={work}",
        "--workdir", root, image_ref,
    ], capture=True)
    try:
        run(["docker", "start", container])
        command = [
            "docker", "exec", container, "python3", str(root / "sdks/rust/wasm/build.py"),
            "--root", str(root), "--cargo-home", str(work / "cargo-home"),
            "--target-dir", str(work / "target"), "--output", str(work / "output"),
            "--build-image-digest", image_id, "--build-context", str(work / "context.json"),
        ]
        proof = {
            "container_inspect": json.loads(run(["docker", "container", "inspect", container], capture=True)),
            "image_inspect": image, "root": str(root), "command": command,
            "source_tree_sha256": build.sha(build.source_manifest(root)),
            "harness_sha256": build.sha(harness_manifest(root)),
        }
        (work / "context.json").write_text(json.dumps(proof, sort_keys=True))
        run(command, timeout=2400)
    finally:
        run(["docker", "rm", "--force", container])


def rebuild(args):
    value = reference(args.file)
    first, second = args.first.resolve(), args.second.resolve()
    clean_checkouts(first, second, args.head)
    if (second / "sdks/rust/wasm/builder/image.ref").read_bytes() != args.file.read_bytes():
        raise ValueError("checkout image references differ")
    run(["docker", "pull", value["image_ref"]], timeout=600)
    image = inspect_image(value["image_ref"], value["image_id"])
    # Targets live inside their own checkouts so execution receipts also retain
    # their existing containment guarantees. Each Cargo home starts empty.
    with tempfile.TemporaryDirectory(prefix=".wasm-ci-", dir=first) as a, \
            tempfile.TemporaryDirectory(prefix=".wasm-ci-", dir=second) as b:
        for root, work in ((first, Path(a)), (second, Path(b))):
            build_once(root, work, value["image_ref"], value["image_id"], image)
        files = compare_outputs(Path(a) / "output", Path(b) / "output")
        shutil.copytree(Path(a) / "output", args.artifact)
        hashes = "\n".join(hashlib.sha256(data).hexdigest() + "  " + name for name, data in files.items())
        summary("Head SHA: `" + args.head + "`\n\nTwo independent builds matched every output byte.\n\n```text\n"
                + hashes + "\n```")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    read = commands.add_parser("reference")
    read.add_argument("--file", type=Path, required=True)
    pushed = commands.add_parser("image-summary")
    pushed.add_argument("--image", required=True)
    pushed.add_argument("--head", required=True)
    execute = commands.add_parser("rebuild")
    execute.add_argument("--file", type=Path, required=True)
    execute.add_argument("--first", type=Path, required=True)
    execute.add_argument("--second", type=Path, required=True)
    execute.add_argument("--head", required=True)
    execute.add_argument("--artifact", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "reference":
        value = reference(args.file)
        print("image_ref=" + value["image_ref"] + "\nimage_id=" + value["image_id"])
    elif args.command == "image-summary":
        image_summary(args.image, args.head)
    else:
        rebuild(args)


if __name__ == "__main__":
    main()
