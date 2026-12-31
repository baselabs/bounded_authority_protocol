"""Manifest binding over copied real compiler inputs; no compiler or engine is replaced."""
import os
import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest

import build

ROOT = Path(os.environ["BAP_WASM_SOURCE_ROOT"]).resolve()
ROOTS = ["sdks/rust/Cargo.toml", "sdks/rust/src", "sdks/rust/wasm/rust-toolchain.toml", "sdks/rust/wasm/guest"]


class SourceBinding(unittest.TestCase):
    def assert_bound(self, relative, change):
        with tempfile.TemporaryDirectory(prefix="bap-manifest-inputs-") as directory:
            fixture = Path(directory)
            paths = set(build.regular_files(ROOT, ROOTS)) | {Path("sdks/rust/Cargo.lock")}
            for path in paths:
                destination = fixture / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / path, destination)
            before = hashlib.sha256(build.source_manifest(fixture)).digest()
            path = fixture / relative
            original = path.read_bytes()
            modified = change(original)
            self.assertNotEqual(original, modified)
            path.write_bytes(modified)
            after = hashlib.sha256(build.source_manifest(fixture)).digest()
            self.assertNotEqual(before, after, relative + " must be bound by source identity")

    def test_existing_source_root_is_a_positive_instrument_control(self):
        self.assert_bound("sdks/rust/Cargo.toml", lambda value: value.replace(b'version = "0.1.0"', b'version = "0.1.1"', 1))

    def test_core_dependency_lock_is_part_of_source_identity(self):
        def change(value):
            marker = b'checksum = "'
            offset = value.index(marker) + len(marker)
            replacement = b"1" if value[offset:offset + 1] == b"0" else b"0"
            return value[:offset] + replacement + value[offset + 1:]
        self.assert_bound("sdks/rust/Cargo.lock", change)



class CommitBinding(unittest.TestCase):
    def test_real_git_commit_dirty_source_and_tampered_identity(self):
        import subprocess
        with tempfile.TemporaryDirectory(prefix="bap-commit-binding-") as directory:
            clone = Path(directory) / "checkout"
            subprocess.run(["git", "clone", "--config", "maintenance.auto=false", "--config", "gc.auto=0", "--quiet", "--no-hardlinks", str(ROOT), str(clone)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            commit = build.source_commit(clone)
            self.assertRegex(commit, r"^[0-9a-f]{40}$")
            digest = build.sha(build.source_manifest(clone))
            self.assertEqual(build.sha(build.committed_source_manifest(clone, commit)), digest)
            build.check_source_commit(clone, {"source_commit": commit, "source_tree_sha256": digest})
            with self.assertRaises(ValueError):
                build.check_source_commit(clone, {"source_commit": "not-a-commit", "source_tree_sha256": digest})
            with self.assertRaises(ValueError):
                build.check_source_commit(clone, {"source_commit": commit, "source_tree_sha256": "0" * 64})
            source = clone / "sdks/rust/src/lib.rs"
            source.write_bytes(source.read_bytes() + b"\n// dirty source control\n")
            with self.assertRaisesRegex(ValueError, "dirty"):
                build.source_commit(clone)
            package = Path(directory) / "unpacked"
            package.mkdir()
            build.check_source_commit(package, {"source_commit": commit, "source_tree_sha256": digest})

if __name__ == "__main__":
    unittest.main()
