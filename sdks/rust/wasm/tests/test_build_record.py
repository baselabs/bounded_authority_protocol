"""Real distributed artifact and deterministic source-identity checks."""
import os
import importlib.util
import json
from pathlib import Path
import unittest

WASM = Path(__file__).resolve().parents[1]
ROOT = Path(os.environ["BAP_WASM_SOURCE_ROOT"]).resolve()

class BuildRecord(unittest.TestCase):
    def test_distributed_module_record_and_current_source_are_bound(self):
        spec = importlib.util.spec_from_file_location("build_verifier", WASM / "build.py")
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        record = build.check(ROOT)
        raw = (ROOT / "priv/wasm-verifier/build-record.json").read_bytes()
        self.assertEqual(raw, build.canonical(record))
        self.assertEqual(record["engine"]["version"], "50.0.5")
        self.assertEqual(record["fuel"]["budget"], 395669028)
        self.assertEqual(record["fuel"]["archive_budget"], 4 * record["fuel"]["archive_maximum_consumed"])
        self.assertEqual(len(record), 13)
        self.assertEqual(record["fuel"]["case_count"], 511)
        self.assertEqual(len(record["fuel"]["generated_cases"]), 11)
        self.assertEqual(record["inventory"]["imports"], [])
        self.assertNotIn("allocation_instrumentation", record)
        self.assertNotIn("inventory_controls", record)
        for scope in ["guest", "host"]:
            inventory = record["dependency_features"][scope]
            self.assertTrue(inventory["selection"]["default_features"])
            self.assertEqual(inventory["selection"]["requested_features"], [])
            self.assertGreater(len(inventory["packages"]), 1)
            self.assertTrue(any(package["features"] == [] for package in inventory["packages"]))
            self.assertTrue(all(package["features"] == sorted(package["features"]) for package in inventory["packages"]))
        self.assertTrue(record["build"]["linux_image"]["image_id"].startswith("sha256:"))
        manifest = build.source_manifest(ROOT)
        paths = [line.split(b"  ", 1)[1][:-1] for line in manifest.splitlines(keepends=True)]
        self.assertEqual(paths, sorted(paths))
        self.assertIn(b"sdks/rust/Cargo.toml", paths)
        self.assertIn(b"sdks/rust/src/lib.rs", paths)
        self.assertIn(b"sdks/rust/wasm/rust-toolchain.toml", paths)
        self.assertIn(b"sdks/rust/Cargo.lock", paths)
        self.assertFalse(any(b"target" in path.split(b"/") for path in paths))

class PackagingSource(unittest.TestCase):
    """Focused source/hash controls; not a fresh normal-build receipt."""
    @staticmethod
    def builder():
        spec = importlib.util.spec_from_file_location("packaging_build", WASM / "build.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_successful_build_directly_generates_bundle_after_record_write(self):
        import ast
        tree = ast.parse((WASM / "build.py").read_text())
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build")
        calls = [(i, n.value) for i, n in enumerate(function.body)
                 if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)]
        record_write = next(i for i, c in calls if isinstance(c.func, ast.Attribute)
                            and isinstance(c.func.value, ast.Name) and c.func.value.id == "record_path"
                            and c.func.attr == "write_bytes")
        generate = [(i, c) for i, c in calls if isinstance(c.func, ast.Name) and c.func.id == "generate"]
        self.assertEqual(len(generate), 1, "successful normal build must call the actual bundle generator directly")
        i, call = generate[0]
        self.assertGreater(i, record_write)
        self.assertEqual([ast.unparse(a) for a in call.args],
                         ["root", "record_path", "metadata", "cargo_home", "sysroot", "output"])
        self.assertTrue(any(isinstance(n, ast.ImportFrom) and n.module == "bundle"
                            and any(a.name == "generate" for a in n.names)
                            for n in function.body[:i]))

    def test_wrapper_manifest_detects_bundle_byte_changes_and_restores(self):
        import os
        root = Path(os.environ["BAP_WASM_PACKAGE_ROOT"]).resolve()
        self.assertEqual(root.name, "bap-wasm-repeat", "use only the existing approved mutation path")
        build = self.builder()
        source = build.source_manifest(root)
        before = build.wrapper_manifest(root)
        self.assertIn(b"  sdks/rust/wasm/build.py\n", before)
        for relative in ["sdks/rust/wasm/build.py", "sdks/rust/wasm/bundle.py"]:
            path = root / relative
            original = path.read_bytes()
            try:
                path.write_bytes(original + b"\n# packaging source-identity mutation\n")
                self.assertNotEqual(build.wrapper_manifest(root), before, relative)
                self.assertEqual(build.source_manifest(root), source, "ruled core/guest source roster stays unchanged")
            finally:
                path.write_bytes(original)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(build.wrapper_manifest(root), before)
        self.assertIn(b"  sdks/rust/wasm/bundle.py\n", before)


class ArchiveRecord(unittest.TestCase):
    def test_source_commit_and_archive_route_are_explicit(self):
        record = json.loads((ROOT / "priv/wasm-verifier/build-record.json").read_bytes())
        self.assertTrue("source_commit" in record, "source_commit missing")
        self.assertRegex(record["source_commit"], r"^[0-9a-f]{40}$")
        self.assertIn("archive_budget", record["fuel"])
        exports = record["inventory"]["exports"]
        self.assertTrue(any(entry["name"] == "bap_archive_ptr" for entry in exports))
        self.assertTrue(any(entry["name"] == "bap_verify_offline_anchored_export" for entry in exports))

if __name__ == "__main__":
    unittest.main()
