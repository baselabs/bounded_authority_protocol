"""Fail-closed image references and byte comparisons over the real shipped bundle."""

from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "sdks/rust/wasm/builder"
SPEC = importlib.util.spec_from_file_location("builder_ci", BUILDER / "ci.py")
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)

BUILD_SPEC = importlib.util.spec_from_file_location("wasm_build", BUILDER.parent / "build.py")
build = importlib.util.module_from_spec(BUILD_SPEC)
BUILD_SPEC.loader.exec_module(build)


class BuildFailureDiagnostics(unittest.TestCase):
    def failure_output(self, script, *arguments):
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaisesRegex(ValueError, "build command failed: probe"):
            build.run([sys.executable, "-c", script, *arguments], ROOT, role="probe")
        return output.getvalue()

    def test_silent_failure_reports_exit_status(self):
        self.assertIn("exit code 101", self.failure_output("raise SystemExit(101)"))

    def test_terminated_child_reports_negative_status_and_signal(self):
        output = self.failure_output("import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
        self.assertIn(f"exit code {-signal.SIGTERM}", output)
        self.assertIn("SIGTERM", output)

    def test_failed_json_build_logs_rendered_cargo_diagnostics(self):
        diagnostic = json.dumps({
            "reason": "compiler-message",
            "message": {"rendered": "error[E0063]: missing field\n  --> archive.rs:389:9\n"},
        })
        output = self.failure_output(
            "import sys; print('cargo stdout'); print(sys.argv[2]); "
            "print('cargo stderr', file=sys.stderr); raise SystemExit(101)",
            "--message-format=json",
            diagnostic,
        )
        self.assertIn("error[E0063]: missing field\n  --> archive.rs:389:9\n", output)
        self.assertIn("cargo stdout", output)
        self.assertIn("cargo stderr", output)


class ImageReference(unittest.TestCase):
    def read(self, value):
        with tempfile.TemporaryDirectory(prefix="bap-builder-reference-") as directory:
            path = Path(directory) / "image.ref"
            path.write_text(json.dumps(value))
            return ci.reference(path)

    def test_committed_reference_is_explicitly_pending_or_fully_pinned(self):
        path = BUILDER / "image.ref"
        value = json.loads(path.read_bytes())
        if value["image_ref"] == value["image_id"] == "":
            with self.assertRaisesRegex(ValueError, "pending"):
                ci.reference(path)
        else:
            self.assertEqual(ci.reference(path), value)

    def test_tag_registry_digest_and_image_id_are_all_required(self):
        value = {
            "_comment": "Parser input; no image is pulled by this test.",
            "image_ref": ci.IMAGE + ":rustc-1.99.1-test@sha256:" + "a" * 64,
            "image_id": "sha256:" + "b" * 64,
        }
        self.assertEqual(self.read(value), value)
        for field, bad in [
            ("image_ref", ""), ("image_id", ""),
            ("image_ref", ci.IMAGE + ":rustc-1.99.1-test"),
            ("image_ref", ci.IMAGE + "@sha256:" + "a" * 64),
            ("image_ref", value["image_ref"].replace("ghcr.io/", "example.com/")),
            ("image_ref", value["image_ref"] + "\nimage_id=injected"),
            ("image_ref", value["image_ref"] + " "),
            ("image_ref", 123), ("image_id", "sha256:abc"),
            ("image_id", "sha256:" + "B" * 64), ("image_id", 123),
        ]:
            with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                self.read({**value, field: bad})
        with self.assertRaises(ValueError):
            self.read({**value, "fallback": "forbidden"})


class ActualBundleComparison(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bap-builder-output-")
        self.addCleanup(self.temp.cleanup)
        self.first = Path(self.temp.name) / "first"
        self.second = Path(self.temp.name) / "second"
        for folder in (self.first, self.second):
            shutil.copytree(ROOT / "priv/wasm-verifier", folder)

    def test_identical_real_complete_bundles_pass(self):
        files = ci.compare_outputs(self.first, self.second)
        self.assertTrue(ci.REQUIRED_OUTPUTS <= files.keys())
        self.assertTrue(any(name.startswith("licenses/") for name in files))

    def test_changing_any_output_byte_is_detected(self):
        for name, data in ci.output_files(self.second).items():
            path = self.second / name
            try:
                path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "bytes differ"):
                    ci.compare_outputs(self.first, self.second)
            finally:
                path.write_bytes(data)

    def test_missing_extra_and_empty_files_are_detected(self):
        path = self.second / "THIRD-PARTY-NOTICES"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "bundle missing"):
            ci.compare_outputs(self.first, self.second)
        shutil.copyfile(self.first / path.name, path)
        extra = self.second / "unexpected.txt"
        extra.write_text("unexpected output")
        with self.assertRaisesRegex(ValueError, "file sets differ"):
            ci.compare_outputs(self.first, self.second)
        extra.unlink()
        path.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "empty"):
            ci.compare_outputs(self.first, self.second)

    def test_output_symlinks_are_refused(self):
        (self.second / "linked-output").symlink_to(self.first / "build-record.json")
        with self.assertRaisesRegex(ValueError, "nonregular"):
            ci.compare_outputs(self.first, self.second)


if __name__ == "__main__":
    unittest.main()
