"""Tamper the actual generated execution evidence; no backend is replaced."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest

WASM = Path(__file__).resolve().parents[1]
ROOT = Path(os.environ["BAP_WASM_SOURCE_ROOT"]).resolve()
sys.path.insert(0, str(WASM))

def module(name):
    spec = importlib.util.spec_from_file_location(name, WASM / (name + ".py"))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

class ActualExecutionReceipt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receipts = module("execution_receipts")
        cls.features = module("dependency_features")
        cls.path = Path(os.environ["BAP_WASM_EXECUTION_RECEIPT"])
        cls.payload = cls.receipts.validate_receipt(ROOT, cls.path)
        cls.record = json.loads(Path(cls.payload["record_path"]).read_bytes())

    def test_actual_complete_evidence_is_valid(self):
        self.receipts.validate_payload(ROOT, self.payload)
        self.assertGreater(self.payload["summary"]["zero_allocation_cases"], 0)
        self.assertNotEqual(self.payload["binaries"]["release"]["sha256"], self.payload["binaries"]["instrumented"]["sha256"])

    def test_source_record_harness_tools_and_case_bindings_reject_stale_values(self):
        for field in ["record_sha256", "source_tree_sha256", "wrapper_schema_sha256", "harness_sha256", "guest_lock_sha256", "host_lock_sha256", "compiler_sha256", "dependency_features_sha256", "build_sha256", "corpora_sha256", "case_set_sha256"]:
            bad = copy.deepcopy(self.payload)
            bad["bindings"][field] = "0" * 64
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.receipts.validate_payload(ROOT, bad)

    def test_actual_binary_swap_and_control_omission_are_refused(self):
        bad = copy.deepcopy(self.payload)
        bad["binaries"]["release"] = bad["binaries"]["instrumented"]
        with self.assertRaises(ValueError):
            self.receipts.validate_payload(ROOT, bad)
        bad = copy.deepcopy(self.payload)
        del bad["binaries"]["import-control"]
        with self.assertRaises(ValueError):
            self.receipts.validate_payload(ROOT, bad)
        bad = copy.deepcopy(self.payload)
        bad["commands"] = [command for command in bad["commands"] if command["role"] != "behavior"]
        with self.assertRaises(ValueError):
            self.receipts.validate_payload(ROOT, bad)

    def test_missing_control_output_and_changed_count_are_refused(self):
        bad = copy.deepcopy(self.payload)
        command = next(command for command in bad["commands"] if command["role"] == "behavior")
        command["stdout_sha256"] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        with self.assertRaises(ValueError):
            self.receipts.validate_payload(ROOT, bad)
        bad = copy.deepcopy(self.payload)
        bad["summary"]["zero_allocation_cases"] += 1
        with self.assertRaises(ValueError):
            self.receipts.validate_payload(ROOT, bad)

    def test_omitted_and_changed_actual_dependency_features_are_refused(self):
        self.features.validate_record(ROOT, self.record, self.payload["commands"])
        for scope in ["guest", "host"]:
            bad = copy.deepcopy(self.record)
            bad["dependency_features"][scope]["packages"].pop()
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                self.features.validate_record(ROOT, bad, self.payload["commands"])
            bad = copy.deepcopy(self.record)
            bad["dependency_features"][scope]["packages"][0]["features"].append("unexpected-feature")
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                self.features.validate_record(ROOT, bad, self.payload["commands"])

    def test_image_context_and_fuel_counts_are_bound(self):
        bad = copy.deepcopy(self.payload)
        bad["environment"]["image_id"] = "sha256:" + "0" * 64
        with self.assertRaises(ValueError):
            self.receipts.validate_payload(ROOT, bad)
        bad = copy.deepcopy(self.payload)
        bad["summary"]["parity_cases"] += 1
        with self.assertRaises(ValueError):
            self.receipts.validate_payload(ROOT, bad)
        bad = copy.deepcopy(self.payload)
        bad["fuel_metrics"]["sha256"] = bad["allocation_metrics"][0]["sha256"]
        with self.assertRaises(ValueError):
            self.receipts.validate_payload(ROOT, bad)

    def test_content_address_rejects_altered_receipt(self):
        bad = copy.deepcopy(self.payload)
        bad["summary"]["zero_allocation_cases"] += 1
        folder = WASM / "guest/target/receipt-tamper"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / self.path.name
        try:
            path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                self.receipts.validate_receipt(ROOT, path)
        finally:
            path.unlink()

if __name__ == "__main__":
    unittest.main()
