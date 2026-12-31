"""Validate and tamper actual source-isolated engine mutation receipts."""
import copy
import json
import os
from pathlib import Path
import sys
import unittest

WASM = Path(__file__).resolve().parents[1]
ROOT = Path(os.environ["BAP_WASM_SOURCE_ROOT"]).resolve()
sys.path.insert(0, str(WASM))
import execution_receipts as receipts

class ActualMutationReceipt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = Path(os.environ["BAP_WASM_MUTATION_RECEIPT"])
        cls.payload = receipts.validate_mutation_receipt(ROOT, cls.path)

    def test_actual_mutations_and_restored_controls_are_bound(self):
        receipts.validate_mutation_payload(ROOT, self.payload)
        self.assertEqual(self.payload["mutations_killed"], 45)

    def test_omitted_mutant_changed_count_stale_harness_and_missing_control_are_refused(self):
        for field in ["mutations", "mutations_killed", "mutation_harness_sha256", "restored_control_sha256"]:
            bad = copy.deepcopy(self.payload)
            if field == "mutations": bad[field].pop()
            elif field == "mutations_killed": bad[field] += 1
            else: bad[field] = "0" * 64
            with self.subTest(field=field), self.assertRaises((ValueError, FileNotFoundError)):
                receipts.validate_mutation_payload(ROOT, bad)

    def test_swapped_execution_and_binary_identities_are_refused(self):
        bad = copy.deepcopy(self.payload)
        bad["execution_receipts"]["second"] = bad["execution_receipts"]["primary"]
        with self.assertRaises(ValueError): receipts.validate_mutation_payload(ROOT, bad)
        bad = copy.deepcopy(self.payload)
        bad["binaries"]["instrumented"] = bad["binaries"]["release"]
        with self.assertRaises(ValueError): receipts.validate_mutation_payload(ROOT, bad)

if __name__ == "__main__": unittest.main()
