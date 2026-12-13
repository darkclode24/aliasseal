import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from infra.build import digest
from service.gate import canonical
from tools.verify import verify


def load(name):
    return json.loads(Path("evidence", name + ".json").read_text(encoding="utf-8"))


class EvidenceTest(unittest.TestCase):
    def test_transcript(self):
        report = load("drill")
        verify(report)
        audit = load("audit")
        self.assertEqual(audit["code_sha256"], digest())
        self.assertEqual(
            audit["gate_log_matches"], sum("decision" in r for r in report["records"])
        )
        self.assertEqual(audit["live_version"], report["records"][-1]["executed"])
        for proof, h, event in zip(
            report["consumed_approvals"],
            audit["approval_hashes"],
            load("trail"),
            strict=True,
        ):
            doc = proof["approval"]
            self.assertEqual(hashlib.sha256(canonical(doc)).hexdigest(), h)
            self.assertEqual(
                (doc["revision"], doc["target"]), (event["revision"], event["version"])
            )

    def test_mutation_breaks_signature(self):
        report = load("drill")
        report["consumed_approvals"][0]["approval"]["target"] = "7"
        with self.assertRaises(InvalidSignature):
            verify(report)

    def test_inconsistent_outcome(self):
        report = load("drill")
        report["records"][-1]["executed"] = "1"
        with self.assertRaises(ValueError):
            verify(report)
