import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml
from cryptography.exceptions import InvalidSignature

from infra.reader import template
from tools.admission import cases
from tools.cluster import charts
from tools.image import review
from tools.receipt import verify

FOLDER = Path("evidence/eks")


class ContainerTest(unittest.TestCase):
    def setUp(self):
        self.record = json.loads((FOLDER / "receipt.json").read_bytes())

    def test_scope_trust_to_one_service_account(self):
        host = "oidc.eks.ap-southeast-3.amazonaws.com/id/test"
        resources = template("https://" + host)["Resources"]
        role = resources["Reader"]["Properties"]
        statement = role["AssumeRolePolicyDocument"]["Statement"][0]
        self.assertEqual(
            statement["Condition"]["StringEquals"],
            {
                host + ":aud": "sts.amazonaws.com",
                host
                + ":sub": "system:serviceaccount:kyverno:kyverno-admission-controller",
            },
        )
        grants = role["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertEqual(
            [g["Action"] for g in grants if g["Resource"] == "*"],
            ["ecr:GetAuthorizationToken"],
        )
        self.assertNotIn("kms:", json.dumps(role))
        self.assertNotIn("ecr:PutImage", json.dumps(role))

    def test_issuer(self):
        with self.assertRaises(ValueError):
            template("https://untrusted.invalid/id/test")

    def test_manifest(self):
        lab = self.record["statement"]["lab"]
        repo = "000000000000.dkr.ecr.ap-southeast-3.amazonaws.com/aliasseal/scrubber"
        key = self.record["public_key_der"]
        manifests = dict(
            charts(
                repo,
                lab["approved"],
                "-----BEGIN PUBLIC KEY-----\n" + key + "\n-----END PUBLIC KEY-----\n",
            )
        )
        runtime, binding, policy = yaml.safe_load_all(manifests["admission"])
        self.assertEqual(runtime["spec"]["failurePolicy"], "Fail")
        self.assertIn("Deny", binding["spec"]["validationActions"])
        self.assertEqual(policy["spec"]["validationActions"], ["Deny"])
        self.assertFalse(policy["spec"]["validationConfigurations"]["mutateDigest"])
        deployment, service = yaml.safe_load_all(manifests["workload"])
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        pod = deployment["spec"]["template"]
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])
        fixtures = cases(pod, repo, lab["unsigned"])
        self.assertEqual(set(fixtures), {row["case"] for row in lab["admission"]})
        for name, (obj, reason) in fixtures.items():
            if name != "approved":
                self.assertNotEqual(obj["spec"], pod["spec"])
                self.assertNotEqual(reason, "accepted")
        self.assertEqual(fixtures["approved"][0]["spec"], pod["spec"])

    def test_altered_decision(self):
        with tempfile.TemporaryDirectory() as path:
            self.record["statement"]["lab"]["admission"][1]["outcome"] = "allow"
            Path(path, "receipt.json").write_text(
                json.dumps(self.record), encoding="utf-8"
            )
            with self.assertRaises(InvalidSignature):
                verify(Path(path))

    def test_altered_inventory(self):
        with tempfile.TemporaryDirectory() as path:
            Path(path, "receipt.json").write_bytes(
                (FOLDER / "receipt.json").read_bytes()
            )
            Path(path, "scrubber.cdx.json").write_bytes(b"{}")
            with self.assertRaisesRegex(RuntimeError, "SBOM digest"):
                verify(Path(path))

    def test_findings_block_publication(self):
        with (
            tempfile.TemporaryDirectory() as path,
            patch("tools.image.BUILD", Path(path)),
        ):
            Path(path, "clean.json").write_text(
                json.dumps(
                    {
                        "Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}],
                        "Metadata": {"OS": {"Family": "alpine"}},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "stop for review"):
                review()
