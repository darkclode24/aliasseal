import base64
import os
import unittest
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError

from service import gate
from workload import baseline, release


class GateTest(unittest.TestCase):
    def setUp(self):
        self.alias = {
            "AliasArn": "demo:live",
            "RevisionId": "abc",
            "FunctionVersion": "1",
        }
        self.config = {
            "Version": "2",
            "CodeSha256": "A" * 43 + "=",
            "Runtime": "python3.12",
            "Handler": "index.handler",
            "Role": "scrubber",
        }
        self.doc = {
            "issued": 10,
            "expires": 20,
            "action": "promote",
            "source": "1",
            "target": "2",
            "revision": "abc",
            "audience": gate.audience("demo:live"),
            "sha256": self.config["CodeSha256"],
        }
        self.event = {
            "approval": self.doc,
            "signature": base64.b64encode(bytes(70)).decode(),
        }
        self.kms = Mock()
        self.kms.verify.return_value = {"SignatureValid": True}
        self.client = Mock()
        self.client.get_alias.return_value = self.alias
        self.client.get_function_configuration.return_value = self.config
        self.client.update_alias.return_value = {"FunctionVersion": "2"}
        self.enterContext(
            patch.dict(
                os.environ, KEY="test", EXPECTED_ROLE="scrubber", TARGET="target"
            )
        )
        self.clock = self.enterContext(patch("service.gate.time.time", return_value=12))

    def apply(self):
        return gate.apply(self.event, self.kms, self.client)

    def denied(self, reason):
        with self.assertRaisesRegex(gate.Denied, reason):
            self.apply()
        self.client.update_alias.assert_not_called()

    def test_canonical(self):
        self.assertEqual(
            gate.canonical({"b": 2, "a": 1}), b'aliasseal/v1\n{"a":1,"b":2}'
        )

    def test_revision_guard(self):
        self.assertEqual(self.apply()["decision"], "allow")
        self.client.update_alias.assert_called_once_with(
            FunctionName="target",
            Name="live",
            FunctionVersion="2",
            Description="previous=1",
            RevisionId="abc",
        )

    def test_malformed(self):
        for change in [
            {"issued": True},
            {"target": "$LATEST"},
            {"source": "01"},
            {"audience": []},
            {"unexpected": 0},
            {"sha256": None},
        ]:
            with self.subTest(change=change):
                self.event["approval"] = {**self.doc, **change}
                self.denied("shape")
        self.kms.verify.assert_not_called()

    def test_signature(self):
        self.event["signature"] = "*" * 96
        self.denied("signature")
        self.kms.verify.assert_not_called()

    def test_expiry(self):
        for now in [9, 20, 21]:
            self.clock.return_value = now
            self.denied("window")
        self.clock.return_value = 12
        self.doc["expires"] = 311
        self.denied("window")

    def test_expiry_during_verification(self):
        self.clock.side_effect = [10, 20]
        self.denied("window")

    def test_verify_false(self):
        self.kms.verify.return_value = {"SignatureValid": False}
        self.denied("signature")
        self.client.get_alias.assert_not_called()

    def test_kms_outage(self):
        self.kms.verify.side_effect = ClientError(
            {"Error": {"Code": "DependencyTimeoutException"}}, "Verify"
        )
        with self.assertRaises(ClientError):
            self.apply()
        self.client.update_alias.assert_not_called()

    def test_stale_or_weighted(self):
        self.alias["RevisionId"] = "def"
        self.denied("stale")
        self.alias.update(
            RevisionId="abc", RoutingConfig={"AdditionalVersionWeights": {"3": 0.1}}
        )
        self.denied("weighted")

    def test_identity_and_bytes(self):
        self.alias["AliasArn"] = "other"
        self.denied("audience")
        self.alias["AliasArn"] = "demo:live"
        self.config["CodeSha256"] = "B" * 43 + "="
        self.denied("digest")

    def test_configuration_drift(self):
        for change in [
            {"Role": "other"},
            {"Handler": "other"},
            {"Runtime": "python3.13"},
            {"Layers": ["other"]},
            {"VpcConfig": {"VpcId": "vpc"}},
            {"Environment": {"Variables": {"X": "x"}}},
            {"Environment": {"Error": {"Code": "x"}}},
            {"FileSystemConfigs": [{}]},
            {"DeadLetterConfig": {"TargetArn": "other"}},
        ]:
            with self.subTest(change=change):
                self.client.get_function_configuration.return_value = {
                    **self.config,
                    **change,
                }
                self.denied("configuration")

    def test_rollback_only_previous(self):
        self.alias.update(FunctionVersion="4", Description="previous=3")
        self.doc.update(source="4")
        self.denied("direction")
        self.doc.update(action="rollback")
        self.denied("rollback")
        self.alias["Description"] = "previous=2"
        self.assertEqual(self.apply()["reason"], "rollback")

    def test_missing_version(self):
        self.client.get_function_configuration.side_effect = ClientError(
            {"Error": {"Code": "ResourceNotFoundException"}}, "GetFunctionConfiguration"
        )
        self.denied("missing_version")

    def test_race(self):
        self.client.update_alias.side_effect = ClientError(
            {"Error": {"Code": "PreconditionFailedException"}}, "UpdateAlias"
        )
        with self.assertRaisesRegex(gate.Denied, "conflict"):
            self.apply()
        self.client.update_alias.assert_called_once()

    def test_scrubbing(self):
        event = {"method": "private", "ok": 1, "note": "discard"}
        self.assertEqual(
            baseline.handler(event, None), {"schema": 1, "outcome": "denied"}
        )
        self.assertEqual(
            release.handler(event, None),
            {"schema": 2, "outcome": "denied", "method": "OTHER"},
        )
