import unittest

from infra.build import arn, package, sub, template


class StackTest(unittest.TestCase):
    def setUp(self):
        self.resources = template()["Resources"]

    def test_permissions(self):
        expected = {
            "Scrubber": {},
            "Builder": {
                a: arn("Scrubber")
                for a in (
                    "lambda:ListVersionsByFunction",
                    "lambda:UpdateFunctionCode",
                    "lambda:PublishVersion",
                )
            },
            "Gate": {
                "kms:Verify": arn("ApprovalKey"),
                "lambda:GetFunctionConfiguration": sub("${Scrubber.Arn}:*"),
                "lambda:GetAlias": arn("Scrubber"),
                "lambda:UpdateAlias": arn("Scrubber"),
            },
        }
        for name, actions in expected.items():
            role = self.resources[name + "Role"]["Properties"]
            self.assertNotIn("ManagedPolicyArns", role)
            self.assertEqual(
                self.resources[name]["Properties"]["Role"], arn(name + "Role")
            )
            grants = {}
            for policy in role["Policies"]:
                for entry in policy["PolicyDocument"]["Statement"]:
                    self.assertEqual(entry["Effect"], "Allow")
                    for action in entry["Action"]:
                        self.assertNotIn(action, grants)
                        grants[action] = entry["Resource"]
                        if not action.startswith("logs:"):
                            origin = entry["Condition"]["ArnEquals"][
                                "lambda:SourceFunctionArn"
                            ]
                            self.assertTrue(
                                origin["Fn::Sub"].endswith("-" + name.lower())
                            )
            self.assertEqual(
                grants,
                {
                    **actions,
                    "logs:CreateLogStream": arn(name + "Log"),
                    "logs:PutLogEvents": arn(name + "Log"),
                },
            )

    def test_no_public_ingress(self):
        allowed = {
            "AWS::Lambda::Function",
            "AWS::Lambda::Version",
            "AWS::Lambda::Alias",
            "AWS::Logs::LogGroup",
            "AWS::CloudWatch::Alarm",
            "AWS::IAM::Role",
            "AWS::KMS::Key",
        }
        self.assertLessEqual({r["Type"] for r in self.resources.values()}, allowed)

    def test_package(self):
        self.assertEqual(package(), package())
        self.assertNotIn(
            "__RELEASE_ZIP__",
            self.resources["Builder"]["Properties"]["Code"]["ZipFile"],
        )
