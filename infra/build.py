"""Render a standalone CloudFormation template. No asset bucket or ZIP upload."""

import base64
import hashlib
import io
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def source(path):
    return (ROOT / path).read_text(encoding="utf-8")


def package():
    buffer = io.BytesIO()
    entry = zipfile.ZipInfo("index.py", (2026, 1, 1, 0, 0, 0))
    entry.create_system = 3
    entry.external_attr = 0o100644 << 16
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(entry, source("workload/release.py").encode())
    return buffer.getvalue()


def digest():
    return base64.b64encode(hashlib.sha256(package()).digest()).decode()


def ref(name):
    return {"Ref": name}


def arn(name):
    return {"Fn::GetAtt": [name, "Arn"]}


def sub(value):
    return {"Fn::Sub": value}


def allow(actions, resource):
    return {"Effect": "Allow", "Action": actions, "Resource": resource}


def template():
    resources = {}
    outputs = {}

    def add(name, kind, why, must, **props):
        resources[name] = {
            "Type": "AWS::" + kind,
            "Metadata": {
                "com.aws.cloudformation.Context": {"why": why, "must": [must]}
            },
            "Properties": props,
        }

    add(
        "ApprovalKey",
        "KMS::Key",
        "Keep approval material inside KMS.",
        "Restrict Sign to the approval operator. Runtime roles cannot sign.",
        Description="AliasSeal release approval only",
        KeySpec="ECC_NIST_P256",
        KeyUsage="SIGN_VERIFY",
        PendingWindowInDays=7,
        KeyPolicy={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DelegateToAccountIAM",
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": sub("arn:${AWS::Partition}:iam::${AWS::AccountId}:root")
                    },
                    "Action": "kms:*",
                    "Resource": "*",
                }
            ],
        },
    )
    resources["ApprovalKey"].update(
        DeletionPolicy="Retain", UpdateReplacePolicy="Retain"
    )
    outputs["Key"] = arn("ApprovalKey")

    def function(name, code, purpose, grants, env):
        physical = "${AWS::StackName}-" + name.lower()
        origin = sub(
            "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:"
            + physical
        )
        add(
            name + "Log",
            "Logs::LogGroup",
            "Bound diagnostic storage.",
            "Avoid request bodies.",
            LogGroupName=sub("/aws/lambda/" + physical),
            RetentionInDays=7,
        )
        for grant in grants:
            grant["Condition"] = {"ArnEquals": {"lambda:SourceFunctionArn": origin}}
        add(
            name + "Role",
            "IAM::Role",
            purpose,
            "One execution role per function.",
            AssumeRolePolicyDocument={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            Policies=[
                {
                    "PolicyName": "runtime",
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            allow(
                                ["logs:CreateLogStream", "logs:PutLogEvents"],
                                arn(name + "Log"),
                            ),
                            *grants,
                        ],
                    },
                }
            ],
        )
        add(
            name,
            "Lambda::Function",
            purpose,
            "Only authenticated invocations.",
            FunctionName=sub(physical),
            Runtime="python3.12",
            Handler="index.handler",
            Code={"ZipFile": code},
            Timeout=20,
            MemorySize=128,
            Role=arn(name + "Role"),
            **({"Environment": {"Variables": env}} if env else {}),
        )
        outputs[name] = ref(name)

    function(
        "Scrubber",
        source("workload/baseline.py"),
        "Reduce sample events to approved fields.",
        [],
        {},
    )
    add(
        "Baseline",
        "Lambda::Version",
        "Keep the bootstrap package addressable.",
        "Use a numbered version.",
        FunctionName=ref("Scrubber"),
    )
    add(
        "Live",
        "Lambda::Alias",
        "Bootstrap the release pointer. The gate owns subsequent moves.",
        "Before stack changes check for alias resets.",
        Name="live",
        FunctionName=ref("Scrubber"),
        FunctionVersion={"Fn::GetAtt": ["Baseline", "Version"]},
    )
    outputs["Live"] = ref("Live")
    outputs["Baseline"] = {"Fn::GetAtt": ["Baseline", "Version"]}
    function(
        "Builder",
        source("service/builder.py").replace(
            "__RELEASE_ZIP__", base64.b64encode(package()).decode()
        ),
        "Publish only the reviewed demo ZIP. No alias or signing rights.",
        [
            allow(
                [
                    "lambda:ListVersionsByFunction",
                    "lambda:UpdateFunctionCode",
                    "lambda:PublishVersion",
                ],
                arn("Scrubber"),
            )
        ],
        {"TARGET": ref("Scrubber")},
    )
    function(
        "Gate",
        source("service/gate.py"),
        "Verify signed transitions. No code publishing rights.",
        [
            allow(["kms:Verify"], arn("ApprovalKey")),
            # Lambda authorizes alias management against the unqualified function.
            allow(["lambda:GetAlias", "lambda:UpdateAlias"], arn("Scrubber")),
            allow(["lambda:GetFunctionConfiguration"], sub("${Scrubber.Arn}:*")),
        ],
        {
            "TARGET": ref("Scrubber"),
            "KEY": arn("ApprovalKey"),
            "EXPECTED_ROLE": arn("ScrubberRole"),
        },
    )
    add(
        "GateErrors",
        "CloudWatch::Alarm",
        "Distinguish gate exceptions from policy decisions.",
        "No paging integration in this lab.",
        Namespace="AWS/Lambda",
        MetricName="Errors",
        Dimensions=[{"Name": "FunctionName", "Value": ref("Gate")}],
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        Threshold=1,
        TreatMissingData="notBreaching",
    )
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "AliasSeal - enforce signed, revision-bound Lambda releases on a private demo workload.",
        "Metadata": {"AWSToolsMetrics": {"AWSAgentToolkit": "aws-cloudformation@3"}},
        "Resources": resources,
        "Outputs": {key: {"Value": v} for key, v in outputs.items()},
    }


if __name__ == "__main__":
    out = ROOT / "build" / "stack.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(template(), indent=2) + "\n", encoding="utf-8")
    print("Candidate CodeSha256", digest())
