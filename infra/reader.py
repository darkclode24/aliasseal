"""Render a temporary IRSA trust. CloudFormation cannot substitute JSON keys."""

import argparse
import json
import re
from pathlib import Path

import boto3


def template(issuer):
    if not re.fullmatch(
        r"https://oidc\.eks\.[a-z0-9-]+\.amazonaws\.com/id/[a-zA-Z0-9]+", issuer
    ):
        raise ValueError("unexpected EKS OIDC issuer")
    host = issuer.removeprefix("https://")
    conditions = {
        host + ":aud": "sts.amazonaws.com",
        host + ":sub": "system:serviceaccount:kyverno:kyverno-admission-controller",
    }
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "AliasSeal temporary registry reader for Kyverno on EKS",
        "Metadata": {"AWSToolsMetrics": {"AWSAgentToolkit": "aws-cloudformation@3"}},
        "Resources": {
            "Provider": {
                "Type": "AWS::IAM::OIDCProvider",
                "Metadata": {
                    "com.aws.cloudformation.Context": {
                        "why": "Cluster-specific OIDC identity",
                        "must": ["Single issuer"],
                    }
                },
                "Properties": {"Url": issuer, "ClientIdList": ["sts.amazonaws.com"]},
            },
            "Reader": {
                "Type": "AWS::IAM::Role",
                "Metadata": {
                    "com.aws.cloudformation.Context": {
                        "why": "Read private signatures without static credentials",
                        "must": ["Exact service account and audience"],
                    }
                },
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Federated": {"Ref": "Provider"}},
                                "Action": "sts:AssumeRoleWithWebIdentity",
                                "Condition": {"StringEquals": conditions},
                            }
                        ],
                    },
                    "Policies": [
                        {
                            "PolicyName": "read-scrubber",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "ecr:GetAuthorizationToken",
                                        "Resource": "*",
                                    },
                                    {
                                        "Effect": "Allow",
                                        "Action": [
                                            "ecr:BatchGetImage",
                                            "ecr:GetDownloadUrlForLayer",
                                            "ecr:BatchCheckLayerAvailability",
                                            "ecr:DescribeImages",
                                        ],
                                        "Resource": {
                                            "Fn::Sub": "arn:${AWS::Partition}:ecr:${AWS::Region}:${AWS::AccountId}:repository/aliasseal/scrubber"
                                        },
                                    },
                                ],
                            },
                        }
                    ],
                },
            },
        },
        "Outputs": {"Role": {"Value": {"Fn::GetAtt": ["Reader", "Arn"]}}},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    args = parser.parse_args()
    eks = boto3.Session(profile_name=args.profile, region_name="ap-southeast-3").client(
        "eks"
    )
    cluster = eks.describe_cluster(name="aliasseal-lab")["cluster"]
    if cluster["status"] != "ACTIVE":
        raise SystemExit("cluster is not active")
    path = Path("build/reader.json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        json.dumps(template(cluster["identity"]["oidc"]["issuer"]), indent=2) + "\n",
        encoding="utf-8",
    )
