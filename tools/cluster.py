"""Render private manifests and use a dedicated kubeconfig for this lab only."""

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

import boto3
import yaml
from cryptography.hazmat.primitives import serialization

from tools.drill import require

REGION = "ap-southeast-3"
CLUSTER = "aliasseal-lab"
ARCHIVE = "aliasseal-artifacts"
BUILD = Path("build")
CONFIG = BUILD / "kubeconfig"


def outputs(session, name):
    stack = session.client("cloudformation").describe_stacks(StackName=name)["Stacks"][
        0
    ]
    require(
        {"Key": "Project", "Value": "AliasSeal"} in stack["Tags"], "unexpected stack"
    )
    return {i["OutputKey"]: i["OutputValue"] for i in stack["Outputs"]}


def kube(*args, payload=None, check=True):
    result = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            str(CONFIG),
            "--context",
            CLUSTER,
            "--request-timeout=45s",
            *args,
        ],
        text=True,
        input=payload,
        capture_output=True,
        check=False,
        timeout=75,
    )
    if check and result.returncode:
        raise RuntimeError(result.stderr)
    return result


def context(session):
    cluster = session.client("eks").describe_cluster(name=CLUSTER)["cluster"]
    require(cluster["status"] == "ACTIVE", "cluster is not active")
    return cluster


def charts(repo, digest, key):
    require(
        re.fullmatch(
            r"[0-9]{12}\.dkr\.ecr\.ap-southeast-3\.amazonaws\.com/aliasseal/scrubber",
            repo,
        ),
        "unexpected registry",
    )
    require(re.fullmatch("sha256:[a-f0-9]{64}", digest), "invalid digest")
    serialization.load_pem_public_key(key.encode())
    for name in ("admission", "workload"):
        manifest = Path("containers", name + ".yaml").read_text(encoding="utf-8")
        result = (
            manifest.replace("__REPO__", repo)
            .replace("__DIGEST__", digest)
            .replace("__PUBLIC_KEY__", key.strip().replace("\n", "\n            "))
        )
        list(yaml.safe_load_all(result))
        yield name, result


def configure(session, tag):
    cluster = context(session)
    BUILD.mkdir(exist_ok=True)
    user = {
        "name": CLUSTER,
        "user": {
            "exec": {
                "apiVersion": "client.authentication.k8s.io/v1beta1",
                "command": "aws",
                "args": [
                    "eks",
                    "get-token",
                    "--cluster-name",
                    CLUSTER,
                    "--profile",
                    session.profile_name,
                    "--region",
                    REGION,
                ],
                "interactiveMode": "Never",
            }
        },
    }
    config = {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": CLUSTER,
        "clusters": [
            {
                "name": CLUSTER,
                "cluster": {
                    "server": cluster["endpoint"],
                    "certificate-authority-data": cluster["certificateAuthority"][
                        "data"
                    ],
                },
            }
        ],
        "contexts": [
            {"name": CLUSTER, "context": {"cluster": CLUSTER, "user": CLUSTER}}
        ],
        "users": [user],
    }
    CONFIG.write_text(json.dumps(config, indent=2), encoding="utf-8")
    out = outputs(session, ARCHIVE)
    key = session.client("kms").get_public_key(KeyId=out["SigningKey"])["PublicKey"]
    public = (
        serialization.load_der_public_key(key)
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )
    ecr = session.client("ecr")
    image = ecr.describe_images(
        repositoryName="aliasseal/scrubber", imageIds=[{"imageTag": tag}]
    )["imageDetails"][0]
    for name, body in charts(out["Repository"], image["imageDigest"], public):
        (BUILD / (name + ".yaml")).write_text(body, encoding="utf-8")
    print("Rendered manifests for", image["imageDigest"])
    print(kube("auth", "can-i", "create", "namespaces").stdout)


def install(session):
    cluster = context(session)
    remote = json.loads(kube("config", "view", "-o", "json").stdout)
    require(
        remote["clusters"][0]["cluster"]["server"] == cluster["endpoint"],
        "wrong target",
    )
    reader = outputs(session, "aliasseal-reader")["Role"]
    chart = BUILD / "kyverno-3.10.0.tgz"
    import hashlib

    require(
        hashlib.sha256(chart.read_bytes()).hexdigest()
        == "55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301",
        "chart checksum",
    )
    env = {**os.environ, "KUBECONFIG": str(CONFIG.resolve())}
    subprocess.run(
        [
            "helm",
            "upgrade",
            "--install",
            "kyverno",
            str(chart),
            "--namespace",
            "kyverno",
            "--create-namespace",
            "--kube-context",
            CLUSTER,
            "--values",
            "containers/kyverno-values.yaml",
            "--set-string",
            r"admissionController.rbac.serviceAccount.annotations.eks\.amazonaws\.com/role-arn="
            + reader,
            "--wait",
            "--timeout",
            "5m",
        ],
        env=env,
        check=True,
    )
    for path in ("containers/namespace.yaml", "build/admission.yaml"):
        print(kube("apply", "-f", path).stdout)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    parser.add_argument("--tag", default="approved")
    parser.add_argument("step", choices=["configure", "install"])
    args = parser.parse_args()
    session = boto3.Session(profile_name=args.profile, region_name=REGION)
    if args.step == "configure":
        configure(session, args.tag)
    else:
        install(session)
