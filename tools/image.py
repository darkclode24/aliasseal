"""Reproduce the two builds and publish only reviewed bytes to a private ECR repository."""

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

import boto3

from tools.cluster import ARCHIVE, BUILD, REGION, outputs
from tools.drill import require
from tools.receipt import sha, verify


def execute(*args, env=None, data=None, capture=False):
    return subprocess.run(
        list(args),
        check=True,
        text=True,
        input=data,
        env=env,
        stdout=subprocess.PIPE if capture else None,
    ).stdout


def build():
    BUILD.mkdir(exist_ok=True)
    source = Path("containers/Dockerfile").read_text(encoding="utf-8")
    step = "RUN python -m pip uninstall -y pip"
    require(source.count(step) == 1, "review the baseline transform")
    for tag, options in [
        ("review", []),
        ("approved", []),
        ("unsigned", ["--label", "lab.aliasseal.fixture=unsigned"]),
    ]:
        dockerfile = source.replace(step, "") if tag == "review" else source
        execute(
            "docker",
            "build",
            "--platform",
            "linux/amd64",
            "--provenance=false",
            *options,
            "-t",
            "aliasseal:" + tag,
            "-f",
            "-",
            ".",
            data=dockerfile,
        )
        if tag != "unsigned":
            filename = "scan.json" if tag == "review" else "clean.json"
            execute(
                "trivy",
                "image",
                "--image-src",
                "docker",
                "--scanners",
                "vuln",
                "--format",
                "json",
                "--output",
                str(BUILD / filename),
                "aliasseal:" + tag,
            )
    execute(
        "trivy",
        "image",
        "--image-src",
        "docker",
        "--format",
        "cyclonedx",
        "--output",
        str(BUILD / "clean.cdx.json"),
        "aliasseal:approved",
    )
    print("Release digest", review())


def review():
    report = json.loads((BUILD / "clean.json").read_text(encoding="utf-8"))
    require(report["Results"] and report["Metadata"]["OS"], "missing scan results")
    require(
        not any(r.get("Vulnerabilities") for r in report["Results"]),
        "stop for review of new findings",
    )
    digest = report["Metadata"]["RepoDigests"][0].split("@")[1]
    require(re.fullmatch("sha256:[a-f0-9]{64}", digest), "invalid digest")
    sbom = json.loads((BUILD / "clean.cdx.json").read_bytes())
    require(digest in sbom["metadata"]["component"]["purl"], "SBOM target changed")
    return digest


@contextmanager
def registry_tools(session, repo, push=False):
    registry = repo.split("/")[0]
    cosign = shutil.which("cosign2") or "cosign"
    require(
        shutil.which("docker-credential-ecr-login"), "install the ECR credential helper"
    )
    version = subprocess.run(
        [cosign, "version"], check=True, text=True, capture_output=True
    )
    require(
        "v2.6.6" in version.stdout + version.stderr,
        "use Cosign v2.6.6 for legacy registry signatures",
    )
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "config.json").write_text(
            json.dumps({"credHelpers": {registry: "ecr-login"}}), encoding="utf-8"
        )
        env = {
            **os.environ,
            "DOCKER_CONFIG": directory,
            "AWS_PROFILE": session.profile_name,
            "AWS_REGION": REGION,
            "AWS_ECR_DISABLE_CACHE": "true",
        }
        if push:
            env["DOCKER_HOST"] = execute(
                "docker",
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
                capture=True,
            ).strip()
        env.pop("DOCKER_CONTEXT", None)
        yield cosign, env


def archive_check(session):
    folder = Path("evidence/eks")
    doc = verify(folder)
    output = outputs(session, ARCHIVE)
    repo = output["Repository"]
    target = repo + "@" + doc["lab"]["approved"]
    key = session.client("kms").get_public_key(KeyId=output["SigningKey"])["PublicKey"]
    receipt = json.loads((folder / "receipt.json").read_bytes())
    require(key == base64.b64decode(receipt["public_key_der"]), "signer differs")
    with registry_tools(session, repo) as (cosign, env):
        pub = Path(env["DOCKER_CONFIG"], "signer.pub")
        pub.write_text(
            "-----BEGIN PUBLIC KEY-----\n"
            + receipt["public_key_der"]
            + "\n-----END PUBLIC KEY-----\n",
            encoding="ascii",
        )
        result = execute(
            cosign,
            "verify",
            "--key",
            str(pub),
            "--insecure-ignore-tlog",
            "-a",
            "sbom.sha256=" + doc["sbom_sha256"],
            target,
            env=env,
            capture=True,
        )
        claims = json.loads(result)
        require(
            any(
                c["critical"]["image"]["docker-manifest-digest"]
                == doc["lab"]["approved"]
                and c["critical"]["identity"]["docker-reference"] == repo
                and c["optional"]["sbom.sha256"] == doc["sbom_sha256"]
                for c in claims
            ),
            "registry claims differ",
        )
        print("Verified the original ECR signature, KMS public key and inventory hash")


def publish(session, tag, expected):
    require(
        re.fullmatch("[a-z0-9][a-z0-9.-]{0,63}", tag) and tag != "unsigned",
        "choose a fresh release name",
    )
    digest = review()
    require(digest == expected, "approved digest differs")
    output = outputs(session, ARCHIVE)
    repo = output["Repository"]
    ecr = session.client("ecr")
    with registry_tools(session, repo, push=True) as (cosign, env):
        for local, remote in [("approved", tag), ("unsigned", tag + "-unsigned")]:
            image = repo + ":" + remote
            execute("docker", "tag", "aliasseal:" + local, image, env=env)
            execute("docker", "push", image, env=env)
            obj = ecr.describe_images(
                repositoryName="aliasseal/scrubber", imageIds=[{"imageTag": remote}]
            )["imageDetails"][0]
            require(
                (obj["imageDigest"] == digest) == (local == "approved"),
                "published image mismatch",
            )
        target = repo + "@" + digest
        key = "awskms:///" + output["SigningKey"]
        note = "sbom.sha256=" + sha((BUILD / "clean.cdx.json").read_bytes())
        execute(
            cosign,
            "public-key",
            "--key",
            key,
            "--outfile",
            str(BUILD / "image.pub"),
            env=env,
        )
        execute(
            cosign,
            "sign",
            "--yes",
            "--key",
            key,
            "--tlog-upload=false",
            "-a",
            note,
            target,
            env=env,
        )
        claims = execute(
            cosign,
            "verify",
            "--key",
            str(BUILD / "image.pub"),
            "--insecure-ignore-tlog",
            "-a",
            note,
            target,
            env=env,
            capture=True,
        )
        (BUILD / "cosign.json").write_text(claims, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    tasks = parser.add_subparsers(dest="step", required=True)
    tasks.add_parser("build")
    tasks.add_parser("verify").add_argument("--profile", required=True)
    release = tasks.add_parser("publish")
    for name in ["profile", "tag", "digest"]:
        release.add_argument("--" + name, required=True)
    args = parser.parse_args()
    if args.step == "build":
        build()
    elif args.step == "verify":
        archive_check(boto3.Session(profile_name=args.profile, region_name=REGION))
    else:
        publish(
            boto3.Session(profile_name=args.profile, region_name=REGION),
            args.tag,
            args.digest,
        )
