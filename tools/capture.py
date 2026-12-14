"""Match EKS audit events to the drill and sign the redacted export."""

import argparse
import base64
import hashlib
import json
from datetime import datetime

import boto3

from tools.cluster import ARCHIVE, BUILD, CLUSTER, REGION, context, kube, outputs
from tools.drill import require
from tools.receipt import message, sha, sources, verify


def scan(name):
    raw = json.loads((BUILD / name).read_text(encoding="utf-8"))
    require(raw["Results"] and raw["Metadata"]["OS"], "no OS scan")
    return {
        "version": raw["Trivy"]["Version"],
        "timestamp": raw["CreatedAt"],
        "digest": raw["Metadata"]["RepoDigests"][0].split("@")[1],
        "findings": [
            {
                key: v[key]
                for key in (
                    "PkgName",
                    "InstalledVersion",
                    "VulnerabilityID",
                    "Severity",
                )
            }
            for result in raw["Results"]
            for v in result.get("Vulnerabilities", [])
        ],
    }


def logs(session, lab):
    begin = datetime.fromisoformat(lab["start"])
    end = datetime.fromisoformat(lab["end"])
    by_name = {}
    pages = (
        session.client("logs")
        .get_paginator("filter_log_events")
        .paginate(
            logGroupName=f"/aws/eks/{CLUSTER}/cluster",
            startTime=int(begin.timestamp() * 1000) - 5000,
            filterPattern='{ $.objectRef.namespace = "aliasseal" && $.objectRef.resource = "pods" && $.verb = "create" && $.stage = "ResponseComplete" }',
        )
    )
    for page in pages:
        for item in page["events"]:
            event = json.loads(item["message"])
            timestamp = datetime.fromisoformat(event["requestReceivedTimestamp"])
            if (
                not (begin <= timestamp <= end)
                or "dryRun=All" not in event["requestURI"]
            ):
                continue
            name = event["objectRef"]["name"]
            require(name not in by_name, "duplicate admission")
            by_name[name] = event
    matches = []
    for case in lab["admission"]:
        name = case["case"]
        require("probe-" + name in by_name, "missing audit record for " + name)
        event = by_name["probe-" + name]
        status = event["responseStatus"]
        require(
            event["annotations"]["authorization.k8s.io/decision"] == "allow",
            "RBAC denied before admission",
        )
        if name == "approved":
            require(status["code"] == 201, "expected a successful dry run")
        else:
            require(
                400 <= status["code"] < 500 and case["control"] in status["message"],
                "unexpected denial",
            )
        if name == "unsigned":
            require(
                "no signatures found" in status["message"],
                "registry error, not proof of rejection",
            )
        if name in ("approved", "unsigned"):
            image = event["requestObject"]["spec"]["containers"][0]["image"]
            require(image.endswith("@" + lab[name]), "audit subject differs")
        matches.append(
            {
                "case": name,
                "code": status["code"],
                "audit_id": event["auditID"],
                "at": event["stageTimestamp"],
            }
        )
    return matches


def capture(session):
    lab = json.loads((BUILD / "admission.json").read_text(encoding="utf-8"))
    out = outputs(session, ARCHIVE)
    cluster = context(session)
    remote = json.loads(kube("config", "view", "-o", "json").stdout)
    require(
        remote["clusters"][0]["cluster"]["server"] == cluster["endpoint"],
        "wrong cluster",
    )
    matches = logs(session, lab)
    sbom = (BUILD / "clean.cdx.json").read_bytes()
    claims = json.loads((BUILD / "cosign.json").read_text(encoding="utf-8"))[0]
    require(
        claims["critical"]["image"]["docker-manifest-digest"] == lab["approved"],
        "Cosign subject",
    )
    require(claims["optional"]["sbom.sha256"] == sha(sbom), "Cosign annotation")
    release = scan("clean.json")
    require(
        release["digest"] == lab["approved"] and not release["findings"], "release scan"
    )
    ecr = session.client("ecr").describe_image_scan_findings(
        repositoryName="aliasseal/scrubber", imageId={"imageDigest": lab["approved"]}
    )
    require(ecr["imageScanStatus"]["status"] == "COMPLETE", "ECR scan pending")
    denied = []
    for verb, resource in [("get", "secrets"), ("patch", "deployments")]:
        check = kube(
            "auth",
            "can-i",
            verb,
            resource,
            "--as=system:serviceaccount:aliasseal:scrubber",
            "-n",
            "aliasseal",
            check=False,
        )
        require(
            check.returncode == 1 and check.stdout.strip() == "no", "unexpected access"
        )
        denied.append(verb + " " + resource)
    nodes = json.loads(kube("get", "nodes", "-o", "json").stdout)["items"]
    zones = sorted(
        {n["metadata"]["labels"]["topology.kubernetes.io/zone"] for n in nodes}
    )
    status = json.loads(
        kube("get", "imagevalidatingpolicy", "aliasseal-signature", "-o", "json").stdout
    )["status"]
    require(status["conditionStatus"]["ready"], "webhook not ready")
    doc = {
        "lab": lab,
        "audit": matches,
        "inputs": sources(),
        "sbom_sha256": sha(sbom),
        "ecr_severities": ecr["imageScanFindings"].get("findingSeverityCounts", {}),
        "trivy": {"initial": scan("scan.json"), "release": release},
        "service_account_denied": denied,
        "zones": zones,
        "node_versions": sorted(
            {n["status"]["nodeInfo"]["kubeletVersion"] for n in nodes}
        ),
    }
    kms = session.client("kms")
    key = out["SigningKey"]
    public = kms.get_public_key(KeyId=key)["PublicKey"]
    signature = kms.sign(
        KeyId=key,
        Message=hashlib.sha256(message(doc)).digest(),
        MessageType="DIGEST",
        SigningAlgorithm="ECDSA_SHA_256",
    )["Signature"]
    receipt = {
        "statement": doc,
        "public_key_der": base64.b64encode(public).decode(),
        "signature": base64.b64encode(signature).decode(),
    }
    dest = BUILD / "export"
    dest.mkdir(exist_ok=True)
    (dest / "receipt.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    (dest / "scrubber.cdx.json").write_bytes(sbom)
    verify(dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    args = parser.parse_args()
    capture(boto3.Session(profile_name=args.profile, region_name=REGION))
