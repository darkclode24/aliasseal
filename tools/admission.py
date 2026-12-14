"""Run admission tests on the real API server without running rejected pods."""

import argparse
import copy
import json
import re
import subprocess
import time
import urllib.request
from datetime import UTC, datetime

import boto3
import yaml

from tools.cluster import (
    ARCHIVE,
    BUILD,
    CLUSTER,
    CONFIG,
    REGION,
    context,
    kube,
    outputs,
)
from tools.drill import require


def cases(template, repo, unsigned):
    cases = {}

    def add(name, reason):
        pod = copy.deepcopy(template)
        pod["metadata"] = {"name": "probe-" + name, "namespace": "aliasseal"}
        pod.update(apiVersion="v1", kind="Pod")
        cases[name] = (pod, reason)
        return pod["spec"]

    add("approved", "accepted")
    add("unsigned", "aliasseal-signature")["containers"][0]["image"] = (
        repo + "@" + unsigned
    )
    add("other-registry", "AS02")["containers"][0]["image"] = (
        "example.invalid/other@" + unsigned
    )
    add("token", "AS03")["automountServiceAccountToken"] = True
    add("writable", "AS04")["containers"][0]["securityContext"][
        "readOnlyRootFilesystem"
    ] = False
    add("override", "AS05")["containers"][0]["command"] = ["/bin/false"]
    # A contradictory escalation setting fails schema checks before Pod Security.
    privileged = add("privileged", "PodSecurity")["containers"][0]["securityContext"]
    privileged.update(privileged=True, allowPrivilegeEscalation=True)
    side = add("sidecar", "AS01")
    side["containers"].append(
        {**copy.deepcopy(side["containers"][0]), "name": "extra", "ports": []}
    )
    return cases


def evaluate(template, repo, unsigned):
    records = []
    for name, (pod, reason) in cases(template, repo, unsigned).items():
        r = kube(
            "create",
            "--dry-run=server",
            "-f",
            "-",
            "-o",
            "name",
            payload=json.dumps(pod),
            check=False,
        )
        print(name, r.returncode, r.stdout, r.stderr, flush=True)
        if reason == "accepted":
            require(
                r.returncode == 0 and "probe-approved" in r.stdout,
                "signed pod not admitted",
            )
        else:
            require(
                r.returncode != 0 and reason.lower() in r.stderr.lower(),
                f"unexpected response for {name}",
            )
            if name == "unsigned":
                require(
                    any(
                        i in r.stderr.lower()
                        for i in (
                            "no signatures",
                            "no matching signatures",
                            "signature not found",
                            "no valid signatures",
                        )
                    ),
                    "signature denial inconclusive",
                )
        records.append(
            {
                "case": name,
                "outcome": "deny" if r.returncode else "allow",
                "control": reason,
            }
        )
    return records


def smoke():
    proc = subprocess.Popen(
        [
            "kubectl",
            "--kubeconfig",
            str(CONFIG),
            "--context",
            CLUSTER,
            "-n",
            "aliasseal",
            "port-forward",
            "--address",
            "127.0.0.1",
            "svc/scrubber",
            ":80",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        line = proc.stdout.readline()
        match = re.search(r"127\.0\.0\.1:(\d+)", line)
        require(match, line)
        body = json.dumps(
            {"method": "POST", "ok": True, "note": "never-emit", "path": "/demo"}
        ).encode()
        request = urllib.request.Request(
            f"http://127.0.0.1:{match[1]}/scrub",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=8) as response:
            value = json.load(response)
        require(
            value == {"schema": 2, "outcome": "accepted", "method": "POST"},
            "scrubbing failed",
        )
        return value
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def run(session, tag, deploy):
    live = context(session)
    remote = json.loads(kube("config", "view", "-o", "json").stdout)
    require(
        remote["clusters"][0]["cluster"]["server"] == live["endpoint"], "wrong target"
    )
    repo = outputs(session, ARCHIVE)["Repository"]
    ecr = session.client("ecr")
    unsigned = ecr.describe_images(
        repositoryName="aliasseal/scrubber", imageIds=[{"imageTag": tag}]
    )["imageDetails"][0]["imageDigest"]
    deployment = next(
        yaml.safe_load_all((BUILD / "workload.yaml").read_text(encoding="utf-8"))
    )
    template = deployment["spec"]["template"]
    image = template["spec"]["containers"][0]["image"]
    require(
        image.startswith(repo + "@sha256:") and not image.endswith(unsigned),
        "fixture and release must differ",
    )
    start = datetime.now(UTC).isoformat()
    reports = evaluate(template, repo, unsigned)
    if not deploy:
        return
    print(kube("apply", "-f", "build/workload.yaml").stdout, flush=True)
    for _ in range(45):
        data = json.loads(
            kube(
                "get", "pods", "-n", "aliasseal", "-l", "app=scrubber", "-o", "json"
            ).stdout
        )
        pods = data["items"]
        if len(pods) == 2 and all(
            p["status"].get("containerStatuses", [{}])[0].get("ready") for p in pods
        ):
            break
        time.sleep(3)
    else:
        raise RuntimeError("pods did not become ready")
    require(len({p["spec"]["nodeName"] for p in pods}) == 2, "replicas did not spread")
    for pod in pods:
        status = pod["status"]["containerStatuses"][0]
        require(status["imageID"].endswith(image.split("@")[1]), "wrong runtime digest")
    response = smoke()
    result = {
        "start": start,
        "end": datetime.now(UTC).isoformat(),
        "region": REGION,
        "kubernetes": live["version"],
        "approved": image.split("@")[1],
        "unsigned": unsigned,
        "admission": reports,
        "ready_replicas": len(pods),
        "distinct_workers": len({p["spec"]["nodeName"] for p in pods}),
        "runtime_digests": [
            p["status"]["containerStatuses"][0]["imageID"].split("@")[-1] for p in pods
        ],
        "response": response,
    }
    (BUILD / "admission.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    print("Ready on two workers", response)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    parser.add_argument("--unsigned", default="unsigned")
    parser.add_argument("--deploy", action="store_true")
    args = parser.parse_args()
    run(
        boto3.Session(profile_name=args.profile, region_name=REGION),
        args.unsigned,
        args.deploy,
    )
