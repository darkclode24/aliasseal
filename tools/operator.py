"""Review one known release or restore the stack baseline. No automatic signing."""

import argparse
import base64
import hashlib
import json
import time
from pathlib import Path

from botocore.config import Config

from infra.build import digest
from service.gate import ALGORITHM, audience, canonical, check_time, parse, transition
from tools.drill import connect, require


def review(client, out, action, doc=None):
    name = out["Scrubber"]
    current = client.get_alias(FunctionName=name, Name="live")
    require(current["AliasArn"] == out["Live"], "unexpected alias")
    baseline = client.get_function_configuration(
        FunctionName=name, Qualifier=out["Baseline"]
    )
    if action == "rollback":
        candidate = baseline
    else:
        pages = client.get_paginator("list_versions_by_function").paginate(
            FunctionName=name
        )
        matches = [
            v["Version"]
            for p in pages
            for v in p["Versions"]
            if v["Version"].isdigit() and v["CodeSha256"] == digest()
        ]
        require(len(matches) == 1, "publish exactly one matching candidate first")
        candidate = client.get_function_configuration(
            FunctionName=name, Qualifier=matches[0]
        )
        require(candidate["CodeSha256"] == digest(), "unreviewed artifact")
    now = int(time.time())
    expected = {
        "action": action,
        "audience": audience(out["Live"]),
        "source": current["FunctionVersion"],
        "target": candidate["Version"],
        "sha256": candidate["CodeSha256"],
        "revision": current["RevisionId"],
    }
    if doc is None:
        doc = {**expected, "issued": now, "expires": now + 180}
    else:
        require(
            set(doc) == set(expected) | {"issued", "expires"}
            and all(doc[k] == v for k, v in expected.items()),
            "proposal differs from review",
        )
        require(
            type(doc["issued"]) is int and type(doc["expires"]) is int,
            "invalid timestamp",
        )
    check_time(doc, now)
    transition(doc, current, candidate, baseline["Role"])
    return doc


def invoke(client, name, payload):
    result = client.invoke(FunctionName=name, Payload=json.dumps(payload).encode())
    data = json.loads(result["Payload"].read())
    require(
        "FunctionError" not in result,
        "invocation failed, inspect logs and alias before retry",
    )
    return data


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    parser.add_argument("--region", default="ap-southeast-3")
    parser.add_argument(
        "step", choices=["publish", "promote", "rollback", "sign", "submit"]
    )
    parser.add_argument("--fingerprint")
    args = parser.parse_args()
    session, out = connect(args)
    client = session.client("lambda", config=Config(retries={"total_max_attempts": 1}))
    folder = Path("build")
    folder.mkdir(exist_ok=True)
    proposal = folder / "proposal.json"
    signed = folder / "signed.json"
    if args.step == "publish":
        obj = invoke(client, out["Builder"], {"action": "publish"})
        require(obj["sha256"] == digest(), "package mismatch")
        print(obj)
    elif args.step in ("promote", "rollback"):
        doc = review(client, out, args.step)
        proposal.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(proposal.read_text(encoding="utf-8"))
        print("Approval SHA-256", hashlib.sha256(canonical(doc)).hexdigest())
    elif args.step == "sign":
        doc = json.loads(proposal.read_text(encoding="utf-8"))
        require(doc["action"] in ("promote", "rollback"), "invalid action")
        require(
            hashlib.sha256(canonical(doc)).hexdigest() == args.fingerprint,
            "review the exact proposal first",
        )
        review(client, out, doc["action"], doc)
        sig = session.client("kms").sign(
            KeyId=out["Key"],
            Message=canonical(doc),
            MessageType="RAW",
            SigningAlgorithm=ALGORITHM,
        )["Signature"]
        signed.write_text(
            json.dumps({"approval": doc, "signature": base64.b64encode(sig).decode()}),
            encoding="utf-8",
        )
        print("Signed the reviewed proposal")
    else:
        envelope = json.loads(signed.read_text(encoding="utf-8"))
        doc, _ = parse(envelope)
        require(
            doc == json.loads(proposal.read_text(encoding="utf-8")),
            "signed proposal mismatch",
        )
        check_time(doc, int(time.time()))
        result = invoke(client, out["Gate"], envelope)
        print(result)
        require(
            result.get("decision") == "allow" and result["version"] == doc["target"],
            "release denied",
        )


if __name__ == "__main__":
    run()
