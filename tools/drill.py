"""Exercise only the isolated AliasSeal stack. Run as python -m tools.drill."""

import argparse
import base64
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.config import Config

from infra.build import digest, template
from service.gate import ALGORITHM, audience, canonical

SAMPLE = {"ok": True, "method": "POST", "path": "/synthetic", "note": "drop-me"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def connect(args):
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    cfn = session.client("cloudformation")
    stack = cfn.describe_stacks(StackName="aliasseal")["Stacks"][0]
    require(
        stack["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE"),
        "stack not ready",
    )
    require({"Key": "Project", "Value": "AliasSeal"} in stack["Tags"], "wrong stack")
    raw = cfn.get_template(StackName=stack["StackId"], TemplateStage="Original")[
        "TemplateBody"
    ]
    require(
        (json.loads(raw) if isinstance(raw, str) else raw) == template(),
        "template differs",
    )
    outputs = {i["OutputKey"]: i["OutputValue"] for i in stack["Outputs"]}
    return session, outputs


def run(args):
    session, out = connect(args)
    client = session.client("lambda", config=Config(retries={"total_max_attempts": 1}))
    kms = session.client("kms")
    name = out["Scrubber"]
    key = out["Key"]
    baseline = out["Baseline"]
    records = []
    used = []

    def alias():
        state = client.get_alias(FunctionName=name, Name="live")
        require(
            state["AliasArn"] == out["Live"]
            and not state.get("RoutingConfig", {}).get("AdditionalVersionWeights"),
            "unexpected routing",
        )
        return state

    def invoke(fn, payload):
        resp = client.invoke(FunctionName=fn, Payload=json.dumps(payload).encode())
        data = json.loads(resp["Payload"].read())
        require("FunctionError" not in resp, str(data))
        return data, resp["ExecutedVersion"], resp["ResponseMetadata"]["RequestId"]

    def observe(label, version):
        expected = (
            {"schema": 1, "outcome": "accepted"}
            if version == baseline
            else {"schema": 2, "outcome": "accepted", "method": "POST"}
        )
        for _ in range(20):
            data, ran, req = invoke(out["Live"], SAMPLE)
            if ran == version:
                require(data == expected, "unexpected scrubber response")
                records.append(
                    {"case": label, "executed": ran, "response": data, "request": req}
                )
                print(label, ran, data, flush=True)
                return
            time.sleep(1)
        raise RuntimeError("alias did not converge")

    def approve(target, sha, action="promote", **changes):
        state = alias()
        now = int(time.time())
        doc = {
            "audience": audience(state["AliasArn"]),
            "action": action,
            "source": state["FunctionVersion"],
            "target": target,
            "sha256": sha,
            "revision": state["RevisionId"],
            "issued": now,
            "expires": now + 180,
        }
        doc.update(changes)
        sig = kms.sign(
            KeyId=key,
            Message=canonical(doc),
            MessageType="RAW",
            SigningAlgorithm=ALGORITHM,
        )["Signature"]
        return {"approval": doc, "signature": base64.b64encode(sig).decode()}

    def submit(label, envelope):
        data, _, req = invoke(out["Gate"], envelope)
        print(label, data, flush=True)
        return dict(case=label, **data, request=req)

    def deny(label, envelope, reason):
        before = alias()
        row = submit(label, envelope)
        require(row["decision"] == "deny" and row["reason"] == reason, str(row))
        require(before["RevisionId"] == alias()["RevisionId"], "denial moved alias")
        records.append(dict(**row, unchanged=True))

    def move(label, envelope):
        row = submit(label, envelope)
        require(
            row["decision"] == "allow"
            and row["version"] == envelope["approval"]["target"],
            str(row),
        )
        records.append(row)
        used.append(envelope)

    published, _, _ = invoke(out["Builder"], {"action": "publish"})
    require(published["sha256"] == digest(), "builder digest mismatch")
    v = published["version"]
    client.get_waiter("published_version_active").wait(FunctionName=name, Qualifier=v)
    candidate = client.get_function_configuration(FunctionName=name, Qualifier=v)
    require(candidate["CodeSha256"] == digest(), "published digest mismatch")
    initial = client.get_function_configuration(FunctionName=name, Qualifier=baseline)
    require(alias()["FunctionVersion"] in (baseline, v), "unexpected initial version")
    if alias()["FunctionVersion"] == v:
        observe("prior release", v)
        move("reset", approve(baseline, initial["CodeSha256"], "rollback"))
    observe("baseline", baseline)
    good = approve(v, digest())
    deny("unsigned", {"approval": good["approval"]}, "shape")
    deny(
        "tamper",
        {**good, "approval": {**good["approval"], "action": "rollback"}},
        "signature",
    )
    deny("wrong artifact", approve(v, initial["CodeSha256"]), "digest")
    deny("other audience", approve(v, digest(), audience="0" * 64), "audience")
    now = int(time.time())
    deny("expired", approve(v, digest(), issued=now - 200, expires=now - 10), "window")
    deny("wrong direction", approve(v, digest(), "rollback"), "rollback")
    with ThreadPoolExecutor(2) as pool:
        rows = list(pool.map(lambda label: submit(label, good), ["race A", "race B"]))
    require(
        sorted(row["decision"] for row in rows) == ["allow", "deny"],
        "race was not exclusive",
    )
    require(
        {row["reason"] for row in rows}
        in ({"promote", "stale"}, {"promote", "conflict"}),
        str(rows),
    )
    records.extend(rows)
    used.append(good)
    observe("promoted", v)
    deny("replay", good, "stale")
    deny("downgrade", approve(baseline, initial["CodeSha256"]), "direction")
    move("restore", approve(baseline, initial["CodeSha256"], "rollback"))
    observe("rolled back", baseline)
    deny("replay after rollback", good, "stale")
    move("fresh approval", approve(v, digest()))
    observe("final", v)
    report = {
        "recorded": datetime.now(UTC).isoformat(),
        "region": args.region,
        "public_key_der": base64.b64encode(
            kms.get_public_key(KeyId=key)["PublicKey"]
        ).decode(),
        "records": records,
        "consumed_approvals": used,
    }
    path = Path("build/drill.json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    parser.add_argument("--region", default="ap-southeast-3")
    return parser.parse_args()


if __name__ == "__main__":
    run(arguments())
