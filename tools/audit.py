"""Read live AWS state and correlate a recent drill with retained logs."""

import base64
import hashlib
import json
from pathlib import Path

from infra.build import digest
from service.gate import audience, canonical
from tools.drill import arguments, connect, require
from tools.verify import verify


def audit(args):
    report = json.loads(Path("build/drill.json").read_text(encoding="utf-8"))
    verify(report)
    session, out = connect(args)
    kms = session.client("kms")
    client = session.client("lambda")
    iam = session.client("iam")
    live = client.get_alias(FunctionName=out["Scrubber"], Name="live")
    proofs = report["consumed_approvals"]
    require(
        live["AliasArn"] == out["Live"]
        and audience(out["Live"]) == proofs[-1]["approval"]["audience"],
        "wrong audience",
    )
    require(
        live["FunctionVersion"] == proofs[-1]["approval"]["target"]
        and not live.get("RoutingConfig", {}).get("AdditionalVersionWeights"),
        "routing changed",
    )
    require(
        kms.get_public_key(KeyId=out["Key"])["PublicKey"]
        == base64.b64decode(report["public_key_der"]),
        "key changed",
    )
    require(
        kms.describe_key(KeyId=out["Key"])["KeyMetadata"]["KeyState"] == "Enabled",
        "key disabled",
    )
    runtime = client.get_function_configuration(
        FunctionName=out["Scrubber"], Qualifier=live["FunctionVersion"]
    )
    require(runtime["CodeSha256"] == digest(), "live artifact mismatch")
    expected = {
        "Builder": {
            "lambda:UpdateFunctionCode",
            "lambda:PublishVersion",
            "lambda:ListVersionsByFunction",
        },
        "Gate": {
            "lambda:GetAlias",
            "lambda:UpdateAlias",
            "lambda:GetFunctionConfiguration",
            "kms:Verify",
        },
        "Scrubber": set(),
    }
    for name, wanted in expected.items():
        conf = client.get_function_configuration(FunctionName=out[name])
        role = conf["Role"].split("/")[-1]
        require(
            not list(
                iam.get_paginator("list_attached_role_policies")
                .paginate(RoleName=role)
                .search("AttachedPolicies[]")
            ),
            "attached policy",
        )
        require(
            list(
                iam.get_paginator("list_role_policies")
                .paginate(RoleName=role)
                .search("PolicyNames[]")
            )
            == ["runtime"],
            "extra inline policy",
        )
        policy = iam.get_role_policy(RoleName=role, PolicyName="runtime")[
            "PolicyDocument"
        ]
        actions = set()
        for statement in policy["Statement"]:
            require(statement["Effect"] == "Allow", "unexpected IAM effect")
            for action in statement["Action"]:
                if action in ("logs:CreateLogStream", "logs:PutLogEvents"):
                    require(
                        statement["Resource"].endswith(
                            ":log-group:/aws/lambda/" + out[name] + ":*"
                        ),
                        "log scope",
                    )
                    continue
                actions.add(action)
                target = (
                    out["Key"]
                    if action == "kms:Verify"
                    else out["Live"].rsplit(":", 1)[0]
                )
                if action == "lambda:GetFunctionConfiguration":
                    target += ":*"
                require(
                    statement["Resource"] == target
                    and statement["Condition"]["ArnEquals"]["lambda:SourceFunctionArn"]
                    == conf["FunctionArn"],
                    "grant scope",
                )
        require(actions == wanted, "unexpected actions")
    start = min(p["approval"]["issued"] for p in proofs) - 60
    events = {}
    pages = (
        session.client("logs")
        .get_paginator("filter_log_events")
        .paginate(
            logGroupName="/aws/lambda/" + out["Gate"],
            startTime=start * 1000,
            filterPattern='{ $.decision = "*" }',
        )
    )
    for page in pages:
        for item in page["events"]:
            record = json.loads(item["message"])
            events[record["request"]] = record
    decisions = [r for r in report["records"] if "decision" in r]
    for row in decisions:
        log = events[row["request"]]
        require(
            all(log.get(k) == row.get(k) for k in ("decision", "reason", "version")),
            "log mismatch",
        )
    hashes = []
    for row, proof in zip(
        [r for r in decisions if r["decision"] == "allow"], proofs, strict=True
    ):
        h = hashlib.sha256(canonical(proof["approval"])).hexdigest()
        require(events[row["request"]]["approval_hash"] == h, "approval hash mismatch")
        hashes.append(h)
    for row in decisions:
        if row["case"] in ("race A", "race B", "replay", "replay after rollback"):
            require(
                events[row["request"]]["approval_hash"] == hashes[-3],
                "different payload",
            )
    print("Live version", live["FunctionVersion"], "matches the local build")
    print(f"Checked 3 role policies and {len(decisions)} gate log records")
    result = {
        "gate_log_matches": len(decisions),
        "approval_hashes": hashes,
        "live_version": live["FunctionVersion"],
        "runtime_grants": {k: sorted(v) for k, v in expected.items()},
        "code_sha256": digest(),
    }
    Path("build/audit.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    audit(arguments())
