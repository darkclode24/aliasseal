"""Correlate signed transitions with management event history after delivery."""

import json
from datetime import UTC, datetime
from pathlib import Path

from tools.drill import arguments, connect, require
from tools.verify import verify


def collect(args):
    report = json.loads(Path("build/drill.json").read_text(encoding="utf-8"))
    verify(report)
    session, out = connect(args)
    docs = [p["approval"] for p in report["consumed_approvals"]]
    role = session.client("lambda").get_function_configuration(
        FunctionName=out["Gate"]
    )["Role"]
    pages = (
        session.client("cloudtrail")
        .get_paginator("lookup_events")
        .paginate(
            LookupAttributes=[
                {"AttributeKey": "EventName", "AttributeValue": "UpdateAlias20150331"}
            ],
            StartTime=datetime.fromtimestamp(docs[0]["issued"] - 30, UTC),
            EndTime=datetime.fromtimestamp(docs[-1]["expires"], UTC),
        )
    )
    matches = {}
    for page in pages:
        for item in page["Events"]:
            event = json.loads(item["CloudTrailEvent"])
            params = event.get("requestParameters") or {}
            revision = params.get("revisionId")
            if (
                revision not in {doc["revision"] for doc in docs}
                or "errorCode" in event
            ):
                continue
            require(
                params["functionName"] == out["Scrubber"] and params["name"] == "live",
                "unexpected target",
            )
            require(
                event["userIdentity"]["sessionContext"]["sessionIssuer"]["arn"] == role,
                "wrong issuer",
            )
            require(revision not in matches, "duplicate successful move")
            matches[revision] = {
                "event": item["EventId"],
                "timestamp": event["eventTime"],
                "revision": revision,
                "version": params["functionVersion"],
            }
    require(len(matches) == len(docs), "incomplete CloudTrail delivery or history")
    rows = [matches[doc["revision"]] for doc in docs]
    require(
        all(
            row["version"] == doc["target"] for row, doc in zip(rows, docs, strict=True)
        ),
        "version mismatch",
    )
    Path("build/trail.json").write_text(
        json.dumps(rows, indent=2) + "\n", encoding="utf-8"
    )
    print(
        "Matched", len(rows), "UpdateAlias events to the gate role and signed revisions"
    )


if __name__ == "__main__":
    collect(arguments())
