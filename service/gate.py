"""Check a signed, single-use transition before touching the live alias."""

import base64
import hashlib
import json
import os
import re
import time

import boto3
from botocore.exceptions import ClientError

ALGORITHM = "ECDSA_SHA_256"
FIELDS = {
    "audience",
    "action",
    "source",
    "target",
    "sha256",
    "revision",
    "issued",
    "expires",
}


class Denied(Exception):
    pass


def canonical(doc):
    return (
        b"aliasseal/v1\n"
        + json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    )


def audience(alias_arn):
    return hashlib.sha256(alias_arn.encode()).hexdigest()


def parse(event):
    if type(event) is not dict or set(event) != {"approval", "signature"}:
        raise Denied("shape")
    doc = event["approval"]
    if type(doc) is not dict or set(doc) != FIELDS:
        raise Denied("shape")
    for key in ("issued", "expires"):
        if type(doc[key]) is not int or not 0 < doc[key] < 10**11:
            raise Denied("shape")
    patterns = {
        "action": "promote|rollback",
        "source": "[1-9][0-9]{0,15}",
        "target": "[1-9][0-9]{0,15}",
        "sha256": "[A-Za-z0-9+/]{43}=",
        "revision": "[a-zA-Z0-9-]{1,64}",
        "audience": "[0-9a-f]{64}",
    }
    for key, pattern in patterns.items():
        if type(doc[key]) is not str or not re.fullmatch(pattern, doc[key]):
            raise Denied("shape")
    encoded = event["signature"]
    if type(encoded) is not str or len(encoded) > 128:
        raise Denied("signature")
    try:
        signature = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise Denied("signature") from None
    if not 64 <= len(signature) <= 80:
        raise Denied("signature")
    return doc, signature


def check_time(doc, now):
    if not doc["issued"] <= now < doc["expires"] <= doc["issued"] + 300:
        raise Denied("window")


def transition(doc, current, candidate, expected_role):
    if doc["audience"] != audience(current["AliasArn"]):
        raise Denied("audience")
    if (
        current["RevisionId"] != doc["revision"]
        or current["FunctionVersion"] != doc["source"]
    ):
        raise Denied("stale")
    if current.get("RoutingConfig", {}).get("AdditionalVersionWeights"):
        raise Denied("weighted")
    if doc["action"] == "promote":
        if int(doc["target"]) <= int(doc["source"]):
            raise Denied("direction")
    elif (
        int(doc["target"]) >= int(doc["source"])
        or current.get("Description") != "previous=" + doc["target"]
    ):
        raise Denied("rollback")
    if (
        candidate["Version"] != doc["target"]
        or candidate["CodeSha256"] != doc["sha256"]
    ):
        raise Denied("digest")
    if (
        candidate["Role"] != expected_role
        or candidate["Runtime"] != "python3.12"
        or candidate["Handler"] != "index.handler"
        or candidate.get("Layers")
        or candidate.get("Environment", {}).get("Variables")
        or candidate.get("Environment", {}).get("Error")
        or candidate.get("VpcConfig", {}).get("VpcId")
        or candidate.get("FileSystemConfigs")
        or candidate.get("DeadLetterConfig", {}).get("TargetArn")
    ):
        raise Denied("configuration")


def apply(event, kms, client):
    doc, signature = parse(event)
    check_time(doc, int(time.time()))
    try:
        verified = kms.verify(
            KeyId=os.environ["KEY"],
            Message=canonical(doc),
            MessageType="RAW",
            Signature=signature,
            SigningAlgorithm=ALGORITHM,
        )
    except ClientError as error:
        if error.response["Error"]["Code"] == "KMSInvalidSignatureException":
            raise Denied("signature") from None
        raise
    if verified["SignatureValid"] is not True:
        raise Denied("signature")
    name = os.environ["TARGET"]
    current = client.get_alias(FunctionName=name, Name="live")
    try:
        candidate = client.get_function_configuration(
            FunctionName=name, Qualifier=doc["target"]
        )
    except ClientError as error:
        if error.response["Error"]["Code"] == "ResourceNotFoundException":
            raise Denied("missing_version") from None
        raise
    transition(doc, current, candidate, os.environ["EXPECTED_ROLE"])
    check_time(doc, int(time.time()))
    try:
        moved = client.update_alias(
            FunctionName=name,
            Name="live",
            FunctionVersion=doc["target"],
            Description="previous=" + doc["source"],
            RevisionId=doc["revision"],
        )
    except ClientError as error:
        if error.response["Error"]["Code"] in (
            "PreconditionFailedException",
            "ResourceConflictException",
        ):
            raise Denied("conflict") from None
        raise
    return {
        "decision": "allow",
        "reason": doc["action"],
        "version": moved["FunctionVersion"],
    }


def handler(event, context):
    try:
        result = apply(event, boto3.client("kms"), boto3.client("lambda"))
    except Denied as error:
        result = {"decision": "deny", "reason": str(error)}
    record = {**result, "request": context.aws_request_id}
    if result["reason"] not in {"shape", "signature"}:
        record["approval_hash"] = hashlib.sha256(
            canonical(event["approval"])
        ).hexdigest()
    print(json.dumps(record))
    return result
