"""Only the package embedded by the infrastructure build can be published."""

import base64
import hashlib
import os

import boto3

PACKAGE = "__RELEASE_ZIP__"


def handler(event, context):
    if event != {"action": "publish"}:
        raise ValueError("expected publish")
    client = boto3.client("lambda")
    name = os.environ["TARGET"]
    code = base64.b64decode(PACKAGE, validate=True)
    digest = base64.b64encode(hashlib.sha256(code).digest()).decode()
    for page in client.get_paginator("list_versions_by_function").paginate(
        FunctionName=name
    ):
        for obj in page["Versions"]:
            if obj["Version"].isdigit() and obj["CodeSha256"] == digest:
                return {"version": obj["Version"], "sha256": digest}
    result = client.update_function_code(FunctionName=name, ZipFile=code, Publish=True)
    if result["CodeSha256"] != digest or not result["Version"].isdigit():
        raise RuntimeError("unexpected published package")
    return {"version": result["Version"], "sha256": digest}
