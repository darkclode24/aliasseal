"""Verify a portable lab receipt and its signed references without AWS access."""

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tools.drill import require

INPUTS = [
    "containers/Dockerfile",
    "containers/server.py",
    "workload/release.py",
    "containers/admission.yaml",
    "containers/namespace.yaml",
    "containers/workload.yaml",
    "containers/kyverno-values.yaml",
    "infra/lab.yaml",
    "infra/reader.py",
    "infra/artifacts.yaml",
]
ARCHIVED = {"containers/Dockerfile": Path("evidence/eks/Dockerfile.recorded")}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    return {
        name: sha(ARCHIVED.get(name, Path(name)).read_text(encoding="utf-8").encode())
        for name in INPUTS
    }


def message(doc):
    return (
        b"aliasseal/eks/exercise/v1\n"
        + json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    )


def verify(folder):
    receipt = json.loads((folder / "receipt.json").read_text(encoding="utf-8"))
    doc = receipt["statement"]
    public = base64.b64decode(receipt["public_key_der"], validate=True)
    key = serialization.load_der_public_key(public)
    require(
        isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1),
        "unexpected key",
    )
    key.verify(
        base64.b64decode(receipt["signature"], validate=True),
        message(doc),
        ec.ECDSA(hashes.SHA256()),
    )
    require(
        doc["inputs"] == sources(), "source files differ from the recorded exercise"
    )
    sbom = (folder / "scrubber.cdx.json").read_bytes()
    require(sha(sbom) == doc["sbom_sha256"], "SBOM digest differs")
    lab = doc["lab"]
    require(
        lab["approved"] in json.loads(sbom)["metadata"]["component"]["purl"],
        "SBOM subject differs",
    )
    require(
        lab["approved"] != lab["unsigned"]
        and lab["runtime_digests"] == [lab["approved"]] * 2,
        "incorrect deployed image",
    )
    require(lab["ready_replicas"] == lab["distinct_workers"] == 2, "placement differs")
    cases = {i["case"]: i["outcome"] for i in lab["admission"]}
    expected = dict.fromkeys(
        [
            "unsigned",
            "other-registry",
            "token",
            "writable",
            "override",
            "privileged",
            "sidecar",
        ],
        "deny",
    )
    require(
        cases == {**expected, "approved": "allow"}
        and len(lab["admission"]) == len(cases),
        "unexpected outcomes",
    )
    require(
        len(doc["audit"]) == len(cases)
        and {row["case"] for row in doc["audit"]} == set(cases),
        "incomplete audit",
    )
    for event in doc["audit"]:
        require(
            (
                event["code"] == 201
                if cases[event["case"]] == "allow"
                else 400 <= event["code"] < 500
            ),
            "audit mismatch",
        )
    require(not doc["trivy"]["release"]["findings"], "expected clean release scan")
    print("Signing key SHA-256", sha(public))
    print(
        "Verified signed exercise, source hashes, SBOM and",
        len(cases),
        "admission decisions",
    )
    return doc


if __name__ == "__main__":
    verify(Path(sys.argv[1] if len(sys.argv) > 1 else "evidence/eks"))
