"""Offline signature and transcript checks. No network or AWS session required."""

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from infra.build import digest
from service.gate import canonical, parse


def check(ok, message):
    if not ok:
        raise ValueError(message)


def verify(report):
    key_bytes = base64.b64decode(report["public_key_der"], validate=True)
    key = serialization.load_der_public_key(key_bytes)
    check(
        isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1),
        "unexpected public key",
    )
    records = report["records"]
    rows = {row["case"]: row for row in records}
    check(
        len(rows) == len(records) == len({row["request"] for row in records}),
        "duplicates",
    )
    approved = [row for row in records if row.get("decision") == "allow"]
    proofs = report["consumed_approvals"]
    check(len(proofs) == len(approved) in (3, 4), "approval count")
    seen = set()
    chain = []
    for proof, row in zip(proofs, approved, strict=True):
        doc, sig = parse(proof)
        key.verify(sig, canonical(doc), ec.ECDSA(hashes.SHA256()))
        check(0 < doc["expires"] - doc["issued"] <= 300, "invalid window")
        check(doc["revision"] not in seen, "revision reused")
        seen.add(doc["revision"])
        check(
            doc["target"] == row["version"] and doc["action"] == row["reason"],
            "mismatched decision",
        )
        if chain:
            check(
                doc["source"] == chain[-1]["target"]
                and doc["audience"] == chain[-1]["audience"],
                "broken chain",
            )
        if doc["action"] == "promote":
            check(doc["sha256"] == digest(), "candidate ZIP differs")
        chain.append(doc)
    first, undo, again = chain[-3:]
    check(
        [d["action"] for d in chain[-3:]] == ["promote", "rollback", "promote"],
        "action order",
    )
    check(
        first["source"] == undo["target"] and first["target"] == again["target"],
        "rollback mismatch",
    )
    check(int(first["source"]) < int(first["target"]), "backwards promotion")
    for case, reason in {
        "unsigned": "shape",
        "tamper": "signature",
        "wrong artifact": "digest",
        "other audience": "audience",
        "expired": "window",
        "wrong direction": "rollback",
        "replay": "stale",
        "downgrade": "direction",
        "replay after rollback": "stale",
    }.items():
        r = rows[case]
        check(
            (r["decision"], r["reason"], r["unchanged"]) == ("deny", reason, True), case
        )
    race = [rows["race A"], rows["race B"]]
    check(sorted(r["decision"] for r in race) == ["allow", "deny"], "race")
    check(
        next(r for r in race if r["decision"] == "deny")["reason"]
        in ("stale", "conflict"),
        "race loser",
    )
    for case in ("baseline", "promoted", "rolled back", "final"):
        old = case in ("baseline", "rolled back")
        check(rows[case]["executed"] == first["source" if old else "target"], case)
        expected = (
            {"schema": 1, "outcome": "accepted"}
            if old
            else {"schema": 2, "outcome": "accepted", "method": "POST"}
        )
        check(rows[case]["response"] == expected, case)
    print("Public key SHA-256", hashlib.sha256(key_bytes).hexdigest())
    print(f"Verified {len(proofs)} signatures, candidate ZIP and recorded decisions")


if __name__ == "__main__":
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "evidence/drill.json")
    verify(json.loads(path.read_text(encoding="utf-8")))
