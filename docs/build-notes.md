# When a rejected release still meant my test was broken

Early in testing, I threw three bad requests at my Lambda release gate: one without a signature, one edited after signing, and one carrying a valid signature for the wrong ZIP file. Traffic stayed on version 1 every time, and I almost logged three passing tests before I actually checked the error for the third one :)

Instead of a digest mismatch, Lambda had returned `AccessDeniedException` on `lambda:GetAlias`, which meant the gate had crashed on an IAM error before it ever compared the ZIP hashes.

## Why only the third request hit that error

Inside [gate.py](../service/gate.py), malformed payloads fail during parsing and tampered approvals fail at KMS verification, so neither of the first two requests ever called Lambda. Because the third request had a valid signature, it was the first one that got far enough to read the alias.

I had scoped alias permissions to the qualified alias ARN, whereas Lambda checked against the unqualified function ARN. Fixing the role policy did not clear the very next invocation, though, and the drill only started passing after I pushed a small gate code update. [AWS recommends updating the function after changing execution role permissions](https://docs.aws.amazon.com/lambda/latest/dg/permissions-executionrole-update.html), so cached credentials may explain that second denial, even if I never isolated it for sure.

I ran into one more surprise with the IAM policy simulator, which reported `implicitDeny` for actions that succeeded live. Rather than trusting the simulator, I verified the deployed policies and CloudTrail session issuers directly and updated [verify.py](../tools/verify.py) so every negative test checks the exact denial reason:

| Request | Expected and recorded reason |
| --- | --- |
| Unsigned | `shape` |
| Edited after signing | `signature` |
| Valid signature, wrong ZIP | `digest` |

![Execution role on aliasseal-gate](console/lambda-gate-permissions.png)

## Checking which code actually ran

Next I fired two identical signed promotions in parallel. Request B won, Request A came back `stale`, and invoking `live` returned version 2 with the new `method` field:

```json
{"schema": 2, "outcome": "accepted", "method": "POST"}
```

After a signed rollback, the same invocation dropped back to version 1:

```json
{"schema": 1, "outcome": "accepted"}
```

At that point version 1 was back in service and the original approval had not expired, so I replayed it and got `stale` anyway because the rollback had rotated the alias revision ID. Checking only version numbers would have let that slip right past me :D

The [three CloudTrail records](../evidence/trail.json) let me match each live revision write back to its signed approval. I also ran a couple of manual operator commands afterward, which show up in the console screenshot below rather than the [automated transcript](../evidence/drill.json).

![The live alias points to version 2 and records version 1 as the previous target](console/lambda-scrubber-aliases.png)

## Falling for the same false positive on EKS

Funny enough, I caught myself making the exact same mistake when testing a privileged container on Kubernetes. I copied the approved pod manifest, set `privileged: true`, and got an immediate refusal, except the API server returned HTTP 422 instead of a policy denial.

Because the copied manifest still had `allowPrivilegeEscalation: false`, Kubernetes threw out the contradictory spec during schema validation before Pod Security Admission ever ran. Once I [fixed both fields in the test](../tools/admission.py) and ran the dry run again, the restricted Pod Security profile blocked it with HTTP 403. That is why the [signed EKS receipt](../evidence/eks/receipt.json) pairs each decision with its matching EKS audit code, and the [container notes](containers.md) walk through the other seven probes.

If you want to see what the gate trusts and what stays outside its reach, the [design notes](design.md) lay out the full threat model, and [console.md](console.md) has all 10 redacted AWS screenshots.
