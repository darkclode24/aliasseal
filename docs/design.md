# What I trust during a release

If a build job can both publish new Lambda packages and move the production alias, compromising that job makes code review optional. AliasSeal splits those two steps so a published artifact still cannot take live traffic without a separate signed approval.

## What gets signed

Each approval authorizes one specific transition using the schema in [gate.py](../service/gate.py): the prefix `aliasseal/v1` and a newline, followed by sorted compact JSON with constrained ASCII strings and integer timestamps. Unknown keys, boolean timestamps, unnumbered targets, and oversized signatures all get rejected upfront.

| Field | Question answered |
| --- | --- |
| `audience` | Does this match the SHA-256 of the exact alias ARN, including account and region? |
| `source` and `revision` | Did the reviewer inspect the same alias state the gate sees right now? |
| `action` and `target` | Are we promoting to a higher version or rolling back to the immediately previous one? |
| `sha256` | Does Lambda report the approved ZIP digest for that numbered version? |
| `issued` and `expires` | Is the approval currently valid and capped at five minutes or less? |

The operator tool asks for a three-minute window, and the gate re-checks the clock right before writing. Signatures use a KMS P-256 key with [ECDSA_SHA_256](https://docs.aws.amazon.com/kms/latest/APIReference/API_Verify.html) so the private key never leaves KMS, and the gate hardcodes its configured key and algorithm.

To keep hashes reproducible across machines, the local packager normalizes ZIP timestamps, permissions, and paths. A matching digest proves byte identity, not safe code, so normal code review and dependency checks still matter.

## Handling races and rollbacks without a nonce table

Two concurrent requests that both read version 1 at revision A can pass a read-only check, which is why the gate forwards A as `RevisionId` in [UpdateAlias](https://docs.aws.amazon.com/lambda/latest/api/API_UpdateAlias.html). Lambda enforces that revision on the write itself, so once the first move lands, the second either sees a stale read or hits a write conflict. The live drill caught a stale read, and a unit test covers the write conflict.

Because every rollback also rotates the revision ID, replaying an older approval for revision A fails automatically even when the alias points back to version 1. That saved me from maintaining a separate nonce table or risking a second write that could fail after traffic had already shifted :)

In the same update, the gate writes `previous=N` into the alias description and only permits signed rollbacks to that lower version. Weighted routing is rejected because one source version cannot represent a traffic split, and the whole model assumes one controlled writer since an admin can still edit the alias directly.

## Who can do what

| Principal | Scope in this stack | Remaining risk |
| --- | --- | --- |
| Builder Lambda | List versions and publish code on one scrubber | The sample handler embeds a fixed archive, so a compromised builder role could publish other versions. |
| Gate Lambda | Verify with one key, read qualified config, and manage aliases on the scrubber | The code pins the alias name to `live`, while IAM grants alias management on the function; compromising the gate bypasses policy. |
| Scrubber Lambda | Write logs to its own log group | Keep business data and alias permissions off this role. |
| Approval operator | Review and sign using KMS | A malicious signer can approve bad bytes, and the key policy delegates access to account IAM. |
| Stack administrator | Change infrastructure and IAM grants | Outside the protection offered by the gate. |

Non-log grants use [lambda:SourceFunctionArn](https://docs.aws.amazon.com/lambda/latest/dg/permissions-source-function-arn.html), and in a shared account I would also restrict who can pass these roles or update the functions. My audit script checks inline policies and unexpected attachments, though it does not evaluate every effective permission across the account.

## What the gate does not cover

- Callers must invoke `live`, since anyone with unqualified invoke permission can still hit `$LATEST` directly.
- The gate verifies the execution role ARN, handler, and runtime, and blocks layers, custom environment variables, VPCs, file systems, and dead-letter queues, but it cannot detect edits inside the referenced role's policies.
- KMS signatures cover release metadata only; Lambda code signing, build provenance, independent reviewers, and org-level guardrails are separate controls.
- CloudWatch logs expire after seven days, and for real incident response I would ship a dedicated CloudTrail trail to separately controlled storage instead of relying on regional event history.
