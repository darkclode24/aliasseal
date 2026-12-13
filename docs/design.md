# What I trust during a release

I started with a build job that could put a new package into Lambda. If that job could also move the production alias, a compromise of the job would make review optional. I wanted to see what I could still protect after publication.

## The unit of approval

I sign a transition. The exact fields are in [gate.py](../service/gate.py). The message starts with the bytes `aliasseal/v1` and a newline, followed by sorted compact JSON. The schema permits only constrained ASCII strings and integer timestamps. I reject unknown keys, Boolean timestamps, unnumbered targets and oversized signatures.

| Field | Question answered |
| --- | --- |
| `audience` | Is this the SHA-256 of the exact alias ARN, including account and region? |
| `source` and `revision` | Did I review the same state the gate now sees? |
| `action` and `target` | Am I advancing to a higher version or restoring the immediately previous lower version? |
| `sha256` | Does Lambda report the approved ZIP digest for that numbered version? |
| `issued` and `expires` | Is the approval valid now and limited to at most five minutes? |

The operator requests three minutes. The gate checks time again before the write. I used KMS P-256 with [ECDSA_SHA_256](https://docs.aws.amazon.com/kms/latest/APIReference/API_Verify.html). The private key stays in KMS. The gate always uses its configured key and algorithm.

The local packager fixes the ZIP timestamp, file permissions and path. Two machines can build the same bytes even when their working directories differ. A digest establishes byte identity. It says nothing about the safety of the source. I still need code review and dependency checks.

## The race I cared about

Suppose two jobs read version 1 at revision A. They can both pass a read-only check. I send A as `RevisionId` in [UpdateAlias](https://docs.aws.amazon.com/lambda/latest/api/API_UpdateAlias.html). Lambda checks it during the write. After the first move, the second job either reads a stale revision or loses the conditional write. The live drill observed a stale read. A unit test covers the write conflict.

Rollback creates another revision. Even if the alias points to version 1 again, the original approval names revision A. This let me avoid a separate nonce table and a second write that could fail after traffic had moved.

I store `previous=N` in the alias description in the same update. The gate only permits a signed rollback to that lower version. I reject weighted routing because a single source version cannot describe a traffic split. This design assumes one controlled writer. An administrator can edit the description or move the alias directly.

## Who can do what

| Principal | Scope in this stack | Remaining risk |
| --- | --- | --- |
| Builder Lambda | List versions and publish code on one scrubber | The handler embeds a fixed archive. A compromised builder with its role could change the unpublished code and publish other versions. |
| Gate Lambda | Verify with one key, read qualified configuration and manage aliases on the scrubber | The code fixes the name to `live`. IAM authorizes alias management on the function. Compromise of the gate could bypass policy. |
| Scrubber Lambda | Write streams in its own log group | Do not give this role business data or permission to move aliases. |
| Approval operator | Review and sign using KMS | A malicious signer can approve harmful bytes. The key policy delegates access to account IAM. |
| Stack administrator | Change infrastructure and grants | This identity is outside the protection offered by the gate. |

I use [lambda:SourceFunctionArn](https://docs.aws.amazon.com/lambda/latest/dg/permissions-source-function-arn.html) on non-log grants. Runtime role trust allows the Lambda service. I would restrict who can pass these roles and update the functions in a shared account. My policy audit checks inline actions and resources and looks for extra attached policies. It does not compute every effective permission in the account.

## What the gate leaves out

- Consumers must invoke `live`. A caller with unqualified invoke rights can reach `$LATEST` outside this path.
- I check the execution role ARN, handler and runtime, and reject layers, custom environment variables, VPC attachment, file systems and a dead-letter destination. These checks cannot detect changes inside the referenced role's policies or every runtime setting.
- The KMS signature is an approval over release metadata. AWS Lambda code signing, build provenance, independent reviewers and organization-wide deployment restrictions are separate controls.
- CloudWatch logs expire after seven days. CloudTrail event history is useful for this exercise. I would send a dedicated trail to independently controlled storage for an incident investigation.
