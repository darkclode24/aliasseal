# When a broken test looks like a security win

One of my favorite lessons from building AliasSeal happened right at the start. I sent three bad promotion requests to my Lambda gate: one with no signature, one edited after signing, and one with a valid signature for the wrong ZIP hash. None of them moved traffic, so for a second I felt pretty proud of myself until I actually opened the error log for the third one:

```text
AccessDeniedException
lambda:GetAlias
```

The gate had not even checked the ZIP hash yet. It had just crashed on an IAM error, which taught me pretty quickly not to celebrate a failure without reading why it failed :)

## Why only the third request hit that error

I built the scrubber so a single call shows which version answered: version 1 returns the schema and outcome, while version 2 adds the HTTP method, and neither echoes the path or extra fields. That way I can check both `ExecutedVersion` and the JSON body after a move.

The [gate](../service/gate.py) rejected the malformed request locally and asked AWS KMS to verify the signature on the edited one. Only the third request passed both checks and reached `GetAlias`.

## Fixing the IAM gap

I had scoped alias permissions to the qualified alias ARN, while Lambda asked for the unqualified scrubber ARN. Fixing the role policy did not help on the very next call, though, and the drill only started passing after I pushed a small gate code update. [AWS recommends updating the function after changing execution role permissions](https://docs.aws.amazon.com/lambda/latest/dg/permissions-executionrole-update.html), so cached credentials may have been behind that second denial, though I never proved it for sure.

I also hit a couple of tooling surprises along the way. The IAM policy simulator returned `implicitDeny` even for actions that worked live, so I ended up verifying isolation from the deployed policies, real invocations, and CloudTrail instead. Earlier, my first `cfn-guard` rule broke on CloudFormation intrinsic functions because they parse as maps rather than strings, so I updated [the Guard rule](../infra/security.guard) and added [unit tests for the exact IAM grants](../tests/test_stack.py).

Once the role was sorted out, the same three negative tests in the [completed run](../evidence/drill.json) finally failed for the right reasons:

| Request | Recorded reason | Alias unchanged |
| --- | --- | --- |
| Unsigned | `shape` | Yes |
| Changed after signing | `signature` | Yes |
| Signed for the wrong ZIP | `digest` | Yes |

## Trying to replay an approval after a rollback

Next I sent two identical signed promotions for the right ZIP at the same time. Request B won, Request A got `stale`, and `live` started answering from version 2:

```json
{"schema": 2, "outcome": "accepted", "method": "POST"}
```

Replaying that approval right away is too easy since we are already on version 2, so I signed a rollback to version 1 and checked `live` again:

```json
{"schema": 1, "outcome": "accepted"}
```

Now version 1 was back, the ZIP was unchanged, and the approval was still unexpired. Even though both race requests and both replay attempts shared the same approval hash `2e702b989d8bc619c88f02af398888318305c5ff855db3f6c134eebbccb5d331`, sending it a fourth time still failed because the rollback had rotated the alias `RevisionId`. Watching that catch a replay a version-only gate would have missed felt great :D

All three real moves eventually showed up in regional CloudTrail as `UpdateAlias20150331`, where I matched each revision and confirmed the gate role issued the call. The [redacted export](../evidence/trail.json) keeps the event IDs and versions from that automated run without any account details, and a manual rollback I ran afterward is left out of those files.
