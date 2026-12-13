# Running the lab

Everything below runs from the repository root with Python 3.12, AWS CLI v2, and a temporary AWS session in Jakarta using profile `aws-t3code`. Use a dedicated lab account, check your caller identity first, and keep the stack name as `aliasseal` since the operator scripts look for it.

## Build and local checks

```sh
python -m pip install --require-hashes -r requirements.lock
ruff check .
ruff format --check .
python -m unittest discover -s tests -v
python infra/build.py
cfn-lint -r ap-southeast-3 -t build/stack.json
cfn-guard validate -r infra/security.guard -d build/stack.json --show-summary all
python -m tools.verify
```

I ran `cfn-guard` 3.4.0 locally as a standalone binary, while GitHub Actions runs the Python policy tests and `cfn-lint`. If you update dependencies, refresh the lockfile with `uv pip compile requirements-dev.txt --python-version 3.12 --generate-hashes -o requirements.lock` and review the diff.

## Provision a new stack

Inspect the account and review the change set before executing it. These commands assume a brand new stack; for an existing one, create an `UPDATE` change set with a fresh name instead of `CREATE`.

```sh
aws sts get-caller-identity --profile aws-t3code --region ap-southeast-3
aws cloudformation validate-template --template-body file://build/stack.json --profile aws-t3code --region ap-southeast-3
aws cloudformation create-change-set --stack-name aliasseal --change-set-name bootstrap --change-set-type CREATE --template-body file://build/stack.json --capabilities CAPABILITY_IAM --tags Key=Project,Value=AliasSeal Key=Environment,Value=portfolio --profile aws-t3code --region ap-southeast-3
aws cloudformation wait change-set-create-complete --stack-name aliasseal --change-set-name bootstrap --profile aws-t3code --region ap-southeast-3
aws cloudformation describe-change-set --stack-name aliasseal --change-set-name bootstrap --profile aws-t3code --region ap-southeast-3
```

A fresh stack adds 13 resources. Check for unexpected IAM changes or replacements before executing, and remember that once the builder publishes versions and the gate moves `live`, the stack has intentional drift. Before any later stack update, record the live revision, version, and digest so you can confirm routing did not reset.

```sh
aws cloudformation execute-change-set --stack-name aliasseal --change-set-name bootstrap --profile aws-t3code --region ap-southeast-3
aws cloudformation wait stack-create-complete --stack-name aliasseal --profile aws-t3code --region ap-southeast-3
aws cloudformation describe-stacks --stack-name aliasseal --query 'Stacks[0].Outputs' --profile aws-t3code --region ap-southeast-3
```

## Review and promote one release

In a team setup, split these steps across separate temporary sessions and trusted checkouts, giving each role `cloudformation:DescribeStacks` and `cloudformation:GetTemplate` so the scripts can verify the stack tag and template against the local build.

| Step | Additional permissions |
| --- | --- |
| Publish | Invoke the builder only |
| Propose | Read the alias, list versions, and inspect scrubber version configs |
| Sign | Read release state and call `kms:Sign` on the approval key only |
| Submit | Invoke the gate only |
| Smoke test | Invoke the qualified `live` alias only |

Never run the signer from an untrusted pull request checkout. Always review the code locally so the candidate matches the reproduced ZIP, and for a rollback check the baseline output, published digest, and previous version first.

```sh
python -m tools.operator --profile aws-t3code publish
python -m tools.operator --profile aws-t3code promote
```

Swap `promote` for `rollback` when rolling back. Open `build/proposal.json` to check the source, target, audience, expiry, revision, and digest, then match the proposal fingerprint before signing. Keep proposals and signed approvals under `build/` and never commit live approvals or print them in CI logs.

```sh
python -m tools.operator --profile aws-t3code sign --fingerprint "$REVIEWED_SHA256"
python -m tools.operator --profile aws-t3code submit
aws lambda invoke --function-name aliasseal-scrubber:live --cli-binary-format raw-in-base64-out --payload '{"ok":true,"method":"POST"}' --profile aws-t3code --region ap-southeast-3 build/response.json
```

Set `REVIEWED_SHA256` to the 64-character hex digest you verified; the signer still re-reads AWS state independently, so the fingerprint is a review check rather than proof of who reviewed it. The sample release returns schema 2 with `method: POST`, while rollback returns schema 1 without `method`.

## Run the automated drill

The drill signs intentionally broken test cases and shifts live traffic, so only run it in an isolated lab. Re-running it resets the alias to version 1 first and writes new outputs to `build/` without touching the committed evidence.

```sh
python -m tools.drill --profile aws-t3code
python -m tools.audit --profile aws-t3code
python -m tools.trail --profile aws-t3code
python -m tools.verify build/drill.json
```

This lab session needs the operator permissions above plus `kms:GetPublicKey`, IAM/Lambda/KMS/CloudWatch read access for the audit, and `cloudtrail:LookupEvents` for the trail check, all kept separate from the gate role. CloudWatch and CloudTrail can lag a bit, so if a count comes up short, wait a moment and rerun just the read checks while keeping the original `build/drill.json`.

## Troubleshooting a failed release

- `signature` or `digest`. Verify the approved bytes, KMS key, and target version's `CodeSha256`, and stop if anything looks unexplained.
- `stale`, `conflict`, or timeout. Read the live alias and invoke it first since the move may already have landed, then generate a fresh proposal if needed.
- `weighted` or `configuration`. Inspect routing, layers, environment variables, role, and VPC settings to find the drift before signing again.
- Function errors. Trace the CloudWatch request ID; `GateErrors` tracks Lambda exceptions without notifications, whereas policy denials count as normal invocations.
- Compromised signer. Halt releases, notify the key administrator, preserve logs, audit direct alias or IAM edits, and rotate to a new KMS key with a reviewed public key fingerprint.

## Cost and cleanup

When I checked Jakarta pricing, the customer managed KMS key was USD 1 per month plus USD 0.15 per 10,000 asymmetric requests; check [KMS pricing](https://aws.amazon.com/kms/pricing/) before deploying, and note that Lambda, alarms, and 7-day logs can also incur small charges. Nothing runs on a schedule.

Before tearing down the lab, export the public key, evidence, and resource inventory, then delete the stack and verify the functions, roles, logs, and alarm are gone. The KMS key has `Retain` set so it keeps billing until you separately schedule its deletion after checking nothing else depends on it. Keep the exported public key if you still want to verify old approvals later :)

## Independent PR review in GitHub Actions

The [CI workflow](../.github/workflows/check.yml) runs tests on pushes and PRs without any AWS access. To enable the manual review check, set repository variable `RELEASE_REVIEWER_IDS` to the space-separated numeric GitHub user IDs of trusted reviewers and protect `main` so authors cannot edit that list.

Trigger the workflow manually on `main` with an open PR number to verify an independent approval on that exact head commit, and make sure the PR's own test run passed on the same SHA before signing in a trusted checkout. It is a point-in-time check and cannot stop someone with KMS access from signing outside GitHub, so a real team still needs separate signing permissions.
