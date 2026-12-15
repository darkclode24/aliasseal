# Redacted AWS Console captures

These screenshots show the live AliasSeal resources in AWS Jakarta after the automated drill, the manual rollback and promotion check, and the EKS cluster teardown. I masked my account ID, session identity, and ARN account segments before saving them here.

## Serverless release gate

![CloudFormation stacks for AliasSeal](console/cloudformation-stacks.png)

Both persistent CloudFormation stacks stay active: `aliasseal` for the Lambda release gate and `aliasseal-artifacts` for the private ECR repo and image signing key.

![CloudFormation resources in the aliasseal stack](console/cloudformation-resources.png)

The `aliasseal` stack creates 13 baseline resources, keeping `BuilderRole`, `GateRole`, and `ScrubberRole` separate alongside `ApprovalKey` and the `GateErrors` alarm.

![Lambda functions in AliasSeal](console/lambda-functions.png)

Three Python 3.12 functions split the work between publishing (`aliasseal-builder`), release validation (`aliasseal-gate`), and running the workload (`aliasseal-scrubber`).

![Live alias on aliasseal-scrubber](console/lambda-scrubber-aliases.png)

The `live` alias routes 100% of traffic to version `2` and stores `previous=1` in its description so signed rollbacks can only step back one version.

![Execution role on aliasseal-gate](console/lambda-gate-permissions.png)

Only `GateRole` can verify signatures against `ApprovalKey` and call `UpdateAlias` on `aliasseal-scrubber`.

![CloudTrail UpdateAlias event history](console/cloudtrail-events.png)

Regional CloudTrail history logs `UpdateAlias20150331` under `aliasseal-gate`, covering the three automated drill moves plus the two manual operator checks I ran afterward.

![CloudWatch log group for aliasseal-gate](console/cloudwatch-gate-logs.png)

`/aws/lambda/aliasseal-gate` stores the gate's allow and deny records with 7-day retention.

![CloudWatch GateErrors alarm](console/cloudwatch-alarm.png)

`aliasseal-GateErrors` watches for unexpected Lambda exceptions and sits in `OK` state.

## KMS keys and container archive

![KMS customer managed signing keys](console/kms-keys.png)

Two separate `ECC_NIST_P256` signing keys keep Lambda release approvals (`c2b2c72b-...`) isolated from container image signatures (`95a728ee-...`).

![Private ECR repository aliasseal/scrubber](console/ecr-scrubber.png)

The immutable `aliasseal/scrubber` ECR repo still holds the `approved` image, the `unsigned` negative control, and the Cosign `.sig` artifact after I deleted the temporary EKS cluster so it would not keep billing :)
