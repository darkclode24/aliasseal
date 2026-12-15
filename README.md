![AliasSeal, signed Lambda releases](docs/cover.png)

I built AliasSeal because I wanted to see how much damage a compromised build job can still do if it can publish new artifacts without having permission to put them into production. I tested that boundary across two AWS runtimes using the same [Python event scrubber](workload/release.py): a KMS-gated Lambda alias and an EKS cluster enforcing Cosign signatures alongside Kubernetes admission policies.

[Build notes](docs/build-notes.md) · [Permissions and limits](docs/design.md) · [Container and EKS notes](docs/containers.md) · [AWS Console captures](docs/console.md) · [Run the lab](docs/operations.md)

![AliasSeal serverless and container release architecture](docs/architecture.png)

*Figure 1. Keeping artifact publishing separate from runtime enforcement across Lambda and EKS.*

## Lambda: what happened after a rollback

During a live run in AWS Jakarta on 13 December 2026, I ended up signing two approvals twelve seconds apart for the exact same promotion from version 1 to version 2. Between them I rolled back to version 1 and tried replaying the first approval, which still had nearly three minutes left and a valid KMS signature, yet the gate rejected it as `stale`.

Rolling back restored version 1, but Lambda still assigned the alias a brand new revision ID, so the revision locked inside the first approval no longer matched what was live:

| Signed request | Traffic | Alias revision before the change |
| --- | --- | --- |
| Promote | 1 → 2 | `37d28f18` |
| Roll back | 2 → 1 | `9e124d14` |
| Promote again | 1 → 2 | `9fd56c3f` |

Across the [Jakarta run](evidence/drill.json), I matched 13 gate decisions to [CloudWatch logs](evidence/audit.json) and all three live alias moves to [CloudTrail events](evidence/trail.json).

| Request | Result |
| --- | --- |
| Missing signature or edited approval | Both denied |
| Signed approval for the wrong ZIP | Denied |
| Wrong destination or expired approval | Both denied |
| Invalid rollback or downgrade marked as promotion | Both denied |
| Two simultaneous copies of one approval | One accepted, one denied |
| Replay before and after rollback | Both denied |
| Signed rollback and fresh promotion | Both accepted |

<details>
<summary>CloudTrail event history for the Lambda gate</summary>

![CloudTrail event history for alias changes by the gate](docs/console/cloudtrail-events.png)

The console capture includes a couple of manual tests I ran afterward, while the table above comes strictly from the automated drill. Everything ran from one admin session, so this lab proves what the runtime roles enforce rather than independent two-person review.

</details>

## EKS: when the image is signed, but the pod spec is not

Next I packaged the same scrubber into a non-root Docker image, stripped `pip` after Trivy flagged six findings in it, signed the digest with Cosign and AWS KMS, and pushed it to private Amazon ECR next to an unsigned copy. Kyverno let the signed image through and blocked the unsigned one.

Signing the digest alone does not control how Kubernetes launches the container, though. Keeping the exact same signed digest, I added one line to the pod spec:

```yaml
command: ["/bin/false"]
```

The Cosign signature stayed valid even though the container would have exited immediately instead of serving traffic, so a [separate ValidatingAdmissionPolicy rule](containers/admission.yaml) caught the override and rejected it with `AS05`.

| Admission probe | Result | Enforcing control |
| --- | --- | --- |
| Approved signed pod | Allowed | Kyverno, CEL, and Pod Security |
| Unsigned image in same ECR repo | Denied | Kyverno image verification |
| Image from unapproved registry | Denied | Native CEL (`AS01`) |
| Mounted service account token | Denied | Native CEL (`AS02`) |
| Writable root filesystem | Denied | Native CEL (`AS03`) |
| Command override on signed image | Denied | Native CEL (`AS05`) |
| Extra sidecar container | Denied | Native CEL (`AS06`) |
| Privileged container | Denied | Pod Security Admission (`restricted`) |

All eight probes matched EKS audit logs in the [signed receipt](evidence/eks/receipt.json), alongside the [CycloneDX SBOM](evidence/eks/scrubber.cdx.json). After deploying two replicas on separate workers and confirming a live response, I deleted the temporary EKS cluster so it would not burn through my credits :)

![Private Amazon ECR repository showing approved, unsigned, and Cosign signature artifacts](docs/console/ecr-scrubber.png)

*Figure 2. Private ECR archive holding the `approved` image, the `unsigned` test build, and the Cosign `.sig` artifact.*

If you want the full story of what broke during testing, all 10 redacted screenshots, or steps to reproduce either path, check the [build notes](docs/build-notes.md), [AWS Console captures](docs/console.md), [Lambda runbook](docs/operations.md), or [container runbook](docs/containers.md). Thanks for taking a look :)
