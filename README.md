![AliasSeal, signed Lambda releases](docs/cover.png)

I built AliasSeal because I wanted to see how much damage a compromised build job can still do if it can publish new AWS Lambda versions but cannot move the `live` alias on its own. Every traffic switch has to go through a separate release gate with a short-lived approval signed by AWS KMS.

[Build notes](docs/build-notes.md) · [Permissions and limits](docs/design.md) · [Run the lab](docs/operations.md)

## What happened after a rollback

During a live run in AWS Jakarta on 13 December 2026, I ended up signing two approvals twelve seconds apart for the exact same promotion from version 1 to version 2. Between them I rolled back to version 1 and tried replaying the first approval, which still had nearly three minutes left and a valid KMS signature, yet the gate rejected it as `stale`.

Rolling back restored version 1, but Lambda still assigned the alias a brand new revision ID, so the revision locked inside the first approval no longer matched what was live:

| Signed request | Traffic | Alias revision before the change |
| --- | --- | --- |
| Promote | 1 → 2 | `37d28f18` |
| Roll back | 2 → 1 | `9e124d14` |
| Promote again | 1 → 2 | `9fd56c3f` |

## What I tested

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
<summary>How the gate works and what AWS recorded</summary>

```mermaid
flowchart LR
    B[Builder] -->|Publish ZIP| V[Numbered version]
    O[Operator] -->|Request signature| K[AWS KMS]
    O -->|Signed approval| G[Release gate]
    G -->|Verify signature| K
    G -->|Check ZIP hash| V
    G -->|UpdateAlias with RevisionId| A[live alias]
    A -->|Routes requests| V
```

![CloudTrail event history for alias changes by the gate](docs/console/cloudtrail-events.png)

The console capture includes a couple of manual tests I ran afterward, while the table above comes strictly from the automated drill. Everything ran from one admin session, so this lab proves what the runtime roles enforce rather than independent two-person review.

</details>

## Where I stopped for now

This first milestone covers one Lambda function and one `live` alias. Next I want to take the same [event scrubber](workload/release.py) into a container on EKS and see whether a signed image alone stops someone from overriding the command Kubernetes runs. Thanks for taking a look :)
