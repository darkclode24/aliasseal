![AliasSeal, signed Lambda releases](docs/cover.png)

**AliasSeal** is a cloud security and DevSecOps project on AWS that stops a compromised build pipeline from pushing unapproved code into production. Even if an attacker takes over the build job or container registry, live traffic cannot move without a separate cryptographic approval and runtime policy check.

**[Read the full documentation on GitBook →](https://bintdev.gitbook.io/docs/aliasseal)**

![AliasSeal serverless and container release architecture](docs/architecture.png)

## What it protects against

I deployed and tested the same application across both serverless (AWS Lambda) and containers (Amazon EKS) in AWS Jakarta, then ran real attack simulations against both paths:

| Threat tested | Result | How it was stopped |
| --- | --- | --- |
| Build job trying to deploy directly | Blocked | IAM separates publishing from moving live traffic |
| Unsigned or tampered release approval | Blocked | AWS KMS cryptographic signature verification |
| Replaying an old approval after a rollback | Blocked | Approvals lock to the exact live alias revision |
| Running an unsigned container image | Blocked | Cosign + AWS KMS verification via Kyverno on EKS |
| Tampering with a signed container's startup command | Blocked | Kubernetes admission policy catches runtime overrides |
| Privileged container or writable root filesystem | Blocked | Kubernetes Pod Security (`restricted`) and admission rules |

## Live AWS evidence

I defined the infrastructure in CloudFormation, scanned the container image with Trivy (0 vulnerabilities), and matched every release move against live AWS CloudTrail and EKS audit logs.

![CloudTrail event history for alias changes by the gate](docs/console/cloudtrail-events.png)

*AWS CloudTrail confirming that only the isolated release gate role moved live Lambda traffic.*

![Private Amazon ECR repository showing approved, unsigned, and Cosign signature artifacts](docs/console/ecr-scrubber.png)

*Private Amazon ECR holding the signed release image, the unsigned test image, and its Cosign signature.*

## Technologies used

AWS Lambda, AWS KMS, AWS IAM, AWS CloudFormation, AWS CloudTrail, Amazon CloudWatch, Amazon ECR, Amazon EKS, Docker, Trivy, Cosign, Kyverno, Kubernetes Admission Control, Python, and GitHub Actions.

## Documentation

All technical deep dives, architecture decisions, debugging notes, threat model, deployment runbooks, and all 10 redacted AWS Console screenshots are hosted on **[GitBook](https://bintdev.gitbook.io/docs/aliasseal)**. Thanks for taking a look :)
