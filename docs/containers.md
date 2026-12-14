# What EKS refused to run

I wanted a container test that still holds up if a build job can push straight to my private registry. I pushed two builds of the exact same scrubber code into Amazon ECR, added a label to one so its digest changed, and signed only the reviewed digest with Cosign and AWS KMS.

Keeping an unsigned copy in the same repository was a clean negative control because the registry, service account, and app code stayed identical. Its EKS audit record showed that authorization succeeded right up until Kyverno returned HTTP 400 with `no signatures found`, rather than failing on a network timeout or a broken manifest.

## What I measured on 13 December 2026

| Control | Recorded result |
| --- | --- |
| Trivy 0.77.0 | Caught five medium and one low finding in `pip 25.0.1`; zero findings left after stripping `pip` from the image. |
| ECR basic scan | Approved digest finished `COMPLETE` with zero findings. |
| Cosign 2.6.6 | Public key verified the manifest digest and the `sbom.sha256` annotation. |
| Kyverno 1.20.0 | Allowed the signed pod and blocked the unsigned one. |
| Native ValidatingAdmissionPolicy | Blocked an unapproved registry, mounted token, writable root, command override, and extra sidecar. |
| Pod Security Admission | Restricted profile returned HTTP 403 on the privileged container probe. |
| RBAC | Scrubber service account could neither read secrets nor patch deployments in its namespace. |
| Live deployment | Two ready replicas ran on separate workers with the signed digest and returned the expected JSON response. |

The eight probes ran as server-side dry runs, and I deployed a separate two-replica Deployment behind a `ClusterIP` service to verify the live response over a local port forward.

![Private ECR archive with approved, unsigned, and Cosign signature artifacts](console/ecr-scrubber.png)

## Design choices and limits

I pinned the Python base image and kept the Docker context limited to the application files so the container server imports the same [release handler](../workload/release.py) as Lambda. The non-root user needs no writable filesystem or Kubernetes credentials, and the tiny Python HTTP server is strictly for this private lab rather than public traffic.

[Kyverno image validation](https://kyverno.io/docs/policy-types/image-validating-policy/) checks the Cosign signature with public transparency logs disabled so private image metadata never leaves the account. Cosign binds the SBOM hash at release time, while admission checks the signature itself without re-evaluating scan age.

My [native CEL policy](../containers/admission.yaml) evaluates pods after mutation and blocks command overrides and sidecars because a valid image signature says nothing about how someone overrides its entrypoint. Those rules apply only inside the `aliasseal` namespace and cannot stop a cluster admin or a replayed older signed image, which is a separate problem from Lambda's revision check.

To keep lab costs low, I spun up a temporary cluster with two small nodes, one Kyverno replica, public worker subnets without NAT gateways, IMDSv2 enforced at hop limit 1, and a Kubernetes API locked to my single operator `/32`. Kyverno authenticates to ECR through IRSA scoped to its exact service account, with `ecr:GetAuthorizationToken` on `*` and image reads limited to `aliasseal/scrubber`. Neither Kyverno nor the worker nodes can sign anything.

## Two snags I hit along the way

First, the default ECR credential helper returned empty credentials on my initial push, so I pinned helper v0.13.0 with a dedicated Docker config and kept all registry auth out of the repo.

Second, my initial privileged pod test left `allowPrivilegeEscalation: false` alongside `privileged: true`, so Kubernetes rejected it at schema validation with HTTP 422 instead of letting Pod Security Admission run. Fixing both fields in [admission.py](../tools/admission.py) got the real HTTP 403 I actually wanted to test :)

## Reproducing or inspecting the lab

With AWS read access, you can verify the original Cosign signature in ECR against KMS without spinning up a cluster:

```sh
python -m tools.image verify --profile aws-t3code
```

To run a fresh live exercise from scratch, you need Docker with the containerd image store, Trivy 0.77.0, AWS CLI v2, kubectl 1.36, Helm 4.3.3, Guard 3.4.0, ECR credential helper 0.13.0, and Cosign 2.6.6. Validate the CloudFormation templates first:

```sh
cfn-lint -r ap-southeast-3 -t infra/lab.yaml infra/artifacts.yaml
cfn-guard validate -r infra/containers.guard -d infra/lab.yaml infra/artifacts.yaml --show-summary all
```

Build and scan the image locally, deploy the persistent `aliasseal-artifacts` stack once via a reviewed change set, and publish and sign the reviewed digest:

```sh
python -m tools.image build
aws cloudformation deploy --profile aws-t3code --region ap-southeast-3 --stack-name aliasseal-artifacts --template-file infra/artifacts.yaml --tags Project=AliasSeal Environment=artifacts --no-execute-changeset
python -m tools.image publish --profile aws-t3code --tag "$RELEASE_TAG" --digest "$REVIEWED_DIGEST"
```

Next, deploy the temporary `aliasseal-lab` cluster with your `/32` `OPERATOR_CIDR`, generate and deploy the cluster-specific IRSA reader stack, install pinned Kyverno 3.10.0, run the admission probes, and capture the signed receipt:

```sh
aws cloudformation deploy --profile aws-t3code --region ap-southeast-3 --stack-name aliasseal-lab --template-file infra/lab.yaml --capabilities CAPABILITY_IAM --parameter-overrides OperatorCIDR="$OPERATOR_CIDR" --tags Project=AliasSeal Environment=lab --no-execute-changeset
python infra/reader.py --profile aws-t3code
aws cloudformation deploy --profile aws-t3code --region ap-southeast-3 --stack-name aliasseal-reader --template-file build/reader.json --capabilities CAPABILITY_IAM --tags Project=AliasSeal Environment=reader --no-execute-changeset
helm pull kyverno --version 3.10.0 --repo https://kyverno.github.io/kyverno/ --destination build
python -m tools.cluster configure --profile aws-t3code --tag "$RELEASE_TAG"
python -m tools.cluster install --profile aws-t3code
python -m tools.admission --profile aws-t3code --unsigned "$UNSIGNED_TAG" --deploy
python -m tools.capture --profile aws-t3code
python -m tools.receipt build/export
```

## Cleanup and cost

Once `build/export` passes `tools.receipt`, delete `aliasseal-lab` and `aliasseal-reader` and confirm the VPC, workers, EBS volumes, log group, and OIDC provider are gone while leaving `aliasseal-artifacts` intact. In Jakarta, the temporary cluster and two small workers ran roughly USD 0.17 per hour before logs and transfer, and the retained KMS image signing key is around USD 1 per month plus minor [ECR storage](https://aws.amazon.com/ecr/pricing/). Check [EKS pricing](https://aws.amazon.com/eks/pricing/) before deploying.

## What the offline receipt proves

The [signed receipt](../evidence/eks/receipt.json) and `python -m tools.receipt` verify the operator's ECDSA signature, the normalized hashes of the container and infrastructure source files, and the exact bytes of [scrubber.cdx.json](../evidence/eks/scrubber.cdx.json). Because the operator signed that export rather than AWS itself, anyone who controls the repository could replace both the key and verifier; comparing the key fingerprint directly against KMS is still the independent check.
