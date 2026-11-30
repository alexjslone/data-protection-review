# Cloud Data Protection Review

A read-only collector and report generator that shows a customer how their AWS data is protected, how well, and at what cost.
It runs in the customer's own AWS environment, through a read-only IAM role the customer deploys and can revoke at any time.
It reads configuration metadata only: never object contents, table items, database rows or secrets. Nothing leaves the
customer's environment; the only network calls are to AWS APIs.

## Get it

Open AWS CloudShell (the `>_` icon in the AWS Console; for an organization, sign in to the management account) and paste this one line.
It downloads the latest release, unzips it into a new `data-protection-review` folder and starts `run.sh`:

```bash
mkdir -p data-protection-review && cd data-protection-review && curl -sSLO https://github.com/alexjslone/data-protection-review/releases/latest/download/DataProtectionReview_Bundle.zip && unzip -o DataProtectionReview_Bundle.zip && bash run.sh
```

The only thing fetched from outside AWS is that public zip. The collector itself talks only to AWS APIs.

**If CloudShell cannot reach GitHub** (some networks block it), download **DataProtectionReview_Bundle.zip** from the
[latest release](../../releases/latest) (under **Assets**, not "Source code") on your computer, upload it with Actions > Upload file, and run

```bash
unzip -o DataProtectionReview_Bundle.zip && bash run.sh
```

Do not use the green Code button > Download ZIP: that is the source of this repository, and it unpacks into a subfolder.
If you did, `cd data-protection-review-main` before `bash run.sh`.

Either way, `START_HERE.txt` in the zip and `Deployment_Guide.html` explain each step.

`run.sh` asks a few questions, shows the plan and creates nothing until you say yes. `cleanup.sh` removes what it created.

## What is here

| File | What it is |
|---|---|
| `Deployment_Guide.html` | Step-by-step deployment for one account, an organization, or an organization without `sts:AssumeRole` (IAM Identity Center) |
| `data_risk_assessment_role.yaml` | CloudFormation template for the read-only role. Read it before deploying |
| `data_risk_assessment_org.yaml` | The same role for a whole organization (management account role plus a StackSet) |
| `data_risk_assessment_permission_set.yaml` | The same read-only policy as an IAM Identity Center permission set |
| `SECURITY_REVIEW.md` | Explains every IAM permission, for a customer security review |
| `run.sh`, `cleanup.sh` | Deploy the role and run the assessment; find and remove what was created |
| `collector.py` | The collector and report generator (Python 3.9+, needs only `boto3`) |
| `Sample_*_made_up_data.html` | Sample reports built from made-up data |

## Notes

- This repository is a published copy of the files a partner hands a customer. It is not the development repository.
- Sample reports contain made-up data only.
- Questions or feedback: open an issue.
