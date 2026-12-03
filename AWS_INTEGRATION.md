# CloudSentinel AWS integration (read-only)

CloudSentinel now has an optional **Connect live AWS account** source. It uses the existing `cloudsentinel.collector` Boto3 collector to create a normalized snapshot, then submits that snapshot to the existing `/api/analyze` endpoint. The existing NetworkX graph engine and analysis rules remain the analysis engine; no live-cloud resources are modified.

## 1. Configure local AWS credentials

Install the AWS CLI v2 from the official AWS installer, then configure a named profile in PowerShell:

```powershell
aws configure --profile cloudsentinel-readonly
```

Enter credentials for a dedicated read-only identity. Do not paste access keys into the CloudSentinel website, source code, chat, or screenshots. For a production or shared environment, prefer temporary credentials / IAM Identity Center or an assumed role rather than long-lived keys.

The identity needs read permissions for the collector's inventory calls across IAM, S3, EC2, VPC and CloudTrail configuration. Scope permissions to the services and regions you intend to inventory. Do not attach write permissions. Avoid broad data-plane access such as reading S3 object contents; CloudSentinel needs bucket configuration metadata, not customer files.

Check the active profile before running:

```powershell
aws sts get-caller-identity --profile cloudsentinel-readonly
```

## 2. Install and run CloudSentinel

From the folder containing `app.py`:

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m uvicorn app:app --reload
```

Open `http://127.0.0.1:8000`.

## 3. Run a live AWS analysis

1. Open the Cloud Security Workflow.
2. Choose **Connect live AWS account** as the dataset source.
3. Enter profile `cloudsentinel-readonly` (or leave blank to use the default profile).
4. Enter a region, for example `us-east-1`.
5. Click **Analyze environment**.
6. CloudSentinel calls `POST /api/aws/collect`, receives a read-only inventory snapshot, and passes it to the existing `POST /api/analyze` graph pipeline.

The first collector version inventories IAM, S3, EC2, security groups, VPC/subnets and CloudTrail trail configuration. CloudTrail event ingestion is not implemented by this collector; generated demo alerts remain synthetic and must not be described as live detections.

## 4. Safety and interpretation

- The collector uses read-only AWS API calls and does not create, update, or delete cloud resources.
- AWS credentials stay in the local AWS CLI credential chain; the browser form accepts only a profile name and region.
- The collector can return partial inventory when some read permissions are missing. Review collection errors before interpreting results.
- IAM authorization evaluation is intentionally conservative/incomplete: SCPs, session policies, permission boundaries and all resource-based authorization are not fully resolved. Do not treat inferred IAM paths as proof of effective access.
- A public bucket policy status is not by itself proof that an object was publicly readable.
- Inventory is account-wide for the selected collection scope; it is not automatically restricted to a particular lab scenario.
- Start with a dedicated test account and a least-privilege read-only role. Monitor AWS usage and billing.

## 5. API

`POST /api/aws/collect`

```json
{
  "profile": "cloudsentinel-readonly",
  "region": "us-east-1",
  "regions": ["us-east-1"]
}
```

The endpoint returns a normalized snapshot and collection metadata. It does not accept AWS access keys or secret keys.
