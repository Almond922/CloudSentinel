# CloudSentinel
Threat-aware cloud misconfiguration and attack path analyzer — academic research prototype.

## Quick start
Python 3.11 recommended. From the repository root:

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app:app --reload
# Open http://127.0.0.1:8000
python -m pytest -q
```

The Cloud Security dashboard defaults to a live Azure subscription scan. The source selector also offers the 160-environment synthetic benchmark and the 24 original sample cases; these are clearly labelled demonstration datasets and are analyzed by the same graph and detection engine, separately from live Azure data. Synthetic benchmark fixtures remain in the repository for offline unit tests and benchmark evaluation, but are not used as the dashboard's live inventory. Select case_00 for a two-edge candidate path or case_04 for an additional public-read path.

## Architecture
Read-only Azure/AWS collectors or explicitly uploaded snapshots → normalized resources → policy evaluation → NetworkX directed graph → bounded path enumeration → ATT&CK and vulnerability context → risk prioritisation → detection guidance and remediation → FastAPI web dashboard.

| Module | File |
|---|---|
| AWS inventory | cloudsentinel/collector.py |
| Graph, policy checks, rules, drift, paths, scoring, remediation | cloudsentinel/engine.py |
| ATT&CK, KEV and EPSS feeds | cloudsentinel/intel.py |
| CLI | main.py |
| FastAPI dashboard | app.py + index.html |
| Dataset generator | generate_dataset.py |
| Evaluation | evaluate.py |
| Tests and CI | tests/, .github/workflows/ |

## Live inventory
Use an authorized isolated AWS account, temporary read-only credentials, and an AWS CLI SSO profile. Required API access includes IAM GetAccountAuthorizationDetails, S3 ListAllMyBuckets/GetBucketPublicAccessBlock, EC2 DescribeInstances/DescribeSecurityGroups. No write API is called.

```bash
aws configure sso --profile cloudsentinel
aws sso login --profile cloudsentinel
mkdir private
python main.py --profile cloudsentinel --region ap-south-1 --output private/snapshot.json
```

Upload the snapshot in the dashboard. Keep private snapshots out of Git. Live IAM paths are deliberately suppressed because complete authorization context is not collected. This is inventory and posture scanning, not a complete live attack-path product. EC2 collection is single-region. CloudTrail, MFA collection, full S3 policy/ACL evaluation, account-wide public access checks, and live role trust normalization are not implemented.

## Snapshot schema
`resources` is a list of objects with unique `id` and `type` (user, role, bucket, instance, security_group). Identities may have `entry`, `statements` (effect, actions, resources, condition, unsupported), `trust` (explicit principal IDs), and `restricted`. Buckets may have `criticality` (0–10), `public_read` (independently established), `public_block`. `verified_cves` is optional. Offline fixtures assume same-account unconditional policies, no unmodeled restrictions. Never interpret an unknown as a confirmed authorization. Entry means assumed compromise, not observed compromise.

## Analysis and limitations
The engine computes actual graph edges from normalized policy statements, rather than hardcoding paths. It handles wildcard matching, explicit deny, explicit trust and conservative unknowns. It is not a complete AWS IAM simulator: conditions, SCPs, session policies, permission boundaries, cross-account semantics, NotAction/NotResource, resource-policy grants and state-changing privilege escalation are not modeled. PassRole alone does not prove escalation. Network findings are not treated as proof of compromise. The S3 object wildcard check is a simplified whole-bucket model. Graph paths are bounded to five edges and 1,000 results; results may be incomplete. ATT&CK tags are behavioral context, not incident evidence.

Risk = 5 × target criticality × product of heuristic edge confidence × maximum applicable technique weight. This is not a calibrated probability. Remediation greedily maximizes summed risk reduction over enumerated paths with equal assumed change costs. It is not guaranteed globally minimal; it removes graph edges only, never changes AWS. Validate operational dependencies and re-collect after approved fixes.

## Threat intelligence
`python main.py --intel` fetches ATT&CK STIX group-technique relationships and uses historical group counts as weights (1–2). KEV/EPSS context is fetched only for explicitly supplied verified CVEs; CVE data is displayed separately and does not change IAM risk. Internet access required; CLI errors are surfaced. Dashboard falls back to neutral weights on feed errors. Sources: https://attack.mitre.org/ ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; https://www.first.org/epss/ .

## Drift
`python main.py --snapshot data/case_04.json --baseline data/case_00.json` compares resources by ID and reports added, removed and changed records. For meaningful drift use two snapshots of the same environment. Comparison is structural, not semantic policy equivalence.

## Dataset and evaluation
The legacy set has 24 hand-written JSON fixtures (`data/case_*.json`), six scenario families repeated four times. The full synthetic benchmark (`data/benchmark/`) has 160 generated environments across 24 scenario families (6-7 per family), each with a matching baseline for drift: allowed role chain, missing trust, explicit deny, unknown restrictions, public read plus role chain, missing storage permission. Labels are generated from scenario definitions. Regenerate with `python generate_dataset.py`. `python evaluate.py` runs both sets (legacy 24 and benchmark 160) and computes exact node-path precision, recall, F1, scan time and simulated path reduction. These are controlled synthetic unit cases, not independent real-world validation. Six automated tests pass; legacy set: 12 true paths, benchmark set: 131 true paths and 111 required findings, zero false positives and negatives on these fixtures (full 160-environment run takes under 1 second). No claim of superiority over existing tools. Future evaluation: independent lab labels, PMapper comparison, ranking quality, scalability, cost-aware remediation and live authorization verification.

## Publish to GitHub
Create an empty private repository named CloudSentinel, then run:

```bash
git init
git add .
git commit -m "Initial CloudSentinel research prototype"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/CloudSentinel.git
git push -u origin main
```

Alternatively use `gh repo create CloudSentinel --private --source=. --remote=origin --push` after committing and authenticating with GitHub CLI. Review the files before making the repository public.


## Real configurations (IAM Vulnerable)
`import_iam_vulnerable.py` converts the real, published Terraform of [BishopFox/iam-vulnerable](https://github.com/BishopFox/iam-vulnerable) (MIT licence) into 31 snapshots in `data/benchmark/iam_vulnerable/`. Nothing is deployed and no AWS account is needed: users, roles, policies and trust policies are read from the Terraform files. Re-run with `git clone https://github.com/BishopFox/iam-vulnerable` then `python import_iam_vulnerable.py --src ../iam-vulnerable` (needs `pip install python-hcl2`). The dashboard has a "Real Lab (IAM Vulnerable)" source.

Ground truth comes from the lab's own documentation, not from CloudSentinel. Only one scenario (`AssumeRole`, a role-trust chain) can be represented by the graph model. The other 30 change IAM state (attach/put/create policy, PassRole to a service, etc.), which is **not modeled**, so CloudSentinel reports no attack path for them. Result: **1 of 31 documented techniques covered, 0 false-positive paths.** Generic IAM warnings (such as wildcard resource scope) appear on every scenario but do not identify the escalation technique. This is a limitation of the current model, reported rather than hidden.

Importer assumptions: Terraform does not describe MFA, so MFA status is left unknown (no MFA finding); `var.aws_assume_role_arn` (the lab operator) is modeled as an entry user with no extra permissions; a role with `Action *` on `Resource *` is treated as a critical target; managed AWS policies other than AdministratorAccess are not resolved.

### Engine change found through the real case
The lab's role chain relies on same-account trust policies that name the previous role's ARN. In AWS this alone allows `sts:AssumeRole`, with no identity-policy permission needed. The engine previously required both and missed this chain. It now accepts a trust entry naming the principal's ARN unless an explicit Deny blocks it. This change was motivated by this case, so the 1/1 result on the `AssumeRole` scenario is not an independent validation. The 24 and 160 synthetic sets are unchanged (all still precision and recall 1.0).

## Extended threat-intelligence enrichment

The API now adds optional path-level threat-intelligence enrichment when `use_intelligence: true` is passed to `/api/analyze`:

- **Threat-group similarity:** ATT&CK STIX intrusion-set technique sets are compared with the techniques represented by each enumerated path. Results include Jaccard overlap and path coverage. This is behavioral similarity only; it is not actor attribution.
- **Cloud TTP / detection guidance:** cloud-relevant ATT&CK techniques are associated with candidate CloudTrail event names and investigation signals. The guidance is hypothesis generation, not a claim that the events were observed.
- **Synthetic CloudTrail replay:** `/api/threat-intel` can create labelled synthetic CloudTrail-like events from supplied paths and run a small rule-based detector. These events are test fixtures, not actual AWS telemetry. The off-hours detector currently uses a configurable-in-code illustrative UTC window (22:00–06:00).
- **ATT&CK heatmap data:** technique × tactic counts and summed heuristic path risk are returned for dashboard visualization.
- **ATT&CK Navigator export:** `POST /api/attack-navigator` returns a Navigator-compatible layer JSON document.
- **Sigma-style rules:** candidate CloudTrail event-name rules are included in the enrichment response. They are experimental starting points and need account-specific fields, thresholds and validation before deployment.
- **KEV / EPSS enrichment:** verified CVEs already present in each resource's `verified_cves` list are enriched automatically. The `/api/cve` endpoint remains available for explicit CVE lookups. KEV means known exploited vulnerabilities; it does not identify true zero-days.

### New API endpoints

`POST /api/threat-intel` accepts `{ "paths": [...], "snapshot": {...} }` and returns actor matches, detection guidance, synthetic events/alerts, heatmap rows and Sigma-style rules. `snapshot` is optional and enables resource CVE enrichment.

`POST /api/attack-navigator` accepts `{ "paths": [...] }` and returns an ATT&CK Navigator layer JSON object.

The existing `/api/analyze` response adds a `threat_intel` object only when `use_intelligence` is enabled. External ATT&CK, CISA KEV and FIRST EPSS feeds require internet access. Feed failures are isolated from the core graph analysis.

## Unified Cloud Security Workflow

The web dashboard now includes the core analysis workspaces from the earlier Streamlit application, integrated into the FastAPI interface:

1. Overview — security posture metrics and findings summary.
2. Resource Inventory — resources collected from a benchmark snapshot or AWS account.
3. Misconfigurations — rule-based findings with evidence and recommendations.
4. Attack Graph — NetworkX nodes, relationships, and graph statistics.
5. Attack Paths — candidate paths and heuristic risk ranking.
6. Configuration Drift — comparison against an available synthetic baseline.
7. Threat Intelligence — ATT&CK technique mapping, actor technique overlap, and vulnerability context.
8. Remediation & Response — graph remediation, CloudTrail guidance, labelled demonstration alerts, and Sigma-style drafts.
9. Benchmark Evaluation — aggregate synthetic benchmark metrics and per-environment results.

All pages use the same analysis response. The AWS collector feeds a normalized snapshot into the existing graph engine; it does not bypass or replace NetworkX. Configuration drift is only available when a matching baseline exists. Benchmark evaluation applies to the synthetic benchmark, not live AWS accounts.


## Live Azure integration

Cloud Security now defaults to **Azure Subscription (Live)**. Authenticate in the same Windows account that runs the FastAPI server:

```powershell
az login
az account set --subscription "<your-subscription-id>"
python -m pip install -r requirements.txt
python -m uvicorn app:app --reload
```

The dashboard calls `POST /api/azure/collect`, which uses `DefaultAzureCredential` (Azure CLI authentication) and read-only Azure Resource Manager SDK operations. It inventories subscription resources and enriches Virtual Networks, subnets, Network Security Groups, custom NSG rules, and Network Watchers. The normalized snapshot then flows through the existing NetworkX graph, findings, drift, and remediation pipeline.

Azure NSG checks currently flag custom inbound allow rules from Internet/any IPv4/IPv6 sources to SSH/RDP or all ports. Topology edges show VNet/subnet/NSG relationships as context; they are not treated as proof of exploitability. Azure role assignments/effective permissions, Azure Activity Logs, Defender for Cloud alerts, Azure Firewall, and full control-plane telemetry are not yet collected. For live Azure scans, simulated CloudTrail replay is suppressed rather than shown as real alerts.

The Azure collector is read-only: it does not create, update, or delete resources. It requires Reader-equivalent permissions for the inventory APIs used. The Azure SDK packages are installed by `requirements.txt`.


### Azure live detection scope

The Azure read-only collector and detection engine support NSG inbound/egress
analysis (including rule priority), subnet/NIC NSG association checks, public
IP/NIC/VM topology, and selected Storage Account, Key Vault, and Azure SQL
network/transport settings. See `AZURE_INTEGRATION.md` for supported checks
and explicit telemetry/permission limitations.
