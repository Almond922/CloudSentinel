# CloudSentinel Detection Engine Validation

## Changes
The existing detection engine now includes evidence-backed AWS IAM capability rules for:
- Managed policy version creation and activation
- Managed and inline policy attachment/writes
- Role trust-policy modification
- Long-lived credential and login-profile operations
- `iam:PassRole` combined with workload execution operations
- SSM command/session and EC2 Instance Connect remote access
- CloudFormation stack create/update operations
- IAM group membership changes
- Managed workload modification and presigned notebook access

Each new finding carries a technique mapping in the existing `RULE_TECH` mapping. The existing Threat Intelligence workflow consumes finding technique metadata; it does not need a separate synthetic alert to create an enrichment mapping.

Azure RBAC also now checks custom-role permissions for role-assignment and role-definition write/delete operations at subscription or resource-group scope, and reports critical privilege-escalation capability when those operations are explicitly granted.

## Validation results
- Automated tests: 53 passed
- Synthetic benchmark: 160 environments
- Expected attack paths: 131
- True positive paths: 131
- False positive paths: 0
- Missed paths: 0
- Synthetic path precision / recall: 1.00 / 1.00
- Published IAM Vulnerable scenarios with a specific finding or modeled path: 31 / 31
- Specific IAM capability findings across those scenarios: 66
- Complete graph attack paths in that published IAM set: 1 / 31

## Important scope boundary
The 31/31 result is *finding coverage*, not attack-path coverage. The remaining 30 published IAM techniques are represented as specific risky capability findings, not fabricated end-to-end graph paths. A full path requires concrete intermediate workload, principal, trust, and target-resource relationships that are not all present in the imported snapshots.

Azure live collection remains read-only and is limited to configuration/RBAC evidence currently returned by the collector. It does not imply Activity Log or Defender incident telemetry is connected.
