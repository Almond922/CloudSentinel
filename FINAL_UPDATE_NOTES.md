# CloudSentinel detection and dataset update

## Data sources restored
- Cloud Security now offers Azure Live, the 160-environment Synthetic Benchmark, the 24 Original Sample Dataset cases, and normalized JSON upload.
- Threat Intelligence offers Azure Live, Synthetic Benchmark and Original Sample Dataset.
- Synthetic and original sample data are labelled demonstration data and never merged into live Azure results.
- Existing 160 synthetic snapshots and 160 baselines are preserved.

## Existing detection engine improvements
- Added IAM privilege-management detection for policy mutation, credential creation/update and PassRole with wildcard resource scope.
- Added cross-account and wildcard role-trust detection.
- Preserved the existing least-privilege, MFA, S3 public-access, EC2 IMDSv1, network, Azure NSG, Azure storage, SQL, Key Vault and Azure RBAC checks.
- Every new rule has a MITRE ATT&CK mapping entry.
- Existing graph construction, path analysis, drift and remediation workflows remain in use.

## Verification
- 51 automated tests passed.
- Python source compilation passed.
- JavaScript syntax checks passed.
- API checks confirm all 160 synthetic environments and 24 original sample cases are listed and can be analyzed through the same API.
- Existing benchmark regression tests still pass.

## Run
```powershell
python -m pip install -r requirements.txt
az login
az account set --subscription YOUR_SUBSCRIPTION_ID
python -m uvicorn app:app --reload
```
Open `http://127.0.0.1:8000`.

## Data handling
Azure collection is read-only. Synthetic benchmark data is not live cloud telemetry and is never combined with Azure subscription findings. Detection output depends on the properties present in each collected or uploaded snapshot. A missing property is not treated as proof of security; findings are configuration risk indicators, not proof of exploitation.

## Follow-up fix: synthetic source selection
- Fixed the Cloud Security page startup sequence: it now loads the synthetic and legacy environment catalog instead of automatically launching an Azure scan.
- The environment selector is populated from `/api/environments` at page load.
- Switching data sources clears the previous dashboard analysis so Azure metrics/findings cannot remain visible under the Synthetic label.
- Each source now waits for an explicit Analyze click, making the displayed source and result source unambiguous.
- Rechecked: all 51 tests pass and the embedded JavaScript passes Node syntax validation.

## Follow-up behavior: analyze the selected source automatically
- Changing the Cloud Security data source now immediately runs analysis for that source.
- Selecting a different synthetic/original-sample environment immediately reruns analysis for that exact environment.
- Uploaded snapshots wait for the user to choose a file; Azure Live runs only when Azure Live is selected.
- Previous analysis is cleared before each source/environment run, so results are always tied to the current selection.
- Verification after this change: 51 tests passed; embedded JavaScript syntax passed.

## Detection-engine hardening (December 2026)
- Added evidence-backed AWS IAM detections for managed policy version creation/activation, policy attachment and inline policy writes, role trust-policy modification, credential persistence, PassRole paired with workload execution, remote command/session access, CloudFormation stack operations, IAM group membership changes, and managed workload modification/presigned access.
- Added ATT&CK technique associations for the new finding types so Threat Intelligence enrichment can map findings even when graph path enumeration returns no path.
- Kept attack-path claims separate from capability findings: a policy capability finding is not presented as a proven compromise path.
- Expanded evaluation reporting to distinguish detection coverage from attack-path coverage on the imported BishopFox IAM Vulnerable scenarios.
- Verification: 52 automated tests pass; the 160-case synthetic path benchmark retains 1.00 precision and recall; all 31 imported IAM Vulnerable scenarios now have either a specific capability finding or a modeled attack path. Only 1/31 remains represented as a complete graph path, which is an explicitly documented graph-model coverage limitation, not concealed.
- Added Azure custom-role privilege-escalation detection for roleAssignments/roleDefinitions write/delete and policyAssignments/write at broad scopes; covered by a dedicated regression test.
- Final automated suite: 53 passed.

## Final UI/API correctness pass — 2026-12-03
- Remediation now includes finding-level actions even when the graph enumerates zero attack paths. Path mitigations and finding remediations are distinct record types.
- Threat Intelligence now enriches ATT&CK techniques directly from each finding's detector metadata, independent of path discovery.
- Finding-level monitoring guidance is rendered alongside path-based guidance and clearly labels Azure Activity Log suggestions as monitoring recommendations; telemetry is not claimed to be connected.
- ATT&CK heatmap and technique metric now include both path-derived and finding-derived mappings.
- Cloud Security attack paths are rendered as readable node chains with per-edge evidence and confidence rather than raw JSON.
- Remediation records are rendered as actionable cards rather than a raw JSON array.
- Drift UI distinguishes a successful baseline comparison, a failed comparison, and an unavailable baseline; missing baseline is not represented as zero drift.
- Validation: 55 automated tests passed; Python compilation passed; all embedded JavaScript blocks passed Node syntax checks.
- API regression test: Azure subscription-scope Owner finding with zero graph paths returned one finding-level remediation, two ATT&CK mappings, and Azure Activity Log monitoring guidance. Baseline status correctly reported unavailable.
- Full included benchmark evaluation: legacy 24 cases — 12/12 expected paths, 0 false positives; synthetic 160 cases — 131/131 expected paths, 0 false positives, 111/111 expected findings; IAM Vulnerable 31 cases — specific finding/path coverage 31/31, but complete graph-path coverage remains 1/31. The IAM result is explicitly detection coverage, not end-to-end path coverage.

## Final phase-structure and Azure RBAC graph update — 2026-12-03
- Threat Intelligence Stage 04 is now named **Remediation** in both the stage navigation and page heading. The existing audit-event monitoring, demonstration alerts, recommended remediation, and Sigma-style draft content remain in that stage.
- Azure RBAC graph now models collected principal -> role assignment -> assigned scope -> ARM descendant resource relationships. Azure principals with collected role assignments are graph entry nodes; scope descendant edges include role, condition, confidence and ARM-ID evidence.
- Azure RBAC edge types now map to relevant ATT&CK behavioral context in path output.
- These Azure paths are authorization-reachability hypotheses, not evidence of exploitation, runtime access, or compromise. Assignment conditions reduce confidence and are called out as requiring evaluation.
- Threat Intelligence groups overlapping findings by resource and category, showing related rule IDs, evidence, recommendations and ATT&CK context together.
- The Environment Analysis path description explicitly distinguishes authorization reachability from exploitation.
- Validation: 56 automated tests passed; Python compilation passed; two inline JavaScript blocks passed Node syntax checks.
- Azure RBAC regression test verifies principal -> role assignment -> subscription scope -> descendant VNet path construction.
- Benchmark evaluation: legacy 24 cases: 12/12 expected paths, 0 false positives; synthetic 160 cases: 131/131 expected paths, 0 false positives, 111/111 expected findings; IAM Vulnerable 31 scenarios: 31/31 specific finding/detection coverage, but only 1/31 full graph-path coverage. The benchmark does not establish 31/31 complete path reconstruction.

## Attack Paths readability refinement — 2026-12-03
- Replaced long raw Azure resource IDs in the Cloud Security Attack Paths list with graph labels / concise resource names while retaining the full original ID in hover titles and expandable evidence.
- Replaced dense single-line path text with readable candidate-path cards, a visual node chain, relationship step cards, confidence labels and expandable evidence.
- Added responsive styling for narrow screens.
- Validation after this UI update: 56 tests passed, Python compilation passed, inline JavaScript syntax passed.

## Threat Intelligence / Remediation readability and correlation update — 2026-12-03
- Reworked Threat Intelligence attack-path details to deduplicate exact paths and group paths sharing the same initial identity/privilege chain; shared steps are shown once and destination branches separately.
- Reworked ATT&CK threat-group overlap to show each group once with aggregated distinct path coverage and matched techniques; clarified that technique overlap is not attribution.
- Consolidated remediation actions by affected resource or graph edge, shortened Azure resource identifiers in card headings, and moved raw evidence into expandable details.
- Consolidated repeated audit guidance by log source and event set; repeated synthetic alerts are grouped with the number of related paths.
- Improved spacing, responsive layout, event chips, path cards and remediation typography.
- Validation: 56 pytest tests passed; Python compilation passed; inline JavaScript syntax checks passed.
