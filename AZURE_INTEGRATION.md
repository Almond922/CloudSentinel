# CloudSentinel Azure integration

## Connect
1. Install the packages from `requirements.txt` using the same Python interpreter used to run the app.
2. In PowerShell, run `az login`.
3. Select the intended subscription with `az account set --subscription <subscription-id>`.
4. Start the app with `python -m uvicorn app:app --reload`.
5. Choose **Connect live Azure subscription (Azure CLI)** in Cloud Security and run the analysis.

The collector uses Azure Resource Manager read operations. It does not create, update, or delete Azure resources.

## Azure analysis included
- Subscription resource inventory, VNet, subnet and NSG collection.
- Subnet-to-NSG and VNet-to-subnet relationships.
- Custom NSG inbound allow-rule analysis for Internet-wide sources.
- High-severity detection for Internet-wide SSH/RDP exposure.
- Critical detection for Internet-wide all-port inbound exposure.
- Medium finding when a subnet has no NSG.
- Informational context for Azure's default outbound Internet allow rule.
- Evidence-backed Internet-to-NSG graph edge only when a collected custom rule confirms the exposure.
- Azure NSG rule and subnet NSG-association drift classification when a baseline is supplied.
- Azure inventory and configuration are live; no Azure activity-log or Defender alert telemetry is collected by this integration.

## Interpretation
- A zero-finding result means none of the implemented checks matched the collected configuration. It is not a certification that the subscription is secure.
- A graph topology edge describes an Azure relationship; it does not by itself establish an exploitable attack path.
- Candidate attack paths require both a verified entry relationship and a criticality-rated target. If the subscription has no collected workload/identity resources or no criticality metadata, zero candidate paths can be the correct result.
- Network Watcher resource presence alone does not mean flow logs or threat detection are enabled.
- Drift requires a baseline. Upload a previously saved normalized Azure snapshot as the baseline file when running a later scan.

## Permissions and limitations
The signed-in Azure identity must have read access to the subscription and relevant network resources. Some resource types or properties may be absent if the identity lacks permissions or if Azure does not return those properties. Review the `errors` and `limitations` fields in the downloaded JSON report.

Threat-intelligence enrichment uses ATT&CK knowledge/context and public enrichment where available. It does not represent observed Azure attacker activity unless a separate Activity Logs / Defender connector is configured.


## Expanded Azure security analysis (read-only)

The collector now enriches the ARM inventory with virtual networks, subnets,
network security groups, network interfaces, public IP associations, and VM
network-interface references when those APIs are available. Generic ARM
resource properties are also normalized for Storage Accounts, Key Vaults,
and Azure SQL logical servers.

The detection engine includes evidence-based checks for:
- Internet-sourced inbound NSG rules for all ports, SSH/RDP, and common database/cache ports.
- NSG rule priority, including suppression when an earlier matching Internet-sourced Deny rule shadows an Allow rule.
- Custom unrestricted all-port Internet egress (medium severity).
- Public-IP NICs with no NSG association at NIC or subnet level.
- Unattached public IP resources (low severity hygiene finding).
- Storage account anonymous blob access, disabled HTTPS-only transfer, and explicitly weak TLS.
- Key Vault and Azure SQL public-network-access settings.
- Security-relevant Azure property changes in baseline drift.

The relationship graph uses collected resource IDs to connect VNet/subnet/NSG,
NIC, VM, and public-IP resources. It does not invent edges for resources that
lack a collected association. Internet exposure edges are added only when an
effective custom inbound Allow rule is present; a higher-precedence matching
Deny rule suppresses the exposure edge.

Important interpretation notes:
- A finding means a configuration condition was observed, not that exploitation occurred.
- A public IP is not by itself proof of reachability; NSG, subnet, NIC, route, firewall,
  and service-level controls can affect reachability.
- An empty or unavailable property is not automatically treated as secure.
- Azure role assignments, effective permissions, Azure Activity Logs, Microsoft
  Defender alerts, Azure Firewall policy, and live packet reachability are not
  collected by this integration yet.
- Drift requires a baseline collected from the same subscription/environment.
- Collection remains read-only; the application does not create, modify, or delete
  Azure resources.
