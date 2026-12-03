
"""CloudSentinel: Graph-based cloud configuration analysis."""

import networkx as nx
import re

from fnmatch import fnmatchcase
from itertools import islice
from collections import Counter


TECH = {
    "assume": "T1078.004",
    "read": "T1530",
    "public_read": "T1530",
    "azure_exposure": "T1133",
    "azure_topology": "T1562.007",
    "azure_rbac": "T1078.004",
    "azure_rbac_scope": "T1098",
    "azure_scope_reachability": "T1078.004"
}

# MITRE ATT&CK techniques associated with each misconfiguration rule.
# These are behavioral context (what an attacker could abuse), not proof of attack.
RULE_TECH = {
    "IAM_WILDCARD": ["T1078.004"],
    "IAM_FULL_ADMIN": ["T1078.004", "T1098"],
    "IAM_RESOURCE_WILDCARD": ["T1078.004"],
    "IAM_MFA": ["T1078.004", "T1110"],
    "IAM_CONDITIONAL": [],
    "IAM_PRIVILEGE_ESCALATION": ["T1098", "T1078.004"],
    "IAM_CROSS_ACCOUNT_TRUST": ["T1078.004"],
    "IAM_POLICY_VERSION_MANIPULATION": ["T1098"],
    "IAM_POLICY_ATTACHMENT": ["T1098"],
    "IAM_TRUST_POLICY_MODIFICATION": ["T1098"],
    "IAM_CREDENTIAL_PERSISTENCE": ["T1098.001"],
    "IAM_PASSROLE_SERVICE_EXECUTION": ["T1098", "T1578"],
    "IAM_REMOTE_COMMAND_EXECUTION": ["T1021.007", "T1059"],
    "IAM_CLOUDFORMATION_EXECUTION": ["T1578"],
    "IAM_GROUP_MEMBERSHIP_CHANGE": ["T1098"],
    "IAM_MANAGED_WORKLOAD_ACCESS": ["T1578", "T1078.004"],
    "S3_PUBLIC_READ": ["T1530"],
    "S3_BLOCK_DISABLED": ["T1530"],
    "NETWORK_ADMIN_OPEN": ["T1133"],
    "EC2_IMDSV1": ["T1552.005"],
    "ANALYSIS_LIMIT": [],
    "AZURE_NSG_ADMIN_EXPOSED": ["T1133"],
    "AZURE_NSG_ALL_PORTS_EXPOSED": ["T1190"],
    "AZURE_SUBNET_NO_NSG": ["T1562.007"],
    "AZURE_NSG_DEFAULT_OUTBOUND_INTERNET": [],
    "AZURE_NSG_DATABASE_EXPOSED": ["T1190", "T1133"],
    "AZURE_NSG_BROAD_EGRESS": ["T1041"],
    "AZURE_PUBLIC_IP_UNPROTECTED": ["T1190"],
    "AZURE_PUBLIC_IP_UNUSED": [],
    "AZURE_STORAGE_PUBLIC_BLOB": ["T1530"],
    "AZURE_STORAGE_HTTPS_DISABLED": ["T1557"],
    "AZURE_STORAGE_TLS_WEAK": ["T1557"],
    "AZURE_KEYVAULT_PUBLIC_NETWORK": ["T1190"],
    "AZURE_SQL_PUBLIC_NETWORK": ["T1190"],
    "AZURE_STORAGE_PUBLIC_NETWORK": ["T1530"],
    "AZURE_STORAGE_SHARED_KEY": ["T1552.001"],
    "AZURE_STORAGE_CONTAINER_PUBLIC": ["T1530"],
    "AZURE_KEYVAULT_PURGE_PROTECTION": ["T1565.001"],
    "AZURE_SQL_WIDE_FIREWALL": ["T1190"],
    "AZURE_SQL_ALLOW_AZURE_SERVICES": ["T1190"],
    "AZURE_VM_TRUSTED_LAUNCH_DISABLED": ["T1562.001"],
    "AZURE_RBAC_OWNER_SCOPE": ["T1078.004", "T1098"],
    "AZURE_RBAC_PRIVILEGED_SCOPE": ["T1078.004", "T1098"],
    "AZURE_RBAC_WILDCARD": ["T1078.004"],
    "AZURE_RBAC_ESCALATION_PERMISSIONS": ["T1098", "T1078.004"]
}

TECH_NAMES = {
    "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1098": "Account Manipulation",
    "T1110": "Brute Force",
    "T1133": "External Remote Services",
    "T1530": "Data from Cloud Storage",
    "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
    "T1562.007": "Impair Defenses: Disable or Modify Cloud Firewall",
    "T1098.001": "Additional Cloud Credentials",
    "T1578": "Modify Cloud Compute Infrastructure",
    "T1021.007": "Remote Services: Cloud Services",
    "T1059": "Command and Scripting Interpreter"
}

IDENTITY_TYPES = {"user", "role"}

RESOURCE_TYPES = {
    "user",
    "role",
    "bucket",
    "instance",
    "security_group"
}

NODE_COLORS = {
    "user": "#3498db",
    "role": "#9b59b6",
    "bucket": "#f39c12",
    "instance": "#2ecc71",
    "security_group": "#e74c3c",
    "external": "#7f8c8d"
}


# --------------------------------------------------
# 1. IAM policy matching
# --------------------------------------------------

def as_list(value):
    if value is None:
        return []

    if isinstance(value, str):
        return [value]

    return list(value)


def matches(patterns, value):
    """Match IAM actions, ignoring case."""

    return any(
        fnmatchcase(value.lower(), pattern.lower())
        for pattern in as_list(patterns)
    )


def resource_matches(patterns, resource):
    """Match IAM resource patterns using * and ?."""

    for pattern in as_list(patterns):

        regex = re.escape(pattern)
        regex = regex.replace(r"\*", ".*")
        regex = regex.replace(r"\?", ".")

        if re.fullmatch(regex, resource):
            return True

    return False


def decision(statements, action, resource):
    """
    Evaluate permissions within the supported policy subset.

    Returns:
        allowed
        denied
        unknown
    """

    allowed = False
    unknown = False

    for statement in statements:

        if (
            statement.get("unsupported")
            or "NotAction" in statement
            or "NotResource" in statement
        ):
            unknown = True
            continue

        action_match = matches(
            statement.get("actions", []),
            action
        )

        resource_match = resource_matches(
            statement.get("resources", []),
            resource
        )

        if not action_match or not resource_match:
            continue

        if statement.get("condition"):
            unknown = True
            continue

        effect = statement.get("effect", "").lower()

        # Explicit deny takes precedence.
        if effect == "deny":
            return "denied"

        if effect == "allow":
            allowed = True

    if unknown:
        return "unknown"

    return "allowed" if allowed else "denied"


# --------------------------------------------------
# 2. Resource identification
# --------------------------------------------------

def extract_account_id(resource_id):
    """Extract AWS account ID from an IAM ARN."""

    if resource_id.startswith("arn:"):
        parts = resource_id.split(":")

        if len(parts) >= 6:
            return parts[4] or None

    return None


def extract_name(resource_id):
    """Generate a readable resource name."""

    if "/" in resource_id:
        return resource_id.rsplit("/", 1)[-1]

    return resource_id.rsplit(":", 1)[-1]


def same_account(source, target):
    """Validate same-account IAM relationships."""

    source_account = (
        source.get("account_id")
        or extract_account_id(source["id"])
    )

    target_account = (
        target.get("account_id")
        or extract_account_id(target["id"])
    )

    return (
        source_account is not None
        and target_account is not None
        and source_account == target_account
    )


# --------------------------------------------------
# 3. Snapshot validation
# --------------------------------------------------

def validate_snapshot(snapshot):

    if not isinstance(snapshot, dict):
        raise ValueError("Snapshot must be a dictionary.")

    resources = snapshot.get("resources")

    if not isinstance(resources, list):
        raise ValueError(
            "Snapshot must contain a resources list."
        )

    seen = set()

    for resource in resources:

        if "id" not in resource or "type" not in resource:
            raise ValueError(
                "Every resource must have an id and type."
            )

        resource_id = resource["id"]

        if resource_id in seen:
            raise ValueError(
                f"Duplicate resource ID: {resource_id}"
            )

        if resource_id == "internet":
            raise ValueError(
                "'internet' is a reserved graph node ID."
            )

        seen.add(resource_id)

    return True


# --------------------------------------------------
# 4. Graph node construction
# --------------------------------------------------

def add_resource_nodes(graph, resources):

    for resource in resources:

        resource_id = resource["id"]
        resource_type = resource["type"]

        attributes = dict(resource)

        attributes.update({
            "label": resource.get(
                "name",
                extract_name(resource_id)
            ),
            "color": NODE_COLORS.get(
                resource_type,
                "#95a5a6"
            ),
            "criticality": resource.get("criticality") or 0,
            "entry": resource.get("entry") is True,
            "account_id": (
                resource.get("account_id")
                or extract_account_id(resource_id)
            )
        })

        graph.add_node(resource_id, **attributes)


# --------------------------------------------------
# 5. IAM role assumption relationships
# --------------------------------------------------

def _explicit_deny(statements, action, resource):
    for st in statements:
        if st.get("effect", "").lower() == "deny" and matches(st.get("actions", []), action) \
                and resource_matches(st.get("resources", []), resource):
            return True
    return False


def add_role_relationships(graph, identities, roles):

    for source in identities:

        if source.get("restricted"):
            continue

        for role in roles:

            if source["id"] == role["id"]:
                continue

            if role.get("restricted"):
                continue

            if not same_account(source, role):
                continue

            # Role trust must explicitly include the source.
            if source["id"] not in as_list(
                role.get("trust", [])
            ):
                continue

            permission = decision(
                source.get("statements", []),
                "sts:AssumeRole",
                role["id"]
            )

            if permission == "denied" and not _explicit_deny(
                source.get("statements", []), "sts:AssumeRole", role["id"]
            ):
                permission = "allowed"   # same-account trust naming this ARN is sufficient

            if permission != "allowed":
                continue

            graph.add_edge(
                source["id"],
                role["id"],
                kind="assume",
                label="Can Assume Role",
                action="sts:AssumeRole",
                confidence=0.9,
                evidence="sts:AssumeRole",
                trust_verified=True
            )


# --------------------------------------------------
# 6. S3 access relationships
# --------------------------------------------------

def bucket_read_allowed(statements, bucket_id):
    """
    Conservatively check bucket-wide object read access.

    Object-specific permissions are not promoted into
    bucket-wide permissions.
    """

    target = bucket_id + "/*"

    # Reject potentially overlapping object-level denies.
    for statement in statements:

        if statement.get("effect", "").lower() != "deny":
            continue

        if not matches(
            statement.get("actions", []),
            "s3:GetObject"
        ):
            continue

        for pattern in as_list(
            statement.get("resources", [])
        ):
            # Conservatively suppress wildcard denies
            # or denies on objects in this bucket.
            if (
                "*" in pattern
                or "?" in pattern
                or pattern.startswith(bucket_id + "/")
            ):
                return False

    return decision(
        statements,
        "s3:GetObject",
        target
    ) == "allowed"


def add_storage_relationships(graph, identities, buckets):

    for source in identities:

        if source.get("restricted"):
            continue

        for bucket in buckets:

            if bucket.get("restricted"):
                continue

            if not bucket_read_allowed(
                source.get("statements", []),
                bucket["id"]
            ):
                continue

            graph.add_edge(
                source["id"],
                bucket["id"],
                kind="read",
                label="Can Read Objects",
                action="s3:GetObject",
                confidence=0.9,
                evidence="s3:GetObject"
            )


# --------------------------------------------------
# 7. Public resource exposure
# --------------------------------------------------

def add_public_relationships(graph, buckets):

    for bucket in buckets:

        # Public access block being disabled alone
        # does not establish public readability.

        if bucket.get("public_read") is not True:
            continue

        graph.add_node(
            "internet",
            id="internet",
            type="external",
            label="Public Internet",
            color=NODE_COLORS["external"],
            entry=True,
            criticality=0
        )

        graph.add_edge(
            "internet",
            bucket["id"],
            kind="public_read",
            label="Public Read Access",
            confidence=1.0,
            evidence="Public read confirmed in snapshot"
        )


# --------------------------------------------------
# 8. Graph statistics
# --------------------------------------------------

def graph_statistics(graph):

    node_types = Counter(
        attributes.get("type", "unknown")
        for _, attributes in graph.nodes(data=True)
    )

    edge_types = Counter(
        attributes.get("kind", "unknown")
        for _, _, attributes in graph.edges(data=True)
    )

    return {
        "total_nodes": graph.number_of_nodes(),
        "total_edges": graph.number_of_edges(),
        "node_types": dict(node_types),
        "edge_types": dict(edge_types),
        "entry_points": sum(
            1 for _, attributes in graph.nodes(data=True)
            if attributes.get("entry")
        ),
        "critical_assets": sum(
            1 for _, attributes in graph.nodes(data=True)
            if attributes.get("criticality", 0) > 0
        ),
        "isolated_nodes": len(list(nx.isolates(graph))),
        "connected_components": (
            nx.number_weakly_connected_components(graph)
        ),
        "density": round(nx.density(graph), 6)
    }


# --------------------------------------------------
# 9. Main graph construction engine
# --------------------------------------------------

def build_graph(snapshot):

    validate_snapshot(snapshot)

    graph = nx.DiGraph()

    graph.graph["environment_id"] = snapshot.get(
        "environment_id",
        "unknown"
    )

    graph.graph["synthetic"] = snapshot.get(
        "synthetic",
        False
    )

    resources = snapshot["resources"]

    identities = [
        resource for resource in resources
        if resource["type"] in IDENTITY_TYPES
    ]

    roles = [
        resource for resource in resources
        if resource["type"] == "role"
    ]

    buckets = [
        resource for resource in resources
        if resource["type"] == "bucket"
    ]

    # Phase 1: Create all resource nodes.
    add_resource_nodes(graph, resources)

    # Phase 2: Construct IAM trust and permission edges.
    add_role_relationships(graph, identities, roles)

    # Phase 3: Construct S3 access edges.
    add_storage_relationships(graph, identities, buckets)

    # Phase 4: Identify confirmed public exposure.
    add_public_relationships(graph, buckets)

    # Azure topology edges are context only; topology alone is not exploitability.
    by_id = {str(resource["id"]).lower(): resource for resource in resources}
    for resource in resources:
        if resource.get("type") == "azure_vnet":
            for subnet_id in resource.get("subnet_ids", []):
                target = by_id.get(str(subnet_id).lower()) if subnet_id else None
                if target:
                    graph.add_edge(resource["id"], target["id"], kind="topology",
                                   label="Contains subnet", confidence=1.0,
                                   evidence="Azure VNet subnet relationship")
        elif resource.get("type") == "azure_subnet":
            nsg_id = resource.get("network_security_group_id")
            target = by_id.get(str(nsg_id).lower()) if nsg_id else None
            if target:
                graph.add_edge(resource["id"], target["id"], kind="topology",
                               label="Associated NSG", confidence=1.0,
                               evidence="Azure subnet NSG association")

    # Connect NIC, VM and public-IP nodes using only collected ARM references.
    for resource in resources:
        if resource.get("type") == "azure_nic":
            rid = resource["id"]
            for target, label in (
                (resource.get("subnet_id"), "Attached to subnet"),
                (resource.get("virtual_machine_id"), "Attached to virtual machine"),
            ):
                target_resource = by_id.get(str(target).lower()) if target else None
                if target_resource:
                    graph.add_edge(rid, target_resource["id"], kind="topology", label=label,
                                   confidence=1.0, evidence="Azure NIC configuration")
            associated_nsg = resource.get("network_security_group_id")
            subnet_resource = by_id.get(str(resource.get("subnet_id")).lower()) if resource.get("subnet_id") else None
            if not associated_nsg and subnet_resource:
                associated_nsg = subnet_resource.get("network_security_group_id")
            associated = by_id.get(str(associated_nsg).lower()) if associated_nsg else None
            if associated:
                associated_nsg = associated["id"]
                effective_allow = _azure_effective_internet_allow_rules(associated)
                if resource.get("public_ip_ids") and effective_allow:
                    graph.add_edge(associated_nsg, rid, kind="topology", label="NSG permits inbound to public NIC",
                                   confidence=0.75, evidence="Public IP and effective Internet-sourced NSG Allow rule")
                else:
                    graph.add_edge(rid, associated_nsg, kind="topology", label="Associated NSG",
                                   confidence=1.0, evidence="NIC or subnet NSG association")
            for pip_id in resource.get("public_ip_ids", []):
                pip_resource = by_id.get(str(pip_id).lower()) if pip_id else None
                if pip_resource:
                    graph.add_edge(pip_resource["id"], rid, kind="topology", label="Public IP assigned",
                                   confidence=1.0, evidence="Azure NIC IP configuration")
        elif resource.get("type") == "azure_vm":
            for nic_id in resource.get("network_interface_ids", []):
                nic_resource = by_id.get(str(nic_id).lower()) if nic_id else None
                if nic_resource:
                    graph.add_edge(nic_resource["id"], resource["id"], kind="topology",
                                   label="VM network interface", confidence=1.0,
                                   evidence="Azure VM network profile")

    # Add an Internet node only when a collected custom NSG rule confirms
    # an inbound Allow from an Internet-wide source. This is exposure evidence,
    # not proof that a workload is reachable or exploitable.
    for resource in resources:
        if resource.get("type") != "azure_nsg":
            continue
        exposure_rules = _azure_effective_internet_allow_rules(resource)
        if exposure_rules:
            internet_id = "internet"
            if internet_id not in graph:
                graph.add_node(
                    internet_id, id=internet_id, type="external",
                    label="Public Internet", color=NODE_COLORS["external"],
                    entry=True, criticality=0
                )
            graph.add_edge(
                internet_id, resource["id"], kind="azure_exposure",
                label="Internet-sourced inbound Allow",
                confidence=1.0,
                evidence="Custom NSG rule(s): " + ", ".join(
                    str(rule.get("name") or "unnamed")
                    for rule in exposure_rules
                )
            )

    # Candidate Internet-to-workload paths require a public IP, a linked NIC,
    # an attached VM, and an effective Internet-sourced inbound NSG Allow.
    nsg_by_id = {str(r["id"]).lower(): r for r in resources if r.get("type") == "azure_nsg"}
    for nic in [r for r in resources if r.get("type") == "azure_nic"]:
        subnet = by_id.get(str(nic.get("subnet_id")).lower()) if nic.get("subnet_id") else None
        nsg_id = nic.get("network_security_group_id") or (subnet or {}).get("network_security_group_id")
        nsg = nsg_by_id.get(str(nsg_id).lower()) if nsg_id else None
        if not nsg or not _azure_effective_internet_allow_rules(nsg):
            continue
        for pip_id in nic.get("public_ip_ids", []):
            pip_resource = by_id.get(str(pip_id).lower()) if pip_id else None
            if pip_resource:
                if "internet" not in graph:
                    graph.add_node("internet", id="internet", type="external",
                                   label="Public Internet", color=NODE_COLORS["external"],
                                   entry=True, criticality=0)
                graph.add_edge("internet", pip_resource["id"], kind="azure_exposure",
                               label="Internet ingress allowed by associated NSG",
                               confidence=0.75,
                               evidence=f"Public IP attached to NIC {nic['id']}; associated NSG {nsg_id} has an effective inbound Internet Allow rule")

    # Azure RBAC graph: assigned principal -> role assignment -> scope -> ARM descendants.
    # This is an authorization-reachability graph, not proof of exploitation or runtime access.
    azure_resources = [
        r for r in resources
        if str(r.get("type", "")).startswith("azure_")
        and r.get("type") not in {"azure_role_assignment", "azure_principal"}
    ]
    for assignment in [r for r in resources if r.get("type") == "azure_role_assignment"]:
        principal_id = assignment.get("principal_id")
        principal = by_id.get(str(principal_id).lower()) if principal_id else None
        if principal:
            principal_node = graph.nodes[principal["id"]]
            principal_node["entry"] = True
            principal_node["entry_reason"] = "Principal has a collected Azure role assignment"
            graph.add_edge(
                principal["id"], assignment["id"], kind="azure_rbac",
                label=f"Assigned {assignment.get('role_name', 'role')}",
                confidence=1.0, evidence="Azure role assignment record",
                role_name=assignment.get("role_name"),
                principal_type=assignment.get("principal_type")
            )
        scope = str(assignment.get("scope") or "").rstrip("/")
        scope_resource = by_id.get(scope.lower())
        if not scope_resource and scope:
            scope_node_id = "azure-scope:" + scope.lower()
            if scope_node_id not in graph:
                graph.add_node(
                    scope_node_id, id=scope_node_id, type="azure_scope",
                    label=scope.rsplit("/", 1)[-1] or "Azure subscription",
                    color="#64748b", criticality=0, entry=False,
                    scope=scope
                )
            scope_resource = {"id": scope_node_id}
        if not scope_resource:
            continue
        graph.add_edge(
            assignment["id"], scope_resource["id"], kind="azure_rbac_scope",
            label=f"Effective at {assignment.get('role_name', 'assigned role')} scope",
            confidence=0.95 if not assignment.get("condition") else 0.65,
            evidence="Azure role assignment scope" + (
                "; assignment has an ABAC condition that requires evaluation"
                if assignment.get("condition") else ""
            ),
            condition=assignment.get("condition"),
            role_permissions=assignment.get("role_permissions", [])
        )
        # ARM scopes are hierarchical. Only include descendants whose canonical
        # resource IDs fall under the exact scope path boundary.
        scope_prefix = scope.lower().rstrip("/") + "/"
        for target in azure_resources:
            target_id = str(target.get("id", "")).lower().rstrip("/")
            if not target_id.startswith(scope_prefix):
                continue
            if target_id == scope.lower():
                continue
            target_node = graph.nodes.get(target["id"])
            if target_node is None:
                continue
            target_node["rbac_reachable"] = True
            target_node["rbac_scope"] = scope
            target_node["rbac_role"] = assignment.get("role_name")
            # Criticality here means an in-scope asset target for reachability
            # analysis, not a claim that the asset is business-critical.
            target_node["criticality"] = max(int(target_node.get("criticality") or 0), 1)
            graph.add_edge(
                scope_resource["id"], target["id"], kind="azure_scope_reachability",
                label="Resource falls within assigned Azure scope",
                confidence=0.9 if not assignment.get("condition") else 0.6,
                evidence=f"ARM resource ID is a descendant of assigned scope {scope}",
                authorization_role=assignment.get("role_name"),
                condition=assignment.get("condition")
            )

    # Phase 5: Store graph statistics.
    graph.graph["statistics"] = graph_statistics(graph)

    return graph


# ==================================================
# RULE-BASED MISCONFIGURATION DETECTION ENGINE
# ==================================================

RULES = {
    "IAM_WILDCARD": {
        "severity": "high",
        "category": "IAM Security",
        "description": "Wildcard action permissions detected",
        "recommendation": "Replace wildcard actions with required actions."
    },
    "IAM_FULL_ADMIN": {
        "severity": "critical",
        "category": "IAM Security",
        "description": "Unrestricted administrative policy statement",
        "recommendation": "Replace unrestricted permissions with least-privilege policies."
    },
    "IAM_RESOURCE_WILDCARD": {
        "severity": "high",
        "category": "IAM Security",
        "description": "Unrestricted resource scope",
        "recommendation": "Restrict permissions to required resource ARNs where supported."
    },
    "IAM_MFA": {
        "severity": "medium",
        "category": "Identity Security",
        "description": "IAM user has no MFA device",
        "recommendation": "Enable MFA for the IAM user where applicable."
    },
    "IAM_CONDITIONAL": {
        "severity": "info",
        "category": "IAM Security",
        "description": "Conditional authorization requires additional context",
        "recommendation": "Review and validate policy conditions."
    },
    "IAM_PRIVILEGE_ESCALATION": {
        "severity": "high",
        "category": "IAM Privilege Escalation",
        "description": "An identity or role can perform sensitive IAM or role-passing operations that may enable privilege escalation or credential persistence.",
        "recommendation": "Remove unnecessary IAM mutation and PassRole permissions, scope resources to named roles, and require approval or conditions for privileged changes."
    },
    "IAM_CROSS_ACCOUNT_TRUST": {
        "severity": "medium",
        "category": "IAM Trust Security",
        "description": "A role trust policy accepts a wildcard or principal from another AWS account.",
        "recommendation": "Validate the external trust relationship, restrict it to specific principals, and use external IDs or conditions for third-party access where applicable."
    },
    "IAM_POLICY_VERSION_MANIPULATION": {
        "severity": "critical", "category": "IAM Privilege Escalation",
        "description": "The principal can create or activate an IAM managed-policy version, potentially replacing its effective permissions.",
        "recommendation": "Remove policy-version administration from workload identities; tightly scope policy ARNs and require privileged approval."
    },
    "IAM_POLICY_ATTACHMENT": {
        "severity": "critical", "category": "IAM Privilege Escalation",
        "description": "The principal can attach or write IAM policies to identities, which can grant additional permissions.",
        "recommendation": "Restrict policy attachment and inline-policy write actions to a dedicated, monitored IAM administration role."
    },
    "IAM_TRUST_POLICY_MODIFICATION": {
        "severity": "critical", "category": "IAM Privilege Escalation",
        "description": "The principal can modify role trust relationships and potentially introduce a new assumable principal.",
        "recommendation": "Restrict UpdateAssumeRolePolicy to approved roles and validate trust changes through change control."
    },
    "IAM_CREDENTIAL_PERSISTENCE": {
        "severity": "high", "category": "IAM Persistence",
        "description": "The principal can create or modify long-lived IAM user credentials or login profiles.",
        "recommendation": "Use short-lived federated credentials; tightly scope credential lifecycle actions and alert on their use."
    },
    "IAM_PASSROLE_SERVICE_EXECUTION": {
        "severity": "critical", "category": "IAM Privilege Escalation",
        "description": "The same policy statement allows iam:PassRole together with a service operation capable of running code or workloads under a role.",
        "recommendation": "Scope PassRole to specific roles and services with iam:PassedToService conditions; restrict the paired service create/update/invoke actions."
    },
    "IAM_REMOTE_COMMAND_EXECUTION": {
        "severity": "high", "category": "Remote Execution",
        "description": "The principal can use Systems Manager command/session or EC2 Instance Connect operations that may provide remote access to compute workloads.",
        "recommendation": "Restrict target instance ARNs and session/command permissions; enforce approved session logging and access controls."
    },
    "IAM_CLOUDFORMATION_EXECUTION": {
        "severity": "high", "category": "IAM Privilege Escalation",
        "description": "The principal can create or update CloudFormation stacks, potentially changing infrastructure through the stack execution role.",
        "recommendation": "Restrict stack operations to approved stacks and review the associated execution role and template controls."
    },
    "IAM_GROUP_MEMBERSHIP_CHANGE": {
        "severity": "high", "category": "IAM Privilege Escalation",
        "description": "The principal can change IAM group membership, which may grant every permission attached to the target group.",
        "recommendation": "Restrict AddUserToGroup and related membership changes to IAM administrators; review group policies and monitor membership changes."
    },
    "IAM_MANAGED_WORKLOAD_ACCESS": {
        "severity": "high", "category": "Workload Access",
        "description": "The principal can modify or obtain interactive access to an existing managed workload, potentially using the workload's attached execution identity.",
        "recommendation": "Restrict workload update and presigned-access operations to approved resources; audit code/configuration changes and workload execution roles."
    },
    "S3_PUBLIC_READ": {
        "severity": "critical",
        "category": "Storage Security",
        "description": "Public object readability confirmed in snapshot",
        "recommendation": "Remove unintended public access and enable public access block."
    },
    "S3_BLOCK_DISABLED": {
        "severity": "medium",
        "category": "Storage Security",
        "description": "S3 public access block is incomplete or disabled",
        "recommendation": "Enable all four S3 public access block settings."
    },
    "NETWORK_ADMIN_OPEN": {
        "severity": "high",
        "category": "Network Security",
        "description": "Administrative ports exposed to the internet",
        "recommendation": "Restrict administrative ingress to trusted networks."
    },
    "EC2_IMDSV1": {
        "severity": "medium",
        "category": "Compute Security",
        "description": "EC2 instance permits IMDSv1",
        "recommendation": "Require IMDSv2 by setting HttpTokens to required."
    },
    "ANALYSIS_LIMIT": {
        "severity": "info",
        "category": "Analysis Limitation",
        "description": "Authorization context is incomplete",
        "recommendation": "Review permission boundaries and authorization context."
    },
    "AZURE_NSG_ADMIN_EXPOSED": {
        "severity": "high",
        "category": "Azure Network Security",
        "description": "An Azure NSG allows internet-sourced inbound access to an administrative port.",
        "recommendation": "Restrict SSH/RDP ingress to approved source ranges and review whether the rule is required."
    },
    "AZURE_NSG_ALL_PORTS_EXPOSED": {
        "severity": "critical",
        "category": "Azure Network Security",
        "description": "An Azure NSG allows internet-sourced inbound access across all destination ports.",
        "recommendation": "Remove the unrestricted inbound rule and allow only required ports from trusted source ranges."
    },
    "AZURE_SUBNET_NO_NSG": {
        "severity": "medium",
        "category": "Azure Network Security",
        "description": "An Azure subnet has no network security group associated with it.",
        "recommendation": "Associate an appropriately configured NSG with the subnet after reviewing required application traffic."
    },
    "AZURE_NSG_DEFAULT_OUTBOUND_INTERNET": {
        "severity": "info",
        "category": "Azure Network Security",
        "description": "The NSG includes Azure's default outbound rule allowing traffic to the Internet. This is a default platform rule, not proof of compromise.",
        "recommendation": "Review whether unrestricted outbound connectivity is required. If not, define explicit egress rules and validate application dependencies before restricting it."
    },
    "AZURE_NSG_DATABASE_EXPOSED": {
        "severity": "high", "category": "Azure Network Security",
        "description": "An Azure NSG allows Internet-sourced inbound access to a common database or cache port.",
        "recommendation": "Remove direct Internet access to database services; restrict access to approved application networks or private endpoints."
    },
    "AZURE_NSG_BROAD_EGRESS": {
        "severity": "medium", "category": "Azure Network Security",
        "description": "A custom NSG rule permits all outbound ports to an Internet-wide destination.",
        "recommendation": "Review application dependencies and restrict outbound destinations and ports where practical."
    },
    "AZURE_PUBLIC_IP_UNPROTECTED": {
        "severity": "high", "category": "Azure Network Security",
        "description": "A public-IP network interface has no NSG at the NIC or subnet level.",
        "recommendation": "Associate a restrictive NSG after validating required traffic, or remove unnecessary public exposure."
    },
    "AZURE_PUBLIC_IP_UNUSED": {
        "severity": "low", "category": "Azure Exposure",
        "description": "A public IP resource is not associated with an IP configuration.",
        "recommendation": "Confirm whether the public IP is needed and remove it through an approved change if unused."
    },
    "AZURE_STORAGE_PUBLIC_BLOB": {
        "severity": "high", "category": "Azure Storage Security",
        "description": "The storage account allows anonymous blob access at account level.",
        "recommendation": "Disable blob public access unless explicitly required and review container-level policies."
    },
    "AZURE_STORAGE_HTTPS_DISABLED": {
        "severity": "high", "category": "Azure Storage Security",
        "description": "The storage account does not require secure transfer.",
        "recommendation": "Enable secure transfer so requests use HTTPS."
    },
    "AZURE_STORAGE_TLS_WEAK": {
        "severity": "medium", "category": "Azure Storage Security",
        "description": "The storage account minimum TLS version is below TLS 1.2.",
        "recommendation": "Set minimum TLS to TLS 1.2 or later after checking client compatibility."
    },
    "AZURE_KEYVAULT_PUBLIC_NETWORK": {
        "severity": "medium", "category": "Azure Key Vault Security",
        "description": "The Key Vault permits public network access.",
        "recommendation": "Prefer private endpoints or restrict Key Vault network ACLs to approved networks."
    },
    "AZURE_SQL_PUBLIC_NETWORK": {
        "severity": "high", "category": "Azure Database Security",
        "description": "The Azure SQL logical server permits public network access.",
        "recommendation": "Disable public network access where possible and use private endpoints or narrowly scoped firewall rules."
    },
    "AZURE_STORAGE_PUBLIC_NETWORK": {
        "severity": "medium", "category": "Azure Storage Security",
        "description": "The storage account permits public network access with no default-deny network ACL.",
        "recommendation": "Restrict storage network access to selected networks or private endpoints and set the network ACL default action to Deny."
    },
    "AZURE_STORAGE_SHARED_KEY": {
        "severity": "medium", "category": "Azure Storage Security",
        "description": "The storage account permits Shared Key authorization.",
        "recommendation": "Prefer Microsoft Entra ID authorization and disable Shared Key access where workloads support it."
    },
    "AZURE_STORAGE_CONTAINER_PUBLIC": {
        "severity": "high", "category": "Azure Storage Security",
        "description": "A storage container is configured for anonymous blob or container access.",
        "recommendation": "Set container public access to Private and use authenticated, least-privilege access."
    },
    "AZURE_KEYVAULT_PURGE_PROTECTION": {
        "severity": "medium", "category": "Azure Key Vault Security",
        "description": "Key Vault purge protection is not enabled.",
        "recommendation": "Enable purge protection to prevent permanent deletion during the retention period."
    },
    "AZURE_SQL_WIDE_FIREWALL": {
        "severity": "critical", "category": "Azure Database Security",
        "description": "An Azure SQL firewall rule permits connections from any IPv4 address.",
        "recommendation": "Delete the unrestricted firewall rule and use private endpoints or explicit trusted source ranges."
    },
    "AZURE_SQL_ALLOW_AZURE_SERVICES": {
        "severity": "medium", "category": "Azure Database Security",
        "description": "An Azure SQL firewall rule allows connections from Azure services.",
        "recommendation": "Review whether this broad exception is required; prefer private connectivity or explicit source ranges."
    },
    "AZURE_VM_TRUSTED_LAUNCH_DISABLED": {
        "severity": "medium", "category": "Azure Compute Security",
        "description": "A VM using Trusted Launch has Secure Boot or vTPM disabled.",
        "recommendation": "Enable Secure Boot and vTPM after validating guest OS compatibility."
    },
    "AZURE_RBAC_OWNER_SCOPE": {
        "severity": "critical", "category": "Azure Identity and Access",
        "description": "An identity has the Owner role at subscription scope.",
        "recommendation": "Replace broad Owner access with least-privilege roles and narrower scopes; use PIM for eligible elevation."
    },
    "AZURE_RBAC_PRIVILEGED_SCOPE": {
        "severity": "high", "category": "Azure Identity and Access",
        "description": "An identity has a powerful administrative role at a broad Azure scope.",
        "recommendation": "Review business need, reduce scope, use PIM where possible and remove unused assignments."
    },
    "AZURE_RBAC_WILDCARD": {
        "severity": "high", "category": "Azure Identity and Access",
        "description": "An assigned Azure role contains wildcard management or data actions at a broad scope.",
        "recommendation": "Replace wildcard permissions with a custom least-privilege role and narrow the assignment scope."
    },
    "AZURE_RBAC_ESCALATION_PERMISSIONS": {
        "severity": "critical", "category": "Azure Identity and Access",
        "description": "An assigned role can create or modify Azure role assignments or role definitions at a broad scope, enabling privilege escalation.",
        "recommendation": "Remove roleAssignments/write and roleDefinitions/write from routine identities; use narrowly scoped, time-bound PIM elevation and monitor authorization changes."
    }
}


SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0
}


def _azure_port_bounds(value):
    """Parse an Azure NSG port or range; return None for service names."""
    text = str(value or "*").strip()
    if text == "*":
        return (0, 65535)
    try:
        if "-" in text:
            low, high = (int(part.strip()) for part in text.split("-", 1))
        else:
            low = high = int(text)
        if 0 <= low <= high <= 65535:
            return low, high
    except (TypeError, ValueError):
        pass
    return None


def _port_range_contains_admin(value):
    bounds = _azure_port_bounds(value)
    return bool(bounds and (
        bounds[0] <= 22 <= bounds[1] or bounds[0] <= 3389 <= bounds[1]
    ))


def _azure_range_overlaps_ports(value, ports):
    bounds = _azure_port_bounds(value)
    if not bounds:
        return False
    return any(bounds[0] <= int(port) <= bounds[1] for port in ports)


def _azure_public_source(value):
    import ipaddress
    text = str(value or "").strip().lower()
    if text in {"*", "internet", "0.0.0.0/0", "::/0", "0.0.0.0/0,::/0"}:
        return True
    try:
        net = ipaddress.ip_network(text, strict=False)
        return net.is_global
    except ValueError:
        return False


def _azure_port_covers(deny, allowed):
    d, a = _azure_port_bounds(deny), _azure_port_bounds(allowed)
    return bool(d and a and d[0] <= a[0] and d[1] >= a[1])


def _azure_source_covers(deny, allowed):
    import ipaddress
    d, a = str(deny or "").strip().lower(), str(allowed or "").strip().lower()
    broad = {"*", "internet", "0.0.0.0/0", "::/0", "0.0.0.0/0,::/0"}
    if d in broad:
        return True
    if a in broad:
        return False
    try:
        dn, an = ipaddress.ip_network(d, strict=False), ipaddress.ip_network(a, strict=False)
        return an.subnet_of(dn)
    except ValueError:
        # Azure service tags are only considered equivalent when identical.
        return d == a


def _azure_protocol_covers(deny, allowed):
    d = str(deny or "*").strip().lower()
    a = str(allowed or "*").strip().lower()
    return d in {"*", "any"} or d == a


def _azure_effective_internet_allow_rules(resource):
    """Return inbound Internet-source Allows not shadowed by a higher-priority Deny.

    NSG priority, protocol, source ranges and destination ports are all considered.
    This is a rule-level assessment; it does not claim that a workload is reachable.
    """
    rules = resource.get("security_rules", []) or []
    effective = []
    for allow in rules:
        if (str(allow.get("direction", "")).lower() != "inbound"
                or str(allow.get("access", "")).lower() != "allow"):
            continue
        allow_sources = allow.get("source_address_prefixes", []) or []
        if not any(_azure_public_source(source) for source in allow_sources):
            continue
        ports = allow.get("destination_port_ranges", []) or ["*"]
        allow_destinations = allow.get("destination_address_prefixes", []) or ["*"]
        try:
            allow_priority = int(allow.get("priority"))
        except (TypeError, ValueError):
            allow_priority = None

        shadowed = False
        if allow_priority is not None:
            for deny in rules:
                if (str(deny.get("direction", "")).lower() != "inbound"
                        or str(deny.get("access", "")).lower() != "deny"):
                    continue
                try:
                    deny_priority = int(deny.get("priority"))
                except (TypeError, ValueError):
                    continue
                if deny_priority >= allow_priority:
                    continue
                if not _azure_protocol_covers(
                    deny.get("protocol"), allow.get("protocol")
                ):
                    continue
                deny_sources = deny.get("source_address_prefixes", []) or []
                if not deny_sources or not all(
                    any(_azure_source_covers(ds, als) for ds in deny_sources)
                    for als in allow_sources
                ):
                    continue
                deny_ports = deny.get("destination_port_ranges", []) or ["*"]
                if not all(any(_azure_port_covers(dp, ap) for dp in deny_ports)
                           for ap in ports):
                    continue
                deny_destinations = deny.get("destination_address_prefixes", []) or ["*"]
                if not all(any(_azure_source_covers(dd, ad) or dd == ad
                               for dd in deny_destinations)
                           for ad in allow_destinations):
                    continue
                shadowed = True
                break
        if not shadowed:
            effective.append(allow)
    return effective


def findings(snapshot):
    """
    Analyze normalized cloud resources using predefined
    security rules.

    Returns a severity-ranked list of findings.
    """

    validate_snapshot(snapshot)

    results = []
    seen = set()

    def add(resource, rule_id, evidence):

        key = (
            resource["id"],
            rule_id,
            str(evidence)
        )

        # Avoid duplicate findings.
        if key in seen:
            return

        seen.add(key)

        rule = RULES[rule_id]

        results.append({
            "finding_id": f"F-{len(results) + 1:04d}",
            "resource": resource["id"],
            "resource_type": resource["type"],
            "rule": rule_id,
            "severity": rule["severity"],
            "category": rule["category"],
            "description": rule["description"],
            "evidence": str(evidence),
            "recommendation": rule["recommendation"],
            "criticality": resource.get("criticality", 0),
            "techniques": list(RULE_TECH.get(rule_id, []))
        })

    azure_by_id = {
        str(item.get("id", "")).lower(): item
        for item in snapshot["resources"] if item.get("id")
    }
    azure_nics_by_subnet = {}
    for item in snapshot["resources"]:
        if item.get("type") == "azure_nic":
            for subnet_id in item.get("subnet_ids", []) or [item.get("subnet_id")]:
                if subnet_id:
                    azure_nics_by_subnet.setdefault(str(subnet_id).lower(), []).append(item)

    for resource in snapshot["resources"]:

        resource_type = resource["type"]

        # ==========================================
        # IAM SECURITY RULES
        # ==========================================

        if resource_type in ("user", "role"):

            for statement in resource.get("statements", []):

                if statement.get("effect", "").lower() != "allow":
                    continue

                actions = as_list(
                    statement.get("actions", [])
                )

                resources = as_list(
                    statement.get("resources", [])
                )

                # Rule 1: Wildcard action permissions.
                if any(
                    "*" in action or "?" in action
                    for action in actions
                ):
                    add(
                        resource,
                        "IAM_WILDCARD",
                        f"Actions: {actions}"
                    )

                # Rule 2: Unrestricted admin statement.
                if "*" in actions and "*" in resources:
                    add(
                        resource,
                        "IAM_FULL_ADMIN",
                        "Action=* and Resource=* in Allow statement"
                    )

                # Rule 3: Unrestricted resource scope.
                if "*" in resources:
                    add(
                        resource,
                        "IAM_RESOURCE_WILDCARD",
                        f"Resources: {resources}"
                    )

                # Rule 4: Conditional permissions.
                if statement.get("condition"):
                    add(
                        resource,
                        "IAM_CONDITIONAL",
                        statement["condition"]
                    )

                sensitive_actions = (
                    "iam:CreateAccessKey",
                    "iam:CreateLoginProfile",
                    "iam:UpdateLoginProfile",
                    "iam:AttachUserPolicy",
                    "iam:AttachRolePolicy",
                    "iam:AttachGroupPolicy",
                    "iam:PutUserPolicy",
                    "iam:PutRolePolicy",
                    "iam:PutGroupPolicy",
                    "iam:CreatePolicyVersion",
                    "iam:SetDefaultPolicyVersion",
                    "iam:UpdateAssumeRolePolicy",
                )
                matched_sensitive = [
                    action for action in sensitive_actions
                    if matches(actions, action)
                ]
                passrole_wildcard = (
                    matches(actions, "iam:PassRole")
                    and any("*" in str(scope) or "?" in str(scope) for scope in resources)
                )
                # More precise privilege-escalation and persistence patterns.
                # Each detection is tied to an explicit Allow statement; no path is
                # inferred merely from a resource name or from a generic wildcard.
                action_set = {str(action).lower() for action in actions}
                policy_version_ops = {"iam:createpolicyversion", "iam:setdefaultpolicyversion"}
                policy_attach_ops = {
                    "iam:attachuserpolicy", "iam:attachrolepolicy", "iam:attachgrouppolicy",
                    "iam:putuserpolicy", "iam:putrolepolicy", "iam:putgrouppolicy"
                }
                trust_ops = {"iam:updateassumerolepolicy"}
                credential_ops = {
                    "iam:createaccesskey", "iam:createloginprofile",
                    "iam:updateloginprofile", "iam:uploadservercertificate"
                }
                remote_ops = {
                    "ssm:sendcommand", "ssm:startsession",
                    "ec2-instance-connect:sendsshpublickey",
                    "ec2-instance-connect:sendserialconsolepublickey"
                }
                service_execution_ops = {
                    "lambda:createfunction", "lambda:updatefunctioncode",
                    "lambda:updatefunctionconfiguration", "glue:createdevendpoint",
                    "glue:updatedevendpoint", "datapipeline:createdefinition", "datapipeline:createpipeline", "datapipeline:putpipelinedefinition", "datapipeline:activatepipeline",
                    "datapipeline:putdefinition", "sagemaker:createnotebookinstance",
                    "sagemaker:createtrainingjob", "sagemaker:createprocessingjob",
                    "sagemaker:createpresignednotebookinstanceurl",
                    "codebuild:createproject", "codebuild:startbuild",
                    "codebuild:startbuildbatch", "ec2:runinstances"
                }
                cloudformation_ops = {
                    "cloudformation:createstack", "cloudformation:updatestack",
                    "cloudformation:createstackset", "cloudformation:updatestackset"
                }
                group_membership_ops = {"iam:addusertogroup", "iam:removeuserfromgroup"}
                managed_workload_ops = {
                    "sagemaker:createpresignednotebookinstanceurl",
                    "lambda:updatefunctioncode", "lambda:updatefunctionconfiguration",
                    "lambda:invokefunction", "glue:updatedevendpoint",
                    "glue:createdevendpoint", "datapipeline:putdefinition",
                    "datapipeline:createdefinition", "datapipeline:createpipeline", "datapipeline:putpipelinedefinition", "datapipeline:activatepipeline", "ec2:modifyinstanceattribute",
                    "ec2:startinstances"
                }
                passrole_allowed = matches(actions, "iam:PassRole")
                if action_set & policy_version_ops:
                    add(resource, "IAM_POLICY_VERSION_MANIPULATION",
                        f"Allowed actions: {sorted(action_set & policy_version_ops)}; resources: {resources}")
                if action_set & policy_attach_ops:
                    add(resource, "IAM_POLICY_ATTACHMENT",
                        f"Allowed actions: {sorted(action_set & policy_attach_ops)}; resources: {resources}")
                if action_set & trust_ops:
                    add(resource, "IAM_TRUST_POLICY_MODIFICATION",
                        f"Allowed actions: {sorted(action_set & trust_ops)}; resources: {resources}")
                if action_set & credential_ops:
                    add(resource, "IAM_CREDENTIAL_PERSISTENCE",
                        f"Allowed actions: {sorted(action_set & credential_ops)}; resources: {resources}")
                if action_set & remote_ops:
                    add(resource, "IAM_REMOTE_COMMAND_EXECUTION",
                        f"Allowed remote-access actions: {sorted(action_set & remote_ops)}; resources: {resources}")
                if passrole_allowed and action_set & service_execution_ops:
                    add(resource, "IAM_PASSROLE_SERVICE_EXECUTION",
                        f"iam:PassRole is allowed with workload execution actions {sorted(action_set & service_execution_ops)}; resources: {resources}; review iam:PassedToService and role scope")
                if action_set & cloudformation_ops:
                    add(resource, "IAM_CLOUDFORMATION_EXECUTION",
                        f"Allowed stack operations: {sorted(action_set & cloudformation_ops)}; resources: {resources}; review stack execution role")
                if action_set & group_membership_ops:
                    add(resource, "IAM_GROUP_MEMBERSHIP_CHANGE",
                        f"Allowed group membership actions: {sorted(action_set & group_membership_ops)}; resources: {resources}")
                if action_set & managed_workload_ops:
                    add(resource, "IAM_MANAGED_WORKLOAD_ACCESS",
                        f"Allowed managed-workload operations: {sorted(action_set & managed_workload_ops)}; resources: {resources}; review attached execution identity")
                if matched_sensitive or passrole_wildcard:
                    evidence_actions = matched_sensitive + (
                        ["iam:PassRole (wildcard resource scope)"] if passrole_wildcard else []
                    )
                    add(
                        resource,
                        "IAM_PRIVILEGE_ESCALATION",
                        f"Sensitive allowed actions: {evidence_actions}; resources: {resources}; condition: {'present' if statement.get('condition') else 'none'}"
                    )

            # Flag trust that crosses account boundaries or accepts any principal.
            if resource_type == "role":
                account_match = re.search(r":iam::(\d{12}):", str(resource.get("id", "")))
                owner_account = account_match.group(1) if account_match else None
                external_principals = []
                for principal in as_list(resource.get("trust", [])):
                    principal_text = str(principal)
                    principal_match = re.search(r":iam::(\d{12}):", principal_text)
                    if principal_text == "*" or (
                        principal_match and owner_account and principal_match.group(1) != owner_account
                    ):
                        external_principals.append(principal_text)
                if external_principals:
                    add(
                        resource,
                        "IAM_CROSS_ACCOUNT_TRUST",
                        f"Trusted principals outside owning account or wildcard: {external_principals}"
                    )

            # Rule 5: Missing MFA.
            if (
                resource_type == "user"
                and resource.get("mfa") is False
            ):
                add(
                    resource,
                    "IAM_MFA",
                    "No MFA device recorded"
                )

        # ==========================================
        # S3 STORAGE SECURITY RULES
        # ==========================================

        elif resource_type == "bucket":

            # Rule 6: Confirmed public readability.
            if resource.get("public_read") is True:

                add(
                    resource,
                    "S3_PUBLIC_READ",
                    "Public read access confirmed in input"
                )

            # Rule 7: Public access block disabled.
            if resource.get("public_block") is False:

                add(
                    resource,
                    "S3_BLOCK_DISABLED",
                    "Public access block is incomplete"
                )

        # ==========================================
        # EC2 SECURITY RULES
        # ==========================================

        elif resource_type == "instance":

            # Rule 8: IMDSv1 enabled.
            if resource.get("imdsv1") is True:

                add(
                    resource,
                    "EC2_IMDSV1",
                    "Instance permits metadata requests without tokens"
                )

        # ==========================================
        # NETWORK SECURITY RULES
        # ==========================================

        elif resource_type == "security_group":

            # Rule 9: Administrative ports exposed.
            if resource.get("open_admin") is True:

                add(
                    resource,
                    "NETWORK_ADMIN_OPEN",
                    "Administrative ingress exposed to internet"
                )

        # ==========================================
        # AZURE NETWORK SECURITY GROUP RULES
        # ==========================================

        elif resource_type == "azure_subnet":
            # A subnet without a subnet-level NSG can still be protected by
            # NIC-level NSGs. Report only when attached NICs exist and none
            # has an NSG of its own; an unused subnet is not an active exposure.
            attached_nics = azure_nics_by_subnet.get(str(resource.get("id", "")).lower(), [])
            if not resource.get("network_security_group_id") and attached_nics:
                unprotected_nics = [
                    nic for nic in attached_nics
                    if not nic.get("network_security_group_id")
                ]
                if unprotected_nics:
                    add(
                        resource,
                        "AZURE_SUBNET_NO_NSG",
                        f"Subnet has {len(attached_nics)} attached NIC(s); "
                        f"{len(unprotected_nics)} NIC(s) have no NIC-level NSG and the subnet has no NSG"
                    )

        elif resource_type == "azure_nsg":
            for rule in _azure_effective_internet_allow_rules(resource):
                sources = [str(v).strip().lower() for v in rule.get("source_address_prefixes", [])]
                ports = [str(v).strip().lower() for v in (rule.get("destination_port_ranges", []) or ["*"])]
                evidence = f"Effective custom rule {rule.get('name')} (priority {rule.get('priority')}): internet source {sources}, destination ports {ports}"
                database_ports = {1433, 1434, 3306, 5432, 6379, 27017, 9200, 9042}
                if any(str(p).strip() == "*" for p in ports):
                    add(resource, "AZURE_NSG_ALL_PORTS_EXPOSED", evidence)
                elif any(_azure_range_overlaps_ports(p, database_ports) for p in ports):
                    add(resource, "AZURE_NSG_DATABASE_EXPOSED", evidence)
                elif any(_port_range_contains_admin(p) for p in ports):
                    add(resource, "AZURE_NSG_ADMIN_EXPOSED", evidence)

            for rule in resource.get("security_rules", []) or []:
                destinations = [str(v).lower() for v in (rule.get("destination_address_prefixes", []) or [])]
                ports = [str(v) for v in (rule.get("destination_port_ranges", []) or [])]
                if (str(rule.get("direction", "")).lower() == "outbound"
                    and str(rule.get("access", "")).lower() == "allow"
                    and any(_azure_public_source(v) for v in destinations)
                    and any(str(port).strip() == "*" for port in ports)):
                    add(resource, "AZURE_NSG_BROAD_EGRESS",
                        f"Custom outbound rule {rule.get('name')} (priority {rule.get('priority')}) allows all ports to {destinations}")

            # Azure's built-in default outbound Internet rule is expected platform
            # behavior; do not inflate the misconfiguration count with it.

        elif resource_type == "azure_nic":
            if resource.get("public_ip_ids") and not resource.get("network_security_group_id") and not resource.get("subnet_has_nsg"):
                add(resource, "AZURE_PUBLIC_IP_UNPROTECTED",
                    "Public IP attached to NIC; no NSG association was collected on NIC or subnet")

        elif resource_type == "azure_public_ip":
            if not resource.get("ip_configuration_id"):
                add(resource, "AZURE_PUBLIC_IP_UNUSED", "Public IP has no ipConfiguration association")

        elif resource_type == "azure_storage_account":
            props = resource.get("properties", {}) or {}
            public_access = str(props.get("publicNetworkAccess", props.get("public_network_access", ""))).lower()
            acls = props.get("networkAcls", props.get("network_acls", {})) or {}
            default_action = str(acls.get("defaultAction", acls.get("default_action", ""))).lower() if isinstance(acls, dict) else ""
            if public_access == "enabled" and default_action in {"", "allow"}:
                add(resource, "AZURE_STORAGE_PUBLIC_NETWORK",
                    f"publicNetworkAccess=Enabled; networkAcls.defaultAction={default_action or 'not returned'}")
            if props.get("allowBlobPublicAccess", props.get("allow_blob_public_access")) is True:
                add(resource, "AZURE_STORAGE_PUBLIC_BLOB", "allowBlobPublicAccess=true")
            if props.get("supportsHttpsTrafficOnly", props.get("supports_https_traffic_only")) is False:
                add(resource, "AZURE_STORAGE_HTTPS_DISABLED", "supportsHttpsTrafficOnly=false")
            tls = str(props.get("minimumTlsVersion", props.get("minimum_tls_version")) or "").upper()
            if tls and tls not in {"TLS1_2", "TLS1_3"}:
                add(resource, "AZURE_STORAGE_TLS_WEAK", f"minimumTlsVersion={tls}")
            if props.get("allowSharedKeyAccess", props.get("allow_shared_key_access")) is True:
                add(resource, "AZURE_STORAGE_SHARED_KEY", "allowSharedKeyAccess=true")

        elif resource_type == "azure_storage_container":
            props = resource.get("properties", {}) or {}
            public_level = str(props.get("publicAccess", props.get("public_access", ""))).lower()
            if public_level in {"blob", "container"}:
                add(resource, "AZURE_STORAGE_CONTAINER_PUBLIC",
                    f"properties.publicAccess={public_level}")

        elif resource_type == "azure_key_vault":
            props = resource.get("properties", {}) or {}
            public_access = str(props.get("publicNetworkAccess", props.get("public_network_access", ""))).lower()
            network_acls = props.get("networkAcls", props.get("network_acls", {})) or {}
            default_action = str(network_acls.get("defaultAction", network_acls.get("default_action", ""))).lower() if isinstance(network_acls, dict) else ""
            if public_access == "enabled" and default_action in {"", "allow"}:
                add(resource, "AZURE_KEYVAULT_PUBLIC_NETWORK",
                    f"publicNetworkAccess=Enabled; networkAcls.defaultAction={default_action or 'not returned'}")
            if props.get("enablePurgeProtection", props.get("enable_purge_protection")) is False:
                add(resource, "AZURE_KEYVAULT_PURGE_PROTECTION", "enablePurgeProtection=false")

        elif resource_type == "azure_sql_server":
            props = resource.get("properties", {}) or {}
            if str(props.get("publicNetworkAccess", props.get("public_network_access", ""))).lower() == "enabled":
                add(resource, "AZURE_SQL_PUBLIC_NETWORK", "publicNetworkAccess=Enabled")

        elif resource_type == "azure_sql_firewall_rule":
            props = resource.get("properties", {}) or {}
            start_ip = str(props.get("startIpAddress", props.get("start_ip_address", "")))
            end_ip = str(props.get("endIpAddress", props.get("end_ip_address", "")))
            if start_ip == "0.0.0.0" and end_ip == "255.255.255.255":
                add(resource, "AZURE_SQL_WIDE_FIREWALL",
                    f"startIpAddress={start_ip}; endIpAddress={end_ip}")
            elif start_ip == "0.0.0.0" and end_ip == "0.0.0.0":
                add(resource, "AZURE_SQL_ALLOW_AZURE_SERVICES",
                    "startIpAddress=0.0.0.0; endIpAddress=0.0.0.0")

        elif resource_type == "azure_vm":
            props = resource.get("properties", {}) or {}
            security_profile = props.get("securityProfile", props.get("security_profile", {})) or {}
            if str(security_profile.get("securityType", security_profile.get("security_type", ""))).lower() == "trustedlaunch":
                uefi = security_profile.get("uefiSettings", security_profile.get("uefi_settings", {})) or {}
                secure_boot = uefi.get("secureBootEnabled", uefi.get("secure_boot_enabled"))
                vtpm = uefi.get("vTpmEnabled", uefi.get("vtpm_enabled"))
                if secure_boot is False or vtpm is False:
                    add(resource, "AZURE_VM_TRUSTED_LAUNCH_DISABLED",
                        f"Trusted Launch enabled; secureBootEnabled={secure_boot}; vTpmEnabled={vtpm}")

        elif resource_type == "azure_role_assignment":
            role_name = str(resource.get("role_name") or resource.get("name") or "").strip().lower()
            scope = str(resource.get("scope") or "").rstrip("/")
            scope_lower = scope.lower()
            subscription_scope = bool(re.fullmatch(r"/subscriptions/[^/]+", scope_lower))
            resource_group_scope = bool(re.fullmatch(r"/subscriptions/[^/]+/resourcegroups/[^/]+", scope_lower))
            broad_scope = subscription_scope or resource_group_scope
            condition = resource.get("condition")
            evidence = (
                f"principalType={resource.get('principal_type', 'Unknown')}; "
                f"role={resource.get('role_name')}; scope={scope}; "
                f"condition={'present' if condition else 'none'}"
            )
            if role_name == "owner" and subscription_scope and not condition:
                add(resource, "AZURE_RBAC_OWNER_SCOPE", evidence)
            elif role_name in {
                "owner", "contributor", "user access administrator",
                "role based access control administrator",
                "key vault administrator", "privileged role administrator"
            } and broad_scope:
                add(resource, "AZURE_RBAC_PRIVILEGED_SCOPE", evidence)
            permissions = resource.get("role_permissions", []) or []
            wildcard = any(
                any(str(action).strip() == "*" for action in
                    (permission.get("actions", []) or []) +
                    (permission.get("data_actions", []) or []))
                for permission in permissions if isinstance(permission, dict)
            )
            if wildcard and broad_scope and role_name not in {"owner", "contributor"}:
                add(resource, "AZURE_RBAC_WILDCARD", evidence + "; role includes wildcard actions")
            escalation_operations = {
                "microsoft.authorization/roleassignments/write",
                "microsoft.authorization/roleassignments/delete",
                "microsoft.authorization/roledefinitions/write",
                "microsoft.authorization/roledefinitions/delete",
                "microsoft.authorization/denyassignments/delete",
                "microsoft.authorization/policyassignments/write"
            }
            granted_operations = set()
            for permission in permissions:
                if not isinstance(permission, dict):
                    continue
                granted_operations.update(
                    str(action).strip().lower()
                    for action in (permission.get("actions", []) or [])
                )
                granted_operations.update(
                    str(action).strip().lower()
                    for action in (permission.get("data_actions", []) or [])
                )
            matched_escalation = sorted(
                action for action in granted_operations
                if any(fnmatchcase(target, action) or fnmatchcase(action, target)
                       for target in escalation_operations)
            )
            if broad_scope and matched_escalation:
                add(resource, "AZURE_RBAC_ESCALATION_PERMISSIONS",
                    evidence + f"; privileged authorization operations: {matched_escalation}")

        # ==========================================
        # AUTHORIZATION ANALYSIS LIMITATIONS
        # ==========================================

        if resource.get("restricted"):

            add(
                resource,
                "ANALYSIS_LIMIT",
                "Authorization context incomplete; edges suppressed"
            )

    # Sort findings from highest to lowest severity.
    results.sort(
        key=lambda finding: (
            -SEVERITY_ORDER[finding["severity"]],
            finding["resource"],
            finding["rule"]
        )
    )

    return results


# ==================================================
# FINDINGS SUMMARY
# ==================================================

def findings_summary(results):

    summary = {
        "total_findings": len(results),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "affected_resources": 0,
        "categories": {},
        "rule_distribution": {}
    }

    affected = set()

    for finding in results:

        severity = finding["severity"]
        category = finding["category"]
        rule = finding["rule"]

        summary[severity] += 1

        affected.add(finding["resource"])

        summary["categories"][category] = (
            summary["categories"].get(category, 0) + 1
        )

        summary["rule_distribution"][rule] = (
            summary["rule_distribution"].get(rule, 0) + 1
        )

    summary["affected_resources"] = len(affected)

    return summary



# ==================================================
# CONFIGURATION DRIFT DETECTION ENGINE
# ==================================================

DRIFT_FIELDS = {
    "mfa": "Identity Drift",
    "statements": "Permission Drift",
    "trust": "Trust Relationship Drift",
    "restricted": "Authorization Context Drift",
    "public_block": "Storage Security Drift",
    "public_read": "Public Exposure Drift",
    "open_admin": "Network Security Drift",
    "imdsv1": "Compute Security Drift",
    "public_ip": "Network Exposure Drift",
    "criticality": "Asset Criticality Drift",
    "security_rules": "Azure Network Security Drift",
    "address_space": "Azure Network Address Drift",
    "address_prefixes": "Azure Subnet Address Drift",
    "network_security_group_id": "Azure NSG Association Drift",
    "subnet_ids": "Azure Network Topology Drift",
    "tags": "Azure Resource Metadata Drift",
    "properties": "Azure Platform Security Property Drift",
    "public_ip_ids": "Azure Public IP Association Drift",
    "subnet_has_nsg": "Azure Network Protection Drift",
    "internet_inbound_allow": "Azure Internet Exposure Drift",
    "open_admin": "Azure Administrative Exposure Drift"
}


def canonical_value(value):
    """
    Normalize unordered policy and trust lists
    to avoid reporting ordering-only changes.
    """

    import json

    if isinstance(value, dict):

        return {
            key: canonical_value(item)
            for key, item in sorted(value.items())
        }

    if isinstance(value, list):

        normalized = [
            canonical_value(item)
            for item in value
        ]

        return sorted(
            normalized,
            key=lambda item: json.dumps(
                item,
                sort_keys=True
            )
        )

    return value


def classify_drift(field, old, new):

    # Security configuration weakened.
    if field in ("mfa", "public_block"):

        if old is True and new is False:
            return "weakened", "high"

        if old is False and new is True:
            return "improved", "info"

    if field in (
        "public_read",
        "open_admin",
        "imdsv1"
    ):

        if old is False and new is True:

            severity = (
                "critical"
                if field == "public_read"
                else "high"
            )

            return "weakened", severity

        if old is True and new is False:
            return "improved", "info"

    # Azure NSG rule changes require semantic review. A newly introduced
    # internet-sourced inbound Allow is a security weakening.
    if field == "security_rules":
        old_rules = old if isinstance(old, list) else []
        new_rules = new if isinstance(new, list) else []
        def rule_key(rule):
            return (
                str(rule.get("name")), str(rule.get("direction", "")).lower(),
                str(rule.get("access", "")).lower(),
                tuple(sorted(map(str, rule.get("source_address_prefixes", [])))),
                tuple(sorted(map(str, rule.get("destination_port_ranges", []))))
            )
        old_keys = {rule_key(rule) for rule in old_rules}
        added_rules = [rule for rule in new_rules if rule_key(rule) not in old_keys]
        for rule in added_rules:
            sources = {str(x).strip().lower() for x in rule.get("source_address_prefixes", [])}
            ports = {str(x).strip().lower() for x in rule.get("destination_port_ranges", [])}
            if (str(rule.get("direction", "")).lower() == "inbound"
                    and str(rule.get("access", "")).lower() == "allow"
                    and sources.intersection({"*", "internet", "0.0.0.0/0", "::/0", "0.0.0.0/0,::/0"})):
                if "*" in ports:
                    return "weakened", "critical"
                if ports.intersection({"22", "3389"}):
                    return "weakened", "high"
        return "review_required", "medium"

    if field == "properties":
        oldp = old if isinstance(old, dict) else {}
        newp = new if isinstance(new, dict) else {}
        weakenings = []
        if oldp.get("allowBlobPublicAccess", oldp.get("allow_blob_public_access")) is False and newp.get("allowBlobPublicAccess", newp.get("allow_blob_public_access")) is True:
            weakenings.append(("allowBlobPublicAccess enabled", "high"))
        if oldp.get("supportsHttpsTrafficOnly", oldp.get("supports_https_traffic_only")) is True and newp.get("supportsHttpsTrafficOnly", newp.get("supports_https_traffic_only")) is False:
            weakenings.append(("secure transfer disabled", "high"))
        if str(oldp.get("publicNetworkAccess", oldp.get("public_network_access", ""))).lower() == "disabled" and str(newp.get("publicNetworkAccess", newp.get("public_network_access", ""))).lower() == "enabled":
            weakenings.append(("public network access enabled", "high"))
        tls_rank = {"TLS1_0": 10, "TLS1_1": 11, "TLS1_2": 12, "TLS1_3": 13}
        old_tls, new_tls = str(oldp.get("minimumTlsVersion", oldp.get("minimum_tls_version", ""))).upper(), str(newp.get("minimumTlsVersion", newp.get("minimum_tls_version", ""))).upper()
        if old_tls in tls_rank and new_tls in tls_rank and tls_rank[new_tls] < tls_rank[old_tls]:
            weakenings.append(("minimum TLS version downgraded", "medium"))
        if weakenings:
            return "weakened", max((s for _, s in weakenings), key=lambda x: SEVERITY_ORDER[x])

    if field == "network_security_group_id":
        if old and not new:
            return "weakened", "medium"
        if not old and new:
            return "improved", "info"
        return "review_required", "medium"

    # Policy changes require semantic analysis.
    if field in ("statements", "trust"):
        return "review_required", "medium"

    if field == "restricted":
        return "review_required", "info"

    if field == "criticality":
        return "asset_change", "info"

    if field == "public_ip":
        return "review_required", "medium"

    return "modified", "info"


def drift(before, after):

    validate_snapshot(before)
    validate_snapshot(after)

    # Prevent comparison of unrelated environments.
    before_account = before.get("account_id")
    after_account = after.get("account_id")

    if (
        before_account
        and after_account
        and before_account != after_account
    ):
        raise ValueError(
            "Baseline and current snapshots belong "
            "to different cloud accounts or subscriptions."
        )

    before_id = before.get("environment_id")
    after_id = after.get("environment_id")

    if (
        before_id
        and after_id
        and before_id != after_id
    ):
        raise ValueError(
            "Baseline and current snapshots must "
            "represent the same environment."
        )

    baseline_resources = {
        resource["id"]: resource
        for resource in before["resources"]
    }

    current_resources = {
        resource["id"]: resource
        for resource in after["resources"]
    }

    results = []

    all_ids = sorted(
        baseline_resources.keys()
        | current_resources.keys()
    )

    for resource_id in all_ids:

        old = baseline_resources.get(resource_id)
        new = current_resources.get(resource_id)

        # ==========================================
        # RESOURCE ADDITION
        # ==========================================

        if old is None:

            results.append({
                "resource": resource_id,
                "resource_type": new["type"],
                "change_type": "added",
                "category": "Resource Addition",
                "severity": "info",
                "security_impact": "review_required",
                "before": None,
                "after": new,
                "changes": []
            })

            continue

        # ==========================================
        # RESOURCE REMOVAL
        # ==========================================

        if new is None:

            results.append({
                "resource": resource_id,
                "resource_type": old["type"],
                "change_type": "removed",
                "category": "Resource Removal",
                "severity": "info",
                "security_impact": "review_required",
                "before": old,
                "after": None,
                "changes": []
            })

            continue

        # ==========================================
        # RESOURCE MODIFICATION
        # ==========================================

        changes = []

        fields = sorted(
            old.keys() | new.keys()
        )

        for field in fields:

            # Entry markers describe test assumptions,
            # not actual AWS configuration.
            if field in (
                "entry",
                "entry_reason",
                "id"
            ):
                continue

            old_value = old.get(field)
            new_value = new.get(field)

            if (
                canonical_value(old_value)
                == canonical_value(new_value)
            ):
                continue

            impact, severity = classify_drift(
                field,
                old_value,
                new_value
            )

            changes.append({
                "field": field,
                "category": DRIFT_FIELDS.get(
                    field,
                    "Configuration Drift"
                ),
                "before": old_value,
                "after": new_value,
                "security_impact": impact,
                "severity": severity
            })

        if not changes:
            continue

        highest_severity = max(
            (change["severity"] for change in changes),
            key=lambda severity: SEVERITY_ORDER[severity]
        )

        impacts = {
            change["security_impact"]
            for change in changes
        }

        if "weakened" in impacts:
            overall_impact = "weakened"

        elif "review_required" in impacts:
            overall_impact = "review_required"

        elif impacts == {"improved"}:
            overall_impact = "improved"

        else:
            overall_impact = "modified"

        results.append({
            "resource": resource_id,
            "resource_type": new["type"],
            "change_type": "modified",
            "category": "Configuration Drift",
            "severity": highest_severity,
            "security_impact": overall_impact,
            "before": old,
            "after": new,
            "changes": changes
        })

    results.sort(
        key=lambda result: (
            -SEVERITY_ORDER[result["severity"]],
            result["resource"]
        )
    )

    return results


# ==================================================
# DRIFT SUMMARY
# ==================================================

def drift_summary(results):

    summary = {
        "total_drifted_resources": len(results),
        "added": 0,
        "removed": 0,
        "modified": 0,
        "weakened": 0,
        "improved": 0,
        "review_required": 0,
        "total_field_changes": 0
    }

    for result in results:

        summary[result["change_type"]] += 1

        impact = result["security_impact"]

        if impact in (
            "weakened",
            "improved",
            "review_required"
        ):
            summary[impact] += 1

        summary["total_field_changes"] += len(
            result.get("changes", [])
        )

    return summary

def paths(g, weights=None, cutoff=5, limit=1000):
    weights=weights or {}; result=[]
    for source in sorted(n for n,d in g.nodes(data=True) if d.get('entry')):
        for target in sorted(n for n,d in g.nodes(data=True) if d.get('criticality',0)>0 and n!=source):
            for p in islice(nx.all_simple_paths(g,source,target,cutoff=cutoff),limit):
                steps=[]; likelihood=1
                for a,b in zip(p,p[1:]):
                    e=g[a][b]; t=TECH.get(e['kind'], 'N/A'); likelihood*=e['confidence']; steps.append(dict(source=a,target=b,technique=t,**e))
                threat=max([weights.get(s['technique'],1) for s in steps],default=1)
                result.append(dict(nodes=p,steps=steps,risk=round(5*g.nodes[target]['criticality']*likelihood*threat,2)))
                if len(result)>=limit: return sorted(result,key=lambda x:-x['risk'])
    return sorted(result,key=lambda x:-x['risk'])

def remediation(g, ranked, detected_findings=None):
    """Build path mitigations and finding-level actions; findings never disappear when paths are absent."""
    remaining=list(ranked); plan=[]; simulated=g.copy()
    while remaining:
        candidates={(s['source'],s['target']) for path in remaining for s in path['steps']}
        def benefit(edge):
            return sum(path['risk'] for path in remaining
                       if any((step['source'],step['target'])==edge for step in path['steps']))
        edge=max(sorted(candidates),key=benefit); gain=benefit(edge)
        if simulated.has_edge(*edge):
            simulated.remove_edge(*edge)
        old=len(remaining)
        remaining=[path for path in remaining
                   if not any((step['source'],step['target'])==edge for step in path['steps'])]
        plan.append(dict(kind='path_mitigation',source=edge[0],target=edge[1],
                         recommendation='Review and restrict unnecessary '+g.edges[edge]['kind']+' authorization; validate legitimate access',
                         paths_removed=old-len(remaining),risk_reduction=round(gain,2)))
    # A path is not required to remediate a misconfiguration. Preserve each finding
    # as its own actionable item, de-duplicated by resource and rule.
    seen={(item.get('resource'),item.get('rule')) for item in plan}
    for finding in detected_findings or []:
        key=(finding.get('resource'),finding.get('rule'))
        if key in seen:
            continue
        seen.add(key)
        plan.append(dict(
            kind='finding_remediation',
            resource=finding.get('resource'),
            resource_type=finding.get('resource_type'),
            rule=finding.get('rule'),
            severity=finding.get('severity','info'),
            category=finding.get('category','Security'),
            title=finding.get('description') or finding.get('rule') or 'Security finding',
            evidence=finding.get('evidence','Evidence not supplied'),
            recommendation=finding.get('recommendation') or 'Review the affected configuration and apply least privilege.',
            techniques=finding.get('techniques',[]),
            paths_removed=0,
            risk_reduction=0
        ))
    return plan, simulated
