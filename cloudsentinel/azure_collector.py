"""Read-only Azure Resource Manager inventory collector for CloudSentinel.

Authentication uses DefaultAzureCredential, which can reuse an Azure CLI
session created with ``az login``. No resource mutation APIs are called.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from datetime import date, datetime
from typing import Any


def _plain(value: Any) -> Any:
    """Convert Azure SDK model objects into JSON-safe dictionaries."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if hasattr(value, "as_dict"):
        return _plain(value.as_dict())
    if hasattr(value, "__dict__"):
        return {
            k: _plain(v) for k, v in vars(value).items()
            if not k.startswith("_") and v is not None
        }
    return str(value)


def _resource_group(resource_id: str | None) -> str | None:
    if not resource_id:
        return None
    match = re.search(r"/resourceGroups/([^/]+)", resource_id, re.I)
    return match.group(1) if match else None


def _field(obj: Any, *names: str, default=None):
    for name in names:
        if isinstance(obj, dict) and name in obj:
            return obj[name]
        value = getattr(obj, name, None)
        if value is not None:
            return value
    return default


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def normalize_nsg_rule(rule: Any) -> dict[str, Any]:
    """Normalize one Azure NSG security rule without inferring missing values."""
    source_prefixes = _as_list(_field(rule, "source_address_prefixes"))
    if not source_prefixes:
        source_prefixes = _as_list(_field(rule, "source_address_prefix"))
    destination_ports = _as_list(_field(rule, "destination_port_ranges"))
    if not destination_ports:
        destination_ports = _as_list(_field(rule, "destination_port_range"))
    return {
        "name": _field(rule, "name"),
        "priority": _field(rule, "priority"),
        "direction": _field(rule, "direction"),
        "access": _field(rule, "access"),
        "protocol": _field(rule, "protocol"),
        "source_address_prefixes": [str(x) for x in source_prefixes if x is not None],
        "source_port_ranges": [str(x) for x in _as_list(
            _field(rule, "source_port_ranges") or _field(rule, "source_port_range")
        ) if x is not None],
        "destination_address_prefixes": [str(x) for x in _as_list(
            _field(rule, "destination_address_prefixes") or _field(rule, "destination_address_prefix")
        ) if x is not None],
        "destination_port_ranges": [str(x) for x in destination_ports if x is not None],
        "description": _field(rule, "description"),
    }


def _is_internet_source(prefix: str) -> bool:
    return prefix.strip().lower() in {
        "*", "internet", "0.0.0.0/0", "::/0", "0.0.0.0/0,::/0"
    }


def _is_admin_port(port: str) -> bool:
    port = port.strip().lower()
    if port in {"22", "3389"}:
        return True
    if "-" in port:
        try:
            lo, hi = (int(x) for x in port.split("-", 1))
            return lo <= 22 <= hi or lo <= 3389 <= hi
        except ValueError:
            return False
    return False


def nsg_exposure(security_rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Return evidence-based exposure flags for custom inbound allow rules."""
    internet_rules = []
    admin_rules = []
    for rule in security_rules:
        if str(rule.get("direction") or "").lower() != "inbound":
            continue
        if str(rule.get("access") or "").lower() != "allow":
            continue
        sources = rule.get("source_address_prefixes") or []
        if not any(_is_internet_source(str(source)) for source in sources):
            continue
        ports = [str(p) for p in (rule.get("destination_port_ranges") or [])]
        internet_rules.append(rule)
        if any(p == "*" or _is_admin_port(p) for p in ports):
            admin_rules.append(rule)
    return {
        "internet_inbound_allow": bool(internet_rules),
        "open_admin": bool(admin_rules),
        "internet_rules": internet_rules,
        "admin_rules": admin_rules,
    }


def _active_subscription_id() -> str:
    """Read the current Azure CLI subscription without requiring a second login."""
    candidates = []
    az = shutil.which("az")
    if az:
        candidates.append([az, "account", "show", "--query", "id", "--output", "tsv"])
    if __import__("os").name == "nt":
        az_cmd = r"C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin\az.cmd"
        candidates.append(["cmd.exe", "/c", az_cmd, "account", "show", "--query", "id", "--output", "tsv"])
    last_error = None
    for command in candidates:
        try:
            value = subprocess.check_output(command, text=True, stderr=subprocess.STDOUT).strip()
            if value:
                return value
        except Exception as exc:
            last_error = exc
    raise RuntimeError(f"Could not read the active Azure CLI subscription. Run 'az login' and 'az account show'. {last_error or ''}")


def collect_azure_snapshot(subscription_id: str | None = None) -> dict[str, Any]:
    """Collect subscription resources, VNets, subnets, NSGs and Network Watchers."""
    try:
        from azure.identity import DefaultAzureCredential
        from azure.mgmt.resource.resources import ResourceManagementClient
        from azure.mgmt.network import NetworkManagementClient
    except ImportError as exc:
        raise RuntimeError(
            "Azure SDK packages are missing. Run 'python -m pip install -r requirements.txt'."
        ) from exc

    if not subscription_id:
        subscription_id = _active_subscription_id()

    credential = DefaultAzureCredential()
    try:
        resource_client = ResourceManagementClient(credential, subscription_id)
        network_client = NetworkManagementClient(credential, subscription_id)

        resources_by_id: dict[str, dict[str, Any]] = {}
        errors: list[str] = []

        # Generic ARM inventory ensures resource types outside the network
        # SDK are still represented rather than silently omitted.
        for item in resource_client.resources.list():
            rid = _field(item, "id")
            if not rid:
                continue
            props = _plain(_field(item, "properties", default={}) or {})
            provider_type = str(_field(item, "type") or "").lower()
            normalized_type = {
                "microsoft.storage/storageaccounts": "azure_storage_account",
                "microsoft.keyvault/vaults": "azure_key_vault",
                "microsoft.sql/servers": "azure_sql_server",
                "microsoft.compute/virtualmachines": "azure_vm",
                "microsoft.network/networkinterfaces": "azure_nic",
                "microsoft.network/publicipaddresses": "azure_public_ip",
                "microsoft.sql/servers/firewallrules": "azure_sql_firewall_rule",
                "microsoft.storage/storageaccounts/blobservices/containers": "azure_storage_container",
            }.get(provider_type, "azure_resource")
            criticality = {
                "azure_key_vault": 4, "azure_sql_server": 4,
                "azure_storage_account": 3, "azure_vm": 3,
                "azure_nic": 2, "azure_public_ip": 1,
            }.get(normalized_type, 0)
            resources_by_id[rid.lower()] = {
                "id": rid,
                "type": normalized_type,
                "name": _field(item, "name"),
                "provider_type": _field(item, "type"),
                "location": _field(item, "location"),
                "resource_group": _resource_group(rid),
                "tags": _plain(_field(item, "tags", default={}) or {}),
                "provisioning_state": (
                    props.get("provisioningState", props.get("provisioning_state"))
                    if isinstance(props, dict) else None
                ),
                "properties": props if isinstance(props, dict) else {},
                "criticality": criticality,
            }
            if normalized_type == "azure_vm":
                net_profile = props.get("networkProfile", props.get("network_profile", {})) or {}
                nic_refs = net_profile.get("networkInterfaces", net_profile.get("network_interfaces", [])) or []
                resources_by_id[rid.lower()]["network_interface_ids"] = [
                    ref.get("id") for ref in nic_refs if isinstance(ref, dict) and ref.get("id")
                ]

        # Azure RBAC collection: assignments and built-in/custom role definitions.
        # This is read-only and uses the caller's existing subscription permissions.
        try:
            from azure.mgmt.authorization import AuthorizationManagementClient

            authorization_client = AuthorizationManagementClient(
                credential, subscription_id
            )
            role_definitions = {}
            for definition in authorization_client.role_definitions.list(
                scope=f"/subscriptions/{subscription_id}"
            ):
                definition_id = _field(definition, "id")
                if not definition_id:
                    continue
                permissions = []
                for permission in _as_list(_field(definition, "permissions")):
                    permissions.append({
                        "actions": _as_list(_field(permission, "actions")),
                        "not_actions": _as_list(_field(permission, "not_actions")),
                        "data_actions": _as_list(_field(permission, "data_actions")),
                        "not_data_actions": _as_list(_field(permission, "not_data_actions")),
                    })
                role_definitions[definition_id.lower()] = {
                    "id": definition_id,
                    "name": _field(definition, "role_name") or _field(definition, "name"),
                    "permissions": permissions,
                    "assignable_scopes": _as_list(_field(definition, "assignable_scopes")),
                }

            principal_ids = set()
            for assignment in authorization_client.role_assignments.list_for_subscription():
                assignment_id = _field(assignment, "id")
                if not assignment_id:
                    continue
                principal_id = _field(assignment, "principal_id")
                role_definition_id = _field(assignment, "role_definition_id")
                principal_type = _field(assignment, "principal_type") or "Unknown"
                scope = _field(assignment, "scope") or f"/subscriptions/{subscription_id}"
                role_definition = role_definitions.get(
                    str(role_definition_id or "").lower(), {}
                )
                role_name = role_definition.get("name") or "Unknown role"
                if principal_id:
                    principal_key = f"azure-principal:{principal_id}"
                    principal_ids.add(principal_key)
                    resources_by_id[principal_key.lower()] = {
                        "id": principal_key,
                        "type": "azure_principal",
                        "name": f"{principal_type} {str(principal_id)[:8]}…",
                        "principal_id": str(principal_id),
                        "principal_type": str(principal_type),
                        "criticality": 2,
                    }
                resources_by_id[assignment_id.lower()] = {
                    "id": assignment_id,
                    "type": "azure_role_assignment",
                    "name": role_name,
                    "principal_id": f"azure-principal:{principal_id}" if principal_id else None,
                    "principal_type": str(principal_type),
                    "role_definition_id": role_definition_id,
                    "role_name": role_name,
                    "role_permissions": role_definition.get("permissions", []),
                    "scope": scope,
                    "condition": _field(assignment, "condition"),
                    "condition_version": _field(assignment, "condition_version"),
                    "created_on": _plain(_field(assignment, "created_on")),
                    "criticality": 0,
                }
        except ImportError as exc:
            errors.append(
                "Azure RBAC collection unavailable: install azure-mgmt-authorization "
                f"({exc})"
            )
        except Exception as exc:
            errors.append(f"Azure RBAC collection: {exc}")

        # Detailed virtual network and subnet configuration.
        try:
            for vnet in network_client.virtual_networks.list_all():
                rid = _field(vnet, "id")
                if not rid:
                    continue
                subnet_ids = []
                for subnet in _as_list(_field(vnet, "subnets")):
                    sid = _field(subnet, "id")
                    if not sid:
                        continue
                    subnet_ids.append(sid)
                    nsg = _field(subnet, "network_security_group")
                    nsg_id = _field(nsg, "id") if nsg else None
                    resources_by_id[sid.lower()] = {
                        "id": sid,
                        "type": "azure_subnet",
                        "name": _field(subnet, "name"),
                        "location": _field(vnet, "location"),
                        "resource_group": _resource_group(sid),
                        "vnet_id": rid,
                        "address_prefixes": _plain(
                            _field(subnet, "address_prefixes")
                            or _field(subnet, "address_prefix")
                        ),
                        "network_security_group_id": nsg_id,
                        "criticality": 0,
                    }
                resources_by_id[rid.lower()] = {
                    "id": rid,
                    "type": "azure_vnet",
                    "name": _field(vnet, "name"),
                    "location": _field(vnet, "location"),
                    "resource_group": _resource_group(rid),
                    "address_space": _plain(_field(_field(vnet, "address_space"), "address_prefixes")),
                    "subnet_ids": subnet_ids,
                    "tags": _plain(_field(vnet, "tags", default={}) or {}),
                    "criticality": 0,
                }
        except Exception as exc:
            errors.append(f"Virtual network collection: {exc}")

        # Detailed NSG rule configuration.
        try:
            for nsg in network_client.network_security_groups.list_all():
                rid = _field(nsg, "id")
                if not rid:
                    continue
                rules = [
                    normalize_nsg_rule(rule)
                    for rule in _as_list(_field(nsg, "security_rules"))
                ]
                exposure = nsg_exposure(rules)
                resources_by_id[rid.lower()] = {
                    "id": rid,
                    "type": "azure_nsg",
                    "name": _field(nsg, "name"),
                    "location": _field(nsg, "location"),
                    "resource_group": _resource_group(rid),
                    "security_rules": rules,
                    "default_security_rules": [
                        normalize_nsg_rule(rule)
                        for rule in _as_list(_field(nsg, "default_security_rules"))
                    ],
                    "subnet_ids": [
                        _field(subnet, "id")
                        for subnet in _as_list(_field(nsg, "subnets"))
                        if _field(subnet, "id")
                    ],
                    "network_interface_ids": [
                        _field(nic, "id")
                        for nic in _as_list(_field(nsg, "network_interfaces"))
                        if _field(nic, "id")
                    ],
                    **exposure,
                    "criticality": 0,
                }
        except Exception as exc:
            errors.append(f"Network security group collection: {exc}")

        # Detailed NIC and public-IP collection provides the workload edges
        # needed to distinguish a public address from an actually attached interface.
        try:
            for nic in network_client.network_interfaces.list_all():
                rid = _field(nic, "id")
                if not rid:
                    continue
                ip_configs = _as_list(_field(nic, "ip_configurations"))
                subnet_ids, pip_ids = [], []
                for config in ip_configs:
                    subnet = _field(config, "subnet")
                    sid = _field(subnet, "id") if subnet else None
                    pip = _field(config, "public_ip_address")
                    pid = _field(pip, "id") if pip else None
                    if sid and sid not in subnet_ids: subnet_ids.append(sid)
                    if pid and pid not in pip_ids: pip_ids.append(pid)
                nsg = _field(nic, "network_security_group")
                nsg_id = _field(nsg, "id") if nsg else None
                vm = _field(nic, "virtual_machine")
                vm_id = _field(vm, "id") if vm else None
                resources_by_id[rid.lower()] = {
                    "id": rid, "type": "azure_nic", "name": _field(nic, "name"),
                    "location": _field(nic, "location"), "resource_group": _resource_group(rid),
                    "subnet_id": subnet_ids[0] if subnet_ids else None,
                    "subnet_ids": subnet_ids, "public_ip_ids": pip_ids,
                    "network_security_group_id": nsg_id, "virtual_machine_id": vm_id,
                    "criticality": 2,
                }
            for pip in network_client.public_ip_addresses.list_all():
                rid = _field(pip, "id")
                if not rid: continue
                config = _field(pip, "ip_configuration")
                config_id = _field(config, "id") if config else None
                resources_by_id[rid.lower()] = {
                    "id": rid, "type": "azure_public_ip", "name": _field(pip, "name"),
                    "location": _field(pip, "location"), "resource_group": _resource_group(rid),
                    "ip_address": _field(pip, "ip_address"),
                    "allocation_method": _field(pip, "public_ip_allocation_method"),
                    "ip_configuration_id": config_id, "criticality": 1,
                }
        except Exception as exc:
            errors.append(f"Network interface/public IP collection: {exc}")

        # Mark NICs as protected when either their own NSG or the subnet NSG exists.
        by_lower = {key: value for key, value in resources_by_id.items()}
        for nic in [r for r in resources_by_id.values() if r.get("type") == "azure_nic"]:
            subnet = by_lower.get(str(nic.get("subnet_id") or "").lower())
            nic["subnet_has_nsg"] = bool(subnet and subnet.get("network_security_group_id"))

        # Network Watchers are useful inventory context, not evidence of
        # security monitoring or threat detection by themselves.
        try:
            for watcher in network_client.network_watchers.list_all():
                rid = _field(watcher, "id")
                if not rid:
                    continue
                resources_by_id[rid.lower()] = {
                    "id": rid,
                    "type": "azure_network_watcher",
                    "name": _field(watcher, "name"),
                    "location": _field(watcher, "location"),
                    "resource_group": _resource_group(rid),
                    "provisioning_state": _field(watcher, "provisioning_state"),
                    "criticality": 0,
                }
        except Exception as exc:
            errors.append(f"Network Watcher collection: {exc}")

        resources = sorted(resources_by_id.values(), key=lambda r: (r.get("type", ""), r["id"]))
        counts: dict[str, int] = {}
        for resource in resources:
            counts[resource["type"]] = counts.get(resource["type"], 0) + 1

        return {
            "schema_version": "1.0",
            "environment_id": f"azure-{subscription_id}",
            "scenario_name": "Live Azure subscription inventory",
            "mode": "live",
            "source": "azure_resource_manager_read_only",
            "provider": "azure",
            "synthetic": False,
            "account_id": subscription_id,
            "subscription_id": subscription_id,
            "resources": resources,
            "inventory": {
                "resource_counts": counts,
                "total_resources": len(resources),
            },
            "errors": errors,
            "metadata": {
                "collection_method": "Azure Resource Manager read-only SDK",
                "authentication": "DefaultAzureCredential (Azure CLI session supported)",
                "collection_status": "partial" if errors else "completed",
                "resource_counts": counts,
                "total_resources": len(resources),
            },
            "limitations": [
                "Read-only inventory; no Azure resources are created, modified, or deleted.",
                "Azure RBAC assignments and role definitions are collected when the signed-in identity has Microsoft.Authorization read permissions; analysis flags broad privileged assignments but does not fully calculate effective permissions, PIM activation state, deny assignments, management-group inheritance or cross-tenant trust.",
                "Public-IP exposure is assessed from collected NIC, subnet and NSG associations; this is not a substitute for Azure effective security rules or live reachability testing.",
                "Storage, Key Vault and SQL checks use properties exposed by the generic ARM resource inventory; unavailable properties are not treated as secure or vulnerable.",
                "Attack paths are not inferred from network topology alone.",
                "NSG analysis evaluates collected custom inbound exposure rules and reports the default outbound Internet allowance as informational context; it is not a full Azure Firewall or application security assessment.",
                "Network Watcher presence does not prove that diagnostic flows or threat detections are enabled.",
            ],
        }
    finally:
        credential.close()
