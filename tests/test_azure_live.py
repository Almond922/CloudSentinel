from cloudsentinel.azure_collector import normalize_nsg_rule, nsg_exposure
from cloudsentinel.engine import build_graph, findings


def test_normalize_azure_nsg_rule_and_detect_admin_exposure():
    normalized = normalize_nsg_rule({
        "name": "allow-ssh-from-internet",
        "priority": 100,
        "direction": "Inbound",
        "access": "Allow",
        "protocol": "Tcp",
        "source_address_prefix": "Internet",
        "destination_port_range": "22",
    })
    assert normalized["source_address_prefixes"] == ["Internet"]
    assert normalized["destination_port_ranges"] == ["22"]
    exposure = nsg_exposure([normalized])
    assert exposure["internet_inbound_allow"] is True
    assert exposure["open_admin"] is True


def test_azure_nsg_findings_and_topology_graph():
    vnet_id = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet"
    subnet_id = vnet_id + "/subnets/default"
    nsg_id = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg"
    snapshot = {
        "environment_id": "azure-test",
        "account_id": "sub",
        "synthetic": False,
        "provider": "azure",
        "resources": [
            {"id": vnet_id, "type": "azure_vnet", "name": "vnet", "subnet_ids": [subnet_id]},
            {"id": subnet_id, "type": "azure_subnet", "name": "default",
             "vnet_id": vnet_id, "network_security_group_id": nsg_id},
            {"id": nsg_id, "type": "azure_nsg", "name": "nsg", "security_rules": [{
                "name": "allow-ssh-from-internet", "direction": "Inbound", "access": "Allow",
                "source_address_prefixes": ["Internet"], "destination_port_ranges": ["22"]
            }]},
        ],
    }
    graph = build_graph(snapshot)
    assert graph.number_of_nodes() == 4  # includes the confirmed Internet entry node
    assert graph.number_of_edges() == 3
    results = findings(snapshot)
    assert [item["rule"] for item in results] == ["AZURE_NSG_ADMIN_EXPOSED"]
    assert results[0]["severity"] == "high"


def test_azure_nsg_all_ports_is_critical():
    snapshot = {
        "resources": [{
            "id": "nsg-1",
            "type": "azure_nsg",
            "security_rules": [{
                "name": "allow-all",
                "direction": "Inbound",
                "access": "Allow",
                "source_address_prefixes": ["0.0.0.0/0"],
                "destination_port_ranges": ["*"],
            }],
        }]
    }
    results = findings(snapshot)
    assert len(results) == 1
    assert results[0]["rule"] == "AZURE_NSG_ALL_PORTS_EXPOSED"
    assert results[0]["severity"] == "critical"


def test_azure_subnet_without_effective_nsg_is_reported_for_attached_nic():
    snapshot = {
        "resources": [
            {"id": "subnet-1", "type": "azure_subnet", "name": "default",
             "network_security_group_id": None},
            {"id": "nic-1", "type": "azure_nic", "subnet_id": "subnet-1",
             "network_security_group_id": None},
        ]
    }
    results = findings(snapshot)
    assert len(results) == 1
    assert results[0]["rule"] == "AZURE_SUBNET_NO_NSG"
    assert results[0]["severity"] == "medium"


def test_azure_default_outbound_internet_is_not_counted_as_misconfiguration():
    snapshot = {
        "resources": [{
            "id": "nsg-1",
            "type": "azure_nsg",
            "security_rules": [],
            "default_security_rules": [{
                "name": "AllowInternetOutBound",
                "priority": 65001,
                "direction": "Outbound",
                "access": "Allow",
                "destination_address_prefixes": ["Internet"],
            }],
        }]
    }
    assert findings(snapshot) == []


def test_azure_default_deny_inbound_is_not_reported_as_misconfiguration():
    snapshot = {
        "resources": [{
            "id": "nsg-1",
            "type": "azure_nsg",
            "security_rules": [],
            "default_security_rules": [{
                "name": "DenyAllInBound",
                "priority": 65500,
                "direction": "Inbound",
                "access": "Deny",
                "source_address_prefixes": ["*"],
                "destination_port_ranges": ["*"],
            }],
        }]
    }
    assert findings(snapshot) == []


def test_azure_graph_adds_internet_exposure_only_for_confirmed_rule():
    from cloudsentinel.engine import build_graph
    snapshot = {
        "environment_id": "azure-test",
        "resources": [
            {"id": "vnet-1", "type": "azure_vnet", "name": "vnet",
             "subnet_ids": ["subnet-1"]},
            {"id": "subnet-1", "type": "azure_subnet", "name": "default",
             "vnet_id": "vnet-1", "network_security_group_id": "nsg-1"},
            {"id": "nsg-1", "type": "azure_nsg", "name": "nsg",
             "internet_rules": [{"name": "allow-ssh"}],
             "security_rules": [{"name": "allow-ssh", "direction": "Inbound",
                 "access": "Allow", "source_address_prefixes": ["0.0.0.0/0"],
                 "destination_port_ranges": ["22"]}]}
        ]
    }
    graph = build_graph(snapshot)
    assert graph.has_edge("internet", "nsg-1")
    assert graph.has_edge("vnet-1", "subnet-1")
    assert graph.has_edge("subnet-1", "nsg-1")


def test_azure_graph_does_not_invent_internet_node_without_exposure():
    from cloudsentinel.engine import build_graph
    snapshot = {"resources": [
        {"id": "nsg-1", "type": "azure_nsg", "name": "nsg",
         "internet_rules": [], "security_rules": []}
    ]}
    graph = build_graph(snapshot)
    assert "internet" not in graph


def test_azure_nsg_rule_drift_flags_new_internet_ssh_rule():
    from cloudsentinel.engine import classify_drift
    old = []
    new = [{
        "name": "allow-ssh", "direction": "Inbound", "access": "Allow",
        "source_address_prefixes": ["0.0.0.0/0"],
        "destination_port_ranges": ["22"]
    }]
    assert classify_drift("security_rules", old, new) == ("weakened", "high")


def test_azure_subnet_nsg_removal_is_security_weakening():
    from cloudsentinel.engine import classify_drift
    assert classify_drift("network_security_group_id", "nsg-1", None) == ("weakened", "medium")


def test_earlier_deny_rule_shadows_later_internet_allow():
    snapshot = {"resources": [{
        "id": "nsg-shadow", "type": "azure_nsg", "security_rules": [
            {"name": "deny-ssh", "priority": 100, "direction": "Inbound", "access": "Deny",
             "source_address_prefixes": ["Internet"], "destination_port_ranges": ["22"]},
            {"name": "allow-ssh", "priority": 200, "direction": "Inbound", "access": "Allow",
             "source_address_prefixes": ["0.0.0.0/0"], "destination_port_ranges": ["22"]},
        ]
    }]}
    assert findings(snapshot) == []
    assert "internet" not in build_graph(snapshot)


def test_internet_exposed_database_port_is_detected():
    snapshot = {"resources": [{
        "id": "nsg-db", "type": "azure_nsg", "security_rules": [{
            "name": "allow-postgres", "priority": 100, "direction": "Inbound", "access": "Allow",
            "source_address_prefixes": ["0.0.0.0/0"], "destination_port_ranges": ["5432"]
        }]
    }]}
    result = findings(snapshot)
    assert [f["rule"] for f in result] == ["AZURE_NSG_DATABASE_EXPOSED"]
    assert result[0]["severity"] == "high"


def test_custom_all_port_internet_egress_is_detected():
    snapshot = {"resources": [{
        "id": "nsg-egress", "type": "azure_nsg", "security_rules": [{
            "name": "allow-egress", "priority": 200, "direction": "Outbound", "access": "Allow",
            "destination_address_prefixes": ["Internet"], "destination_port_ranges": ["*"]
        }]
    }]}
    assert any(f["rule"] == "AZURE_NSG_BROAD_EGRESS" for f in findings(snapshot))


def test_public_ip_nic_without_nsg_is_detected():
    snapshot = {"resources": [{
        "id": "nic-1", "type": "azure_nic", "name": "nic",
        "public_ip_ids": ["pip-1"], "network_security_group_id": None,
        "subnet_has_nsg": False
    }]}
    assert any(f["rule"] == "AZURE_PUBLIC_IP_UNPROTECTED" for f in findings(snapshot))


def test_storage_security_properties_are_checked():
    snapshot = {"resources": [{
        "id": "storage-1", "type": "azure_storage_account", "name": "storage",
        "properties": {"allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": False,
                       "minimumTlsVersion": "TLS1_0"}
    }]}
    rules = {f["rule"] for f in findings(snapshot)}
    assert {"AZURE_STORAGE_PUBLIC_BLOB", "AZURE_STORAGE_HTTPS_DISABLED",
            "AZURE_STORAGE_TLS_WEAK"} <= rules


def test_azure_topology_connects_nic_public_ip_and_vm_only_from_collected_ids():
    snapshot = {"resources": [
        {"id": "subnet-1", "type": "azure_subnet", "network_security_group_id": None},
        {"id": "nic-1", "type": "azure_nic", "subnet_id": "subnet-1",
         "public_ip_ids": ["pip-1"], "virtual_machine_id": "vm-1"},
        {"id": "pip-1", "type": "azure_public_ip", "ip_configuration_id": "nic-1/ipConfigurations/ip1"},
        {"id": "vm-1", "type": "azure_vm", "network_interface_ids": ["nic-1"]},
    ]}
    graph = build_graph(snapshot)
    assert graph.has_edge("pip-1", "nic-1")
    assert graph.has_edge("nic-1", "subnet-1")
    assert graph.has_edge("nic-1", "vm-1")


def test_new_azure_public_blob_access_is_security_weakening_drift():
    from cloudsentinel.engine import classify_drift
    old = {"allowBlobPublicAccess": False}
    new = {"allowBlobPublicAccess": True}
    assert classify_drift("properties", old, new) == ("weakened", "high")


def test_every_rule_has_attack_technique_mapping_after_azure_expansion():
    from cloudsentinel.engine import RULES, RULE_TECH
    assert set(RULES) == set(RULE_TECH)


def test_azure_public_vm_path_requires_public_ip_and_effective_nsg_allow():
    from cloudsentinel.engine import paths
    snapshot = {"resources": [
        {"id": "nsg-x", "type": "azure_nsg", "security_rules": [{
            "name": "allow-https", "priority": 100, "direction": "Inbound", "access": "Allow",
            "source_address_prefixes": ["Internet"], "destination_port_ranges": ["443"]
        }]},
        {"id": "subnet-x", "type": "azure_subnet", "network_security_group_id": "nsg-x"},
        {"id": "pip-x", "type": "azure_public_ip", "ip_configuration_id": "nic-x/ipConfigurations/ip1"},
        {"id": "nic-x", "type": "azure_nic", "subnet_id": "subnet-x",
         "public_ip_ids": ["pip-x"], "virtual_machine_id": "vm-x"},
        {"id": "vm-x", "type": "azure_vm", "network_interface_ids": ["nic-x"], "criticality": 3},
    ]}
    graph = build_graph(snapshot)
    result = paths(graph, cutoff=6)
    assert result
    assert result[0]["nodes"][0] == "internet"
    assert result[0]["nodes"][-1] == "vm-x"


def test_azure_vm_without_effective_internet_allow_has_no_internet_path():
    from cloudsentinel.engine import paths
    snapshot = {"resources": [
        {"id": "nsg-x", "type": "azure_nsg", "security_rules": []},
        {"id": "subnet-x", "type": "azure_subnet", "network_security_group_id": "nsg-x"},
        {"id": "nic-x", "type": "azure_nic", "subnet_id": "subnet-x", "virtual_machine_id": "vm-x"},
        {"id": "vm-x", "type": "azure_vm", "network_interface_ids": ["nic-x"], "criticality": 3},
    ]}
    assert paths(build_graph(snapshot), cutoff=6) == []


def test_narrower_deny_does_not_hide_remaining_internet_exposure():
    snapshot = {"resources": [{
        "id": "nsg-partial", "type": "azure_nsg", "security_rules": [
            {"name": "deny-one-source", "priority": 100, "direction": "Inbound", "access": "Deny",
             "source_address_prefixes": ["8.8.8.8/32"], "destination_port_ranges": ["22"]},
            {"name": "allow-internet-ssh", "priority": 200, "direction": "Inbound", "access": "Allow",
             "source_address_prefixes": ["Internet"], "destination_port_ranges": ["22"]},
        ]
    }]}
    assert any(f["rule"] == "AZURE_NSG_ADMIN_EXPOSED" for f in findings(snapshot))



def test_azure_subnet_with_nic_level_nsg_is_not_reported_unprotected():
    snapshot = {"resources": [
        {"id": "subnet-1", "type": "azure_subnet", "network_security_group_id": None},
        {"id": "nic-1", "type": "azure_nic", "subnet_id": "subnet-1",
         "network_security_group_id": "nsg-1"},
        {"id": "nsg-1", "type": "azure_nsg", "security_rules": []},
    ]}
    assert not any(f["rule"] == "AZURE_SUBNET_NO_NSG" for f in findings(snapshot))


def test_azure_database_port_range_is_detected():
    snapshot = {"resources": [{
        "id": "nsg-db-range", "type": "azure_nsg", "security_rules": [{
            "name": "allow-db-range", "priority": 100, "direction": "Inbound",
            "access": "Allow", "source_address_prefixes": ["Internet"],
            "destination_port_ranges": ["5400-5500"]
        }]
    }]}
    assert any(f["rule"] == "AZURE_NSG_DATABASE_EXPOSED" for f in findings(snapshot))


def test_deny_on_different_protocol_does_not_shadow_internet_allow():
    snapshot = {"resources": [{
        "id": "nsg-protocol", "type": "azure_nsg", "security_rules": [
            {"name": "deny-udp", "priority": 100, "direction": "Inbound",
             "access": "Deny", "protocol": "Udp",
             "source_address_prefixes": ["Internet"], "destination_port_ranges": ["22"]},
            {"name": "allow-tcp-ssh", "priority": 200, "direction": "Inbound",
             "access": "Allow", "protocol": "Tcp",
             "source_address_prefixes": ["Internet"], "destination_port_ranges": ["22"]},
        ]
    }]}
    assert any(f["rule"] == "AZURE_NSG_ADMIN_EXPOSED" for f in findings(snapshot))


def test_graph_azure_resource_references_are_case_insensitive():
    snapshot = {"resources": [
        {"id": "/SUBSCRIPTIONS/s/RESOURCEGROUPS/r/providers/Microsoft.Network/virtualNetworks/vnet",
         "type": "azure_vnet", "subnet_ids": [
             "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/vnet/subnets/sub1"]},
        {"id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/vnet/subnets/sub1",
         "type": "azure_subnet", "network_security_group_id":
             "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkSecurityGroups/nsg"},
        {"id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/networkSecurityGroups/nsg",
         "type": "azure_nsg", "security_rules": []},
    ]}
    graph = build_graph(snapshot)
    assert graph.has_edge(
        "/SUBSCRIPTIONS/s/RESOURCEGROUPS/r/providers/Microsoft.Network/virtualNetworks/vnet",
        "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/vnet/subnets/sub1"
    )



def test_azure_subscription_owner_assignment_is_critical():
    snapshot = {"resources": [{
        "id": "/subscriptions/sub/providers/Microsoft.Authorization/roleAssignments/a1",
        "type": "azure_role_assignment",
        "role_name": "Owner",
        "principal_type": "ServicePrincipal",
        "scope": "/subscriptions/sub",
        "condition": None,
    }]}
    result = findings(snapshot)
    assert any(f["rule"] == "AZURE_RBAC_OWNER_SCOPE" and f["severity"] == "critical" for f in result)


def test_azure_resource_group_contributor_assignment_is_flagged_high():
    snapshot = {"resources": [{
        "id": "assignment-1", "type": "azure_role_assignment",
        "role_name": "Contributor", "principal_type": "User",
        "scope": "/subscriptions/sub/resourceGroups/prod-rg",
    }]}
    result = findings(snapshot)
    assert any(f["rule"] == "AZURE_RBAC_PRIVILEGED_SCOPE" and f["severity"] == "high" for f in result)


def test_azure_storage_public_network_and_shared_key_are_detected():
    snapshot = {"resources": [{
        "id": "storage-1", "type": "azure_storage_account",
        "properties": {
            "publicNetworkAccess": "Enabled",
            "networkAcls": {"defaultAction": "Allow"},
            "allowSharedKeyAccess": True,
        }
    }]}
    rules = {f["rule"] for f in findings(snapshot)}
    assert {"AZURE_STORAGE_PUBLIC_NETWORK", "AZURE_STORAGE_SHARED_KEY"} <= rules


def test_azure_storage_public_container_is_detected():
    snapshot = {"resources": [{
        "id": "container-1", "type": "azure_storage_container",
        "properties": {"publicAccess": "Container"}
    }]}
    assert any(f["rule"] == "AZURE_STORAGE_CONTAINER_PUBLIC" for f in findings(snapshot))


def test_azure_sql_wide_firewall_rule_is_critical():
    snapshot = {"resources": [{
        "id": "sql-fw-1", "type": "azure_sql_firewall_rule",
        "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}
    }]}
    assert any(f["rule"] == "AZURE_SQL_WIDE_FIREWALL" and f["severity"] == "critical"
               for f in findings(snapshot))


def test_azure_keyvault_missing_purge_protection_is_reported():
    snapshot = {"resources": [{
        "id": "kv-1", "type": "azure_key_vault",
        "properties": {"enablePurgeProtection": False}
    }]}
    assert any(f["rule"] == "AZURE_KEYVAULT_PURGE_PROTECTION" for f in findings(snapshot))


def test_azure_rbac_graph_links_principal_to_assignment():
    snapshot = {"resources": [
        {"id": "azure-principal:p-1", "type": "azure_principal",
         "principal_id": "p-1", "principal_type": "User"},
        {"id": "assignment-1", "type": "azure_role_assignment",
         "principal_id": "azure-principal:p-1", "role_name": "Reader",
         "scope": "/subscriptions/sub"},
    ]}
    graph = build_graph(snapshot)
    assert graph.has_edge("azure-principal:p-1", "assignment-1")
    assert graph.has_edge("assignment-1", "azure-scope:/subscriptions/sub")


def test_azure_custom_role_with_role_assignment_write_is_critical():
    snapshot = {"resources": [{
        "id": "/subscriptions/sub/providers/Microsoft.Authorization/roleAssignments/a1",
        "type": "azure_role_assignment",
        "name": "custom-admin",
        "role_name": "Custom Operator",
        "principal_type": "User",
        "scope": "/subscriptions/sub",
        "role_permissions": [{
            "actions": ["Microsoft.Authorization/roleAssignments/write",
                        "Microsoft.Resources/*/read"],
            "data_actions": []
        }]
    }]}
    results = findings(snapshot)
    assert any(item["rule"] == "AZURE_RBAC_ESCALATION_PERMISSIONS"
               and item["severity"] == "critical" for item in results)



def test_azure_rbac_assignment_builds_principal_scope_resource_reachability_path():
    from cloudsentinel.engine import build_graph, paths

    subscription = "/subscriptions/sub-123"
    rg = subscription + "/resourceGroups/rg-prod"
    vnet = rg + "/providers/Microsoft.Network/virtualNetworks/vnet-prod"
    principal = "azure-principal:user-123"
    assignment = subscription + "/providers/Microsoft.Authorization/roleAssignments/assignment-1"
    snapshot = {
        "provider": "azure",
        "resources": [
            {"id": principal, "type": "azure_principal", "name": "User user-123",
             "principal_id": "user-123", "principal_type": "User", "criticality": 2},
            {"id": assignment, "type": "azure_role_assignment", "name": "Owner",
             "principal_id": principal, "principal_type": "User", "role_name": "Owner",
             "scope": subscription, "role_permissions": [{"actions": ["*"]}]},
            {"id": vnet, "type": "azure_vnet", "name": "vnet-prod", "subnet_ids": []},
        ],
    }
    graph = build_graph(snapshot)
    assert graph.nodes[principal]["entry"] is True
    assert graph.has_edge(principal, assignment)
    scope_nodes = [node for node, data in graph.nodes(data=True) if data.get("type") == "azure_scope"]
    assert len(scope_nodes) == 1
    assert graph.has_edge(assignment, scope_nodes[0])
    assert graph.has_edge(scope_nodes[0], vnet)
    candidates = paths(graph, cutoff=5, limit=20)
    assert any(path["nodes"][0] == principal and path["nodes"][-1] == vnet for path in candidates)
