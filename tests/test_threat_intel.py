from cloudsentinel.intel import (
    attack_heatmap, detection_guidance, detect_synthetic_events,
    navigator_layer, sigma_rules, synthetic_cloudtrail,
)


def sample_paths():
    return [{
        "nodes": ["user", "role", "bucket"], "risk": 12.5,
        "steps": [
            {"source": "user", "target": "role", "kind": "assume", "action": "sts:AssumeRole", "technique": "T1078.004"},
            {"source": "role", "target": "bucket", "kind": "read", "action": "s3:GetObject", "technique": "T1530"},
        ],
    }]


def test_synthetic_cloudtrail_and_detector_are_labelled():
    events = synthetic_cloudtrail(sample_paths())
    assert events and all(e["synthetic"] for e in events)
    assert {e["eventName"] for e in events} == {"AssumeRole", "GetCallerIdentity", "GetObject", "ListObjects"}
    alerts = detect_synthetic_events(events)
    assert any(a["event_name"] == "AssumeRole" for a in alerts)


def test_guidance_and_sigma_rules_include_cloudtrail_events():
    guidance = detection_guidance(sample_paths())
    assert "AssumeRole" in guidance[0]["events_to_monitor"]
    assert "GetObject" in guidance[0]["events_to_monitor"]
    assert any(r["detection"]["selection"]["eventName"] == "GetObject" for r in sigma_rules(sample_paths()))


def test_heatmap_and_navigator_layer_reflect_paths():
    heatmap = attack_heatmap(sample_paths())
    rows = {r["technique_id"]: r for r in heatmap["rows"]}
    assert rows["T1078.004"]["path_count"] == 1
    assert rows["T1530"]["path_count"] == 1
    layer = navigator_layer(sample_paths())
    assert {t["techniqueID"] for t in layer["techniques"]} == {"T1078.004", "T1098", "T1530"}



def test_finding_enrichment_maps_techniques_without_attack_paths():
    from cloudsentinel.intel import finding_enrichment, finding_detection_guidance

    findings = [{
        "finding_id": "F-0001",
        "rule": "AZURE_RBAC_OWNER_SCOPE",
        "resource": "/subscriptions/sub/roleAssignments/owner",
        "severity": "critical",
        "techniques": ["T1078.004", "T1098"],
    }]
    enriched = finding_enrichment(findings)
    assert enriched["technique_count"] == 2
    assert {row["technique_id"] for row in enriched["techniques"]} == {"T1078.004", "T1098"}
    guidance = finding_detection_guidance(findings, "azure")
    assert guidance[0]["log_source"] == "Azure Activity Log"
    assert "Microsoft.Authorization/roleAssignments/write" in guidance[0]["events_to_monitor"]
    assert guidance[0]["telemetry_available"] is False
