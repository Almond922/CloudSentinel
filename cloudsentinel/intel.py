"""Threat-intelligence enrichment for CloudSentinel.

ATT&CK overlap is contextual similarity, never attribution. Detection events are
synthetic test data and must not be treated as observed CloudTrail telemetry.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Optional
import json
import requests

ATTACK_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

CLOUD_TECHNIQUES = {
    "T1078.004": {"name": "Valid Accounts: Cloud Accounts", "tactic": "Initial Access / Persistence / Privilege Escalation / Defense Evasion", "events": ["ConsoleLogin", "AssumeRole", "GetSessionToken"]},
    "T1098": {"name": "Account Manipulation", "tactic": "Persistence / Privilege Escalation", "events": ["CreateAccessKey", "AttachUserPolicy", "PutUserPolicy", "AddUserToGroup"]},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access", "events": ["ConsoleLogin"]},
    "T1133": {"name": "External Remote Services", "tactic": "Initial Access", "events": ["ConsoleLogin", "AssumeRole"]},
    "T1530": {"name": "Data from Cloud Storage", "tactic": "Collection", "events": ["GetObject", "ListObjects", "GetBucketAcl"]},
    "T1552.005": {"name": "Unsecured Credentials: Cloud Instance Metadata API", "tactic": "Credential Access", "events": ["GetSecretValue", "GetParameter"]},
    "T1136.003": {"name": "Create Cloud Account", "tactic": "Persistence", "events": ["CreateUser", "CreateLoginProfile"]},
    "T1548": {"name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation", "events": ["PutRolePolicy", "AttachRolePolicy", "PassRole"]},
    "T1537": {"name": "Transfer Data to Cloud Account", "tactic": "Exfiltration", "events": ["PutObject", "CopyObject"]},
    "T1580": {"name": "Cloud Infrastructure Discovery", "tactic": "Discovery", "events": ["DescribeInstances", "ListBuckets", "ListRoles"]},
    "T1562.008": {"name": "Disable or Modify Cloud Logs", "tactic": "Defense Evasion", "events": ["StopLogging", "DeleteTrail", "PutEventSelectors"]},
    "T1578": {"name": "Modify Cloud Compute Infrastructure", "tactic": "Impact / Defense Evasion", "events": ["RunInstances", "ModifyInstanceAttribute", "CreateSnapshot"]},
}

# Edge kinds from the current graph engine mapped to ATT&CK behavior.
EDGE_TECHNIQUES = {"assume": ["T1078.004", "T1098"], "read": ["T1530"], "public_read": ["T1530"]}


def fetch(url: str, **kwargs):
    response = requests.get(url, timeout=30, **kwargs)
    response.raise_for_status()
    return response.json()


@lru_cache(maxsize=1)
def attack_data() -> Dict[str, Any]:
    return fetch(ATTACK_STIX_URL)


def _external_id(obj: dict) -> Optional[str]:
    return next((r.get("external_id") for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)


def technique_weights() -> Dict[str, float]:
    objects = attack_data()["objects"]
    techniques = {o["id"]: _external_id(o) for o in objects if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")}
    groups = {o["id"] for o in objects if o.get("type") == "intrusion-set" and not o.get("revoked")}
    counts: Dict[str, set] = {}
    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "uses" and obj.get("source_ref") in groups and obj.get("target_ref") in techniques and not obj.get("revoked"):
            tid = techniques[obj["target_ref"]]
            if tid:
                counts.setdefault(tid, set()).add(obj["source_ref"])
    peak = max((len(v) for v in counts.values()), default=1)
    return {k: 1 + len(v) / peak for k, v in counts.items()}


@lru_cache(maxsize=1)
def actor_profiles() -> List[Dict[str, Any]]:
    """Return group technique sets derived from MITRE ATT&CK STIX relationships."""
    objects = attack_data()["objects"]
    groups = {o["id"]: o for o in objects if o.get("type") == "intrusion-set" and not o.get("revoked")}
    tech_ids = {o["id"]: _external_id(o) for o in objects if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")}
    used: Dict[str, set] = defaultdict(set)
    for rel in objects:
        if rel.get("type") == "relationship" and rel.get("relationship_type") == "uses" and rel.get("source_ref") in groups:
            tid = tech_ids.get(rel.get("target_ref"))
            if tid:
                used[rel["source_ref"]].add(tid)
    return [{"name": g.get("name", gid), "aliases": g.get("aliases", []), "techniques": sorted(used.get(gid, set()))}
            for gid, g in groups.items() if used.get(gid)]


def path_techniques(path: dict) -> List[str]:
    result = []
    for step in path.get("steps", []):
        tid = step.get("technique")
        result.extend(EDGE_TECHNIQUES.get(step.get("kind"), [tid] if tid else []))
    return list(dict.fromkeys(result))


def actor_matches(paths: List[dict], limit: int = 5) -> List[dict]:
    """Rank threat groups by Jaccard overlap; score is not attribution."""
    profiles = actor_profiles()
    output = []
    for index, path in enumerate(paths):
        observed = set(path_techniques(path))
        matches = []
        if observed:
            for actor in profiles:
                known = set(actor["techniques"])
                overlap = observed & known
                if overlap:
                    matches.append({"group": actor["name"], "aliases": actor["aliases"],
                                    "matched": sorted(overlap), "matched_count": len(overlap),
                                    "path_technique_count": len(observed),
                                    "group_technique_count": len(known),
                                    "jaccard_score": round(len(overlap) / len(observed | known), 4),
                                    "path_coverage": round(len(overlap) / len(observed), 4)})
        output.append({"path_index": index, "techniques": sorted(observed),
                       "actor_matches": sorted(matches, key=lambda x: (-x["jaccard_score"], -x["path_coverage"], x["group"]))[:limit],
                       "caveat": "Technique overlap is contextual similarity, not attribution or evidence that this actor is present."})
    return output


def _step_events(step: dict) -> List[str]:
    action = str(step.get("action", "")).lower()
    kind = step.get("kind")
    if "assumerole" in action or kind == "assume":
        return ["AssumeRole", "GetCallerIdentity"]
    if "getobject" in action or kind in {"read", "public_read"}:
        return ["GetObject", "ListObjects"]
    if "passrole" in action:
        return ["PassRole", "RunInstances"]
    return []


def detection_guidance(paths: List[dict]) -> List[dict]:
    guidance = []
    for i, path in enumerate(paths):
        events = list(dict.fromkeys(e for s in path.get("steps", []) for e in _step_events(s)))
        techniques = path_techniques(path)
        for tid in techniques:
            meta = CLOUD_TECHNIQUES.get(tid, {"name": tid, "tactic": "See ATT&CK", "events": []})
            events.extend(meta["events"])
        guidance.append({"path_index": i, "techniques": techniques, "events_to_monitor": list(dict.fromkeys(events)),
                         "signals": ["Unusual role assumption or new principal", "Unexpected object reads or elevated GetObject volume", "Off-hours activity relative to the account baseline", "New access keys or policy attachment after role assumption"],
                         "note": "Event names are detection suggestions. Confirm fields, principal context and baselines in the target AWS account."})
    return guidance


def synthetic_cloudtrail(paths: List[dict]) -> List[dict]:
    """Create clearly labelled synthetic CloudTrail-like events for detector testing."""
    events = []
    for i, path in enumerate(paths):
        for step in path.get("steps", []):
            for name in _step_events(step):
                events.append({"eventVersion": "1.08", "eventSource": "sts.amazonaws.com" if name in {"AssumeRole", "GetCallerIdentity"} else "s3.amazonaws.com",
                               "eventName": name, "eventTime": "2026-01-15T02:15:00Z", "awsRegion": "ap-south-1",
                               "userIdentity": {"type": "AssumedRole", "arn": step.get("source", "synthetic-principal")},
                               "requestParameters": {"resource": step.get("target", "synthetic-resource")},
                               "sourceIPAddress": "198.51.100.42", "userAgent": "CloudSentinel-SYNTHETIC-TEST",
                               "synthetic": True, "path_index": i})
    return events


def detect_synthetic_events(events: List[dict]) -> List[dict]:
    alerts = []
    for event in events:
        name = event.get("eventName", "")
        reasons = []
        if name in {"StopLogging", "DeleteTrail", "PutEventSelectors"}:
            reasons.append("CloudTrail logging configuration changed")
        if name == "GetObject":
            reasons.append("Object-read activity should be checked against normal volume and resource scope")
        if name == "AssumeRole" and str(event.get("eventTime", "")).endswith(("Z", "+00:00")):
            hour = int(str(event["eventTime"])[11:13])
            if hour < 6 or hour >= 22:
                reasons.append("Role assumption occurred during configured synthetic off-hours window (22:00–06:00 UTC)")
        if name in {"CreateAccessKey", "AttachUserPolicy", "PutUserPolicy", "CreateUser"}:
            reasons.append("Identity or permission change may indicate persistence / privilege escalation")
        if reasons:
            alerts.append({"severity": "high" if name in {"StopLogging", "DeleteTrail", "CreateAccessKey", "PutUserPolicy"} else "medium",
                           "event_name": name, "reasons": reasons, "path_index": event.get("path_index"),
                           "synthetic": bool(event.get("synthetic", False))})
    return alerts


def attack_heatmap(paths: List[dict]) -> Dict[str, Any]:
    counts = Counter()
    risk = defaultdict(float)
    for path in paths:
        for tid in path_techniques(path):
            counts[tid] += 1
            risk[tid] += float(path.get("risk", 0))
    rows = []
    for tid in sorted(set(counts) | set(CLOUD_TECHNIQUES)):
        meta = CLOUD_TECHNIQUES.get(tid, {"name": tid, "tactic": "Unknown"})
        rows.append({"technique_id": tid, "technique": meta["name"], "tactic": meta["tactic"],
                     "path_count": counts.get(tid, 0), "cumulative_heuristic_risk": round(risk.get(tid, 0), 2)})
    return {"rows": rows, "description": "Counts are derived from enumerated paths; risk is the engine's heuristic score, not probability."}


def navigator_layer(paths: List[dict]) -> Dict[str, Any]:
    counts = Counter(t for p in paths for t in path_techniques(p))
    techniques = []
    for tid, count in sorted(counts.items()):
        techniques.append({"techniqueID": tid, "score": min(100, count * 10), "enabled": True,
                           "comment": f"Observed in {count} enumerated path(s); heuristic coverage only."})
    return {"name": "CloudSentinel observed attack-path techniques", "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack", "description": "Generated from CloudSentinel graph paths; not incident attribution.", "techniques": techniques}



def finding_enrichment(findings: List[dict]) -> Dict[str, Any]:
    """Map observed configuration findings to ATT&CK context without requiring an attack path.

    Mappings are behavioral context from the detector's rule metadata, not incident
    attribution. Event suggestions are monitoring recommendations, not observed events.
    """
    technique_rows = {}
    finding_rows = []
    for finding in findings:
        techniques = list(dict.fromkeys(str(t) for t in (finding.get("techniques") or []) if t))
        details = []
        for tid in techniques:
            meta = CLOUD_TECHNIQUES.get(tid, {})
            row = technique_rows.setdefault(tid, {
                "technique_id": tid,
                "name": meta.get("name", tid),
                "tactic": meta.get("tactic", "See MITRE ATT&CK"),
                "finding_count": 0,
                "findings": []
            })
            row["finding_count"] += 1
            row["findings"].append(finding.get("rule", "Unknown rule"))
            details.append({"technique_id": tid, "name": row["name"], "tactic": row["tactic"]})
        finding_rows.append({
            "finding_id": finding.get("finding_id"),
            "rule": finding.get("rule"),
            "resource": finding.get("resource"),
            "severity": finding.get("severity"),
            "techniques": details,
            "mapping_basis": "Detector rule mapping; contextual behavior only, not attribution."
        })
    return {
        "techniques": sorted(technique_rows.values(), key=lambda row: row["technique_id"]),
        "findings": finding_rows,
        "technique_count": len(technique_rows),
        "finding_count": len(finding_rows),
        "disclaimer": "ATT&CK mappings describe behavior associated with a configuration weakness; they do not establish that an adversary performed the technique."
    }


def finding_detection_guidance(findings: List[dict], provider: str = "unknown") -> List[dict]:
    """Return actionable telemetry suggestions for findings even if no path exists."""
    guidance = []
    seen = set()
    for finding in findings:
        rule = str(finding.get("rule", ""))
        techniques = list(dict.fromkeys(finding.get("techniques") or []))
        events = []
        if provider == "azure" or rule.startswith("AZURE_"):
            if "RBAC" in rule or "ROLE" in rule:
                events = ["Microsoft.Authorization/roleAssignments/write",
                          "Microsoft.Authorization/roleAssignments/delete",
                          "Microsoft.Authorization/roleDefinitions/write"]
                log_source = "Azure Activity Log"
            elif "NSG" in rule or "NETWORK" in rule:
                events = ["Microsoft.Network/networkSecurityGroups/securityRules/write",
                          "Microsoft.Network/networkSecurityGroups/write"]
                log_source = "Azure Activity Log"
            elif "STORAGE" in rule or "BLOB" in rule:
                events = ["Microsoft.Storage/storageAccounts/write",
                          "Microsoft.Storage/storageAccounts/blobServices/containers/write"]
                log_source = "Azure Activity Log"
            else:
                events = ["Review provider audit events for the affected resource type"]
                log_source = "Azure Activity Log / resource diagnostic logs"
        else:
            log_source = "AWS CloudTrail"
            events = [event for tid in techniques for event in CLOUD_TECHNIQUES.get(tid, {}).get("events", [])]
        events = list(dict.fromkeys(events))
        key = (rule, tuple(events))
        if key in seen:
            continue
        seen.add(key)
        guidance.append({
            "rule": rule,
            "resource": finding.get("resource"),
            "severity": finding.get("severity"),
            "techniques": techniques,
            "log_source": log_source,
            "events_to_monitor": events,
            "why": "Monitor changes and access events affecting the resource identified by this finding; correlate actor, scope, time and outcome.",
            "telemetry_available": False
        })
    return guidance

def cve_context(cves: Iterable[str]) -> Dict[str, dict]:
    normalized = sorted({str(c).strip().upper() for c in cves if str(c).strip()})
    if not normalized:
        return {}
    kev = fetch(KEV_URL)
    known = {v["cveID"] for v in kev.get("vulnerabilities", [])}
    result = {}
    for cve in normalized:
        data = fetch(EPSS_URL, params={"cve": cve})
        rows = data.get("data", [])
        result[cve] = {"kev": cve in known, "epss": float(rows[0]["epss"]) if rows else None,
                       "epss_percentile": float(rows[0]["percentile"]) if rows and rows[0].get("percentile") else None}
    return result


def resource_cve_context(snapshot: dict) -> Dict[str, dict]:
    """Enrich only CVEs explicitly present in resource verified_cves fields."""
    by_resource = {}
    for resource in snapshot.get("resources", []):
        cves = resource.get("verified_cves", [])
        if cves:
            for cve, context in cve_context(cves).items():
                by_resource[f"{resource.get('id', 'unknown')}|{cve}"] = {"resource_id": resource.get("id"), "cve": cve, **context}
    return by_resource


def sigma_rules(paths: List[dict]) -> List[dict]:
    rules = []
    seen = set()
    for path in paths:
        for guidance in detection_guidance([path]):
            for event in guidance["events_to_monitor"]:
                if event in seen:
                    continue
                seen.add(event)
                rules.append({"title": f"CloudSentinel - Monitor AWS {event}", "id": f"cloudsentinel-{event.lower()}",
                              "status": "experimental", "description": f"Monitor AWS CloudTrail for {event}; validate principal, region and baseline context.",
                              "logsource": {"product": "aws", "service": "cloudtrail"},
                              "detection": {"selection": {"eventName": event}, "condition": "selection"},
                              "level": "medium", "tags": ["attack."] + ["attack." + t.lower() for t in guidance["techniques"]]})
    return rules
