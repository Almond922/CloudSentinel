import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import networkx as nx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from cloudsentinel.collector import collect as collect_aws_snapshot
from cloudsentinel.azure_collector import collect_azure_snapshot

from cloudsentinel.engine import (
    build_graph,
    drift,
    drift_summary,
    findings,
    findings_summary,
    graph_statistics,
    paths,
    remediation,
)
from cloudsentinel.intel import (
    cve_context, technique_weights, actor_matches, detection_guidance,
    synthetic_cloudtrail, detect_synthetic_events, attack_heatmap,
    navigator_layer, resource_cve_context, sigma_rules,
    finding_enrichment, finding_detection_guidance,
)


app = FastAPI(
    title="CloudSentinel — Threat-Aware Cloud Misconfiguration & Attack Path Analyzer",
    version="2.0.0",
)

ROOT = Path(__file__).resolve().parent
SYNTHETIC_DIR = ROOT / "data" / "benchmark" / "synthetic"
BASELINE_DIR = ROOT / "data" / "benchmark" / "baselines"
MANIFEST_FILE = ROOT / "data" / "benchmark" / "dataset_manifest.json"
LEGACY_DIR = ROOT / "data"
INDEX_HTML = ROOT / "index.html"


def read_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Dataset file not found: {path.name}")
    return json.loads(path.read_text(encoding="utf-8"))


class AnalyzeRequest(BaseModel):
    dataset_source: str = "synthetic"  # "synthetic" | "legacy" | "upload"
    environment_id: str = "synthetic_000"
    snapshot: Optional[Dict[str, Any]] = None
    baseline_override: Optional[Dict[str, Any]] = None
    cutoff: int = 5
    path_limit: int = 1000
    use_intelligence: bool = False


class AWSCollectRequest(BaseModel):
    profile: Optional[str] = None
    region: str = "us-east-1"
    regions: List[str] = Field(default_factory=list)


class AzureCollectRequest(BaseModel):
    subscription_id: Optional[str] = None


class CveRequest(BaseModel):
    cves: List[str]


class ThreatIntelRequest(BaseModel):
    paths: List[Dict[str, Any]] = Field(default_factory=list)
    findings: List[Dict[str, Any]] = Field(default_factory=list)
    snapshot: Optional[Dict[str, Any]] = None


@app.get("/", response_class=HTMLResponse)
def serve_ui():
    """Serve the CloudSentinel editorial dark-mode web application."""
    if not INDEX_HTML.exists():
        raise HTTPException(status_code=404, detail="index.html not found next to app.py")
    return INDEX_HTML.read_text(encoding="utf-8")


@app.get("/api/environments")
def list_environments():
    """Return formatted metadata for all 160 synthetic and 24 legacy environments."""
    synthetic_items = []
    for path in sorted(SYNTHETIC_DIR.glob("synthetic_*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        baseline_name = path.name.replace("synthetic_", "baseline_", 1)
        synthetic_items.append({
            "id": path.stem,
            "filename": path.name,
            "scenario_name": data.get("scenario_name", "synthetic_scenario"),
            "has_baseline": (BASELINE_DIR / baseline_name).exists(),
            "baseline_name": baseline_name,
        })

    legacy_items = []
    for path in sorted(LEGACY_DIR.glob("case_*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        legacy_items.append({
            "id": path.stem,
            "filename": path.name,
            "scenario_name": data.get("scenario_name", "original_sample"),
            "has_baseline": False,
            "baseline_name": None,
        })

    return {
        "synthetic": synthetic_items,
        "legacy": legacy_items,
    }


@app.post("/api/analyze")
def analyze_environment(req: AnalyzeRequest):
    """Execute full CloudSentinel graph, findings, path, drift, and remediation analysis."""
    baseline: Optional[Dict[str, Any]] = req.baseline_override

    if req.dataset_source == "upload":
        if req.snapshot is None:
            raise HTTPException(status_code=400, detail="Uploaded snapshot payload is required.")
        snapshot = req.snapshot
    elif req.dataset_source == "legacy":
        snapshot = read_json(LEGACY_DIR / f"{req.environment_id}.json")
    else:
        snap_path = SYNTHETIC_DIR / f"{req.environment_id}.json"
        snapshot = read_json(snap_path)
        if baseline is None:
            base_path = BASELINE_DIR / snap_path.name.replace("synthetic_", "baseline_", 1)
            if base_path.exists():
                baseline = read_json(base_path)

    weights: Dict[str, float] = {}
    if req.use_intelligence:
        try:
            weights = technique_weights()
        except Exception:
            weights = {}

    try:
        graph = build_graph(snapshot)
        stats = graph_statistics(graph)
        detected_findings = findings(snapshot)
        sec_summary = findings_summary(detected_findings)
        detected_paths = paths(
            graph,
            weights=weights,
            cutoff=req.cutoff,
            limit=req.path_limit,
        )
        rem_plan, simulated_graph = remediation(graph, detected_paths, detected_findings)
        rem_paths = paths(
            simulated_graph,
            weights=weights,
            cutoff=req.cutoff,
            limit=req.path_limit,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Security analysis failed: {exc}") from exc

    detected_drift = []
    config_summary = None
    drift_err = None
    if baseline is not None:
        try:
            detected_drift = drift(baseline, snapshot)
            config_summary = drift_summary(detected_drift)
        except Exception as exc:
            drift_err = str(exc)

    serialized_nodes = [
        {
            "id": str(node),
            "label": attrs.get("label", str(node)),
            "type": attrs.get("type", "unknown"),
            "color": attrs.get("color", "#38BDF8"),
            "entry": bool(attrs.get("entry", False)),
        }
        for node, attrs in graph.nodes(data=True)
    ]
    serialized_edges = [
        {
            "source": str(src),
            "target": str(dst),
            "kind": edge.get("kind", ""),
            "label": edge.get("label", edge.get("kind", "")),
            "confidence": edge.get("confidence", 1.0),
            "evidence": edge.get("evidence", ""),
        }
        for src, dst, edge in graph.edges(data=True)
    ]

    threat_intel = None
    if req.use_intelligence:
        # Keep graph analysis and local enrichment available even when an external
        # intelligence source (for example MITRE STIX, CISA or FIRST EPSS) is offline.
        live_cloud = snapshot.get("mode") == "live" and snapshot.get("synthetic") is False
        events = [] if live_cloud else synthetic_cloudtrail(detected_paths)
        threat_intel = {
            "actor_matches": [],
            "detection_guidance": detection_guidance(detected_paths),
            "finding_enrichment": finding_enrichment(detected_findings),
            "finding_detection_guidance": finding_detection_guidance(
                detected_findings, str(snapshot.get("provider", "azure" if live_cloud else "aws")).lower()
            ),
            "synthetic_events": events,
            "synthetic_alerts": detect_synthetic_events(events),
            "attack_heatmap": attack_heatmap(detected_paths),
            "sigma_rules": sigma_rules(detected_paths),
            "resource_cves": {},
            "enrichment_warnings": [],
            "telemetry_status": (
                "No Azure activity-log or Defender alert connector is configured; no live security events are being displayed."
                if live_cloud else
                "Synthetic CloudTrail-like replay is demonstration data, not observed telemetry."
            ),
            "disclaimer": (
                "ATT&CK overlap is behavioral context, not attribution. Azure resource inventory is live; Azure activity logs and Defender alerts are not connected."
                if live_cloud else
                "Actor scores indicate ATT&CK technique overlap only, not attribution. Generated CloudTrail-like events are synthetic test data, not observed telemetry."
            )
        }
        try:
            threat_intel["actor_matches"] = actor_matches(detected_paths)
        except Exception as exc:
            threat_intel["enrichment_warnings"].append(f"MITRE ATT&CK actor profiles unavailable: {exc}")
        try:
            threat_intel["resource_cves"] = resource_cve_context(snapshot)
        except Exception as exc:
            threat_intel["enrichment_warnings"].append(f"CVE enrichment unavailable: {exc}")

    return {
        "environment_id": snapshot.get("environment_id", req.environment_id),
        "scenario_name": snapshot.get("scenario_name", "Unspecified"),
        "account_id": snapshot.get("account_id", "Not specified"),
        "synthetic": bool(snapshot.get("synthetic", False)),
        "limitations": snapshot.get("limitations", []),
        "snapshot": snapshot,
        "graph": {
            "nodes": serialized_nodes,
            "edges": serialized_edges,
        },
        "graph_statistics": stats,
        "findings": detected_findings,
        "findings_summary": sec_summary,
        "paths": detected_paths,
        "drift": detected_drift,
        "drift_summary": config_summary,
        "drift_error": drift_err,
        "baseline_status": (
            "comparison_available" if baseline is not None and drift_err is None
            else "comparison_failed" if baseline is not None
            else "baseline_not_available"
        ),
        "remediation": rem_plan,
        "remaining_paths_count": len(rem_paths),
        "weights": weights,
        "threat_intel": threat_intel,
    }


@app.post("/api/threat-intel")
def enrich_threat_intel(req: ThreatIntelRequest):
    """Generate actor similarity, detection guidance, synthetic events and heatmap for paths."""
    live_cloud = bool(req.snapshot and req.snapshot.get("mode") == "live" and req.snapshot.get("synthetic") is False)
    events = [] if live_cloud else synthetic_cloudtrail(req.paths)
    result = {
        "actor_matches": actor_matches(req.paths),
        "detection_guidance": detection_guidance(req.paths),
        "finding_enrichment": finding_enrichment(req.findings),
        "finding_detection_guidance": finding_detection_guidance(
            req.findings, str((req.snapshot or {}).get("provider", "unknown")).lower()
        ),
        "synthetic_events": events,
        "synthetic_alerts": detect_synthetic_events(events),
        "attack_heatmap": attack_heatmap(req.paths),
        "sigma_rules": sigma_rules(req.paths),
        "telemetry_status": (
            "No Azure activity-log or Defender alert connector is configured; no live security events are being displayed."
            if live_cloud else "Synthetic CloudTrail-like replay is demonstration data, not observed telemetry."
        ),
        "disclaimer": "ATT&CK overlap is not attribution. Synthetic events are not observed logs."
    }
    if req.snapshot:
        result["resource_cves"] = resource_cve_context(req.snapshot)
    return result


@app.post("/api/attack-navigator")
def export_attack_navigator(req: ThreatIntelRequest):
    """Export an ATT&CK Navigator-compatible layer from enumerated paths."""
    return navigator_layer(req.paths)


@app.post("/api/cve")
def fetch_cve_intel(req: CveRequest):
    """Enrich verified CVEs with CISA KEV and EPSS context."""
    if not req.cves:
        return {"results": []}
    try:
        return {"results": cve_context(req.cves)}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc




class IOCRequest(BaseModel):
    indicators: List[str] = Field(default_factory=list)
    snapshot: Optional[Dict[str, Any]] = None


def _external_json(url: str, timeout: int = 12):
    """Fetch JSON from a public intelligence API with a bounded timeout."""
    from urllib.request import Request, urlopen
    request = Request(url, headers={"User-Agent": "CloudSentinel/2.1 security-research"})
    with urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


@app.get("/api/intel/overview")
def intelligence_overview():
    """Return capability inventory and explicit provenance labels."""
    return {
        "modules": [
            {"id": "overview", "name": "Threat Overview", "status": "available"},
            {"id": "feeds", "name": "Threat Feeds", "status": "external"},
            {"id": "actors", "name": "Threat Actors & Campaigns", "status": "available"},
            {"id": "vulnerabilities", "name": "Vulnerability Intelligence", "status": "external"},
            {"id": "correlation", "name": "Threat Correlation", "status": "available"},
            {"id": "attack", "name": "MITRE ATT&CK Coverage", "status": "available"},
            {"id": "detection", "name": "Detection Engineering", "status": "available"},
            {"id": "incidents", "name": "Incident Investigation", "status": "simulation"}
        ],
        "sources": [
            {"name": "CISA KEV", "kind": "External catalogue", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
            {"name": "FIRST EPSS", "kind": "External probability API", "url": "https://www.first.org/epss/"},
            {"name": "MITRE ATT&CK", "kind": "Technique knowledge base", "url": "https://attack.mitre.org/"}
        ],
        "data_policy": "Azure and AWS resource inventory can be collected live. Azure Activity Logs and Defender alerts are not connected in this build. Synthetic CloudTrail-like replay is labelled demo data and is suppressed for live Azure scans."
    }


@app.get("/api/intel/kev")
def intelligence_kev(limit: int = 30):
    """Fetch the current CISA Known Exploited Vulnerabilities catalogue."""
    try:
        payload = _external_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        vulnerabilities = payload.get("vulnerabilities", [])
        return {"source": "CISA KEV", "retrieved_from": "CISA public JSON catalogue",
                "catalog_version": payload.get("catalogVersion"),
                "date_released": payload.get("dateReleased"),
                "total": len(vulnerabilities), "results": vulnerabilities[:max(1, min(limit, 100))]}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"CISA KEV feed unavailable: {exc}") from exc


@app.get("/api/intel/epss/{cve_id}")
def intelligence_epss(cve_id: str):
    """Fetch the latest FIRST EPSS score for a CVE identifier."""
    cve_id = cve_id.upper().strip()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise HTTPException(status_code=400, detail="Enter a valid CVE identifier, e.g. CVE-2024-1234.")
    try:
        payload = _external_json("https://api.first.org/data/v1/epss?cve=" + cve_id)
        return {"source": "FIRST EPSS", "cve": cve_id, "results": payload.get("data", [])}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"FIRST EPSS service unavailable: {exc}") from exc


@app.post("/api/intel/ioc-match")
def intelligence_ioc_match(req: IOCRequest):
    """Match analyst-supplied IOC strings against a supplied cloud snapshot."""
    if not req.snapshot:
        raise HTTPException(status_code=400, detail="A cloud snapshot is required for IOC correlation.")
    indicators = [x.strip().lower() for x in req.indicators if x.strip()]
    if not indicators:
        raise HTTPException(status_code=400, detail="Provide at least one IOC.")
    snapshot_text = json.dumps(req.snapshot, sort_keys=True).lower()
    matches = [{"indicator": item, "matched": item in snapshot_text,
                "match_type": "literal snapshot string match",
                "confidence": "analyst-supplied indicator; contextual validation required"}
               for item in indicators[:500]]
    return {"source": "Analyst-supplied IOC list", "matches": matches,
            "matched_count": sum(1 for item in matches if item["matched"]),
            "note": "Literal matching only; this does not query a commercial reputation feed or prove maliciousness."}




@app.post("/api/azure/collect")
def collect_live_azure(req: AzureCollectRequest):
    """Collect a read-only Azure subscription inventory using the local Azure CLI login."""
    try:
        snapshot = collect_azure_snapshot(subscription_id=req.subscription_id)
        return {
            "snapshot": snapshot,
            "subscription_id": snapshot.get("subscription_id"),
            "resource_count": len(snapshot.get("resources", [])),
            "collection_status": snapshot.get("metadata", {}).get("collection_status", "unknown"),
            "errors": snapshot.get("errors", []),
        }
    except Exception as exc:
        message = str(exc)
        if any(term in message.lower() for term in (
            "az login", "credentialunavailable", "authentication", "no enabled azure subscription"
        )):
            raise HTTPException(
                status_code=401,
                detail="Azure authentication failed. In the same Windows account, run 'az login' and select your Azure for Students subscription with 'az account set --subscription <subscription-id>'."
            ) from exc
        raise HTTPException(status_code=502, detail=f"Azure collection failed: {message}") from exc


@app.post("/api/aws/collect")
def collect_live_aws(req: AWSCollectRequest):
    """Collect a read-only AWS inventory using local Boto3 credentials."""
    region_pattern = re.compile(r"^[a-z]{2}(?:-gov)?-[a-z]+-\d+$")
    regions = list(dict.fromkeys(req.regions or [req.region]))
    if not regions or any(not region_pattern.fullmatch(region) for region in regions):
        raise HTTPException(status_code=400, detail="Provide valid AWS region names.")
    try:
        snapshot = collect_aws_snapshot(
            profile=req.profile or None,
            region=req.region,
            regions=regions,
            source="aws_read_only_inventory"
        )
        if not snapshot.get("account_id"):
            raise HTTPException(status_code=502, detail="AWS identity could not be verified.")
        return {
            "snapshot": snapshot,
            "account_id": snapshot.get("account_id"),
            "region_count": len(regions),
            "resource_count": len(snapshot.get("resources", [])),
            "collection_status": snapshot.get("metadata", {}).get("collection_status", "unknown"),
            "errors": snapshot.get("errors", [])
        }
    except HTTPException:
        raise
    except Exception as exc:
        message = str(exc)
        if "Unable to locate credentials" in message or "NoCredentialsError" in message:
            raise HTTPException(status_code=401, detail="AWS credentials not found. Configure a local AWS CLI profile or default credentials; do not paste access keys into CloudSentinel.") from exc
        raise HTTPException(status_code=502, detail=f"AWS collection failed: {message}") from exc


@app.get("/api/manifest")
def get_manifest():
    """Return dataset_manifest.json."""
    return read_json(MANIFEST_FILE)


@app.get("/api/evaluate_all")
def evaluate_all_synthetic():
    """Run batch evaluation across all 160 synthetic environments."""
    benchmark_files = sorted(SYNTHETIC_DIR.glob("synthetic_*.json"))
    rows = []
    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_required = 0
    total_matched = 0

    for file_path in benchmark_files:
        data = json.loads(file_path.read_text(encoding="utf-8"))
        g = build_graph(data)
        pred_paths = paths(g, cutoff=5, limit=5000)
        det_findings = findings(data)

        expected_rules = set(data.get("expected_required_findings") or [])
        actual_rules = {f["rule"] for f in det_findings}
        matched_rules = expected_rules & actual_rules
        total_required += len(expected_rules)
        total_matched += len(matched_rules)

        labels = data.get("expected_paths")
        prec_str = "N/A"
        rec_str = "N/A"
        f1_str = "N/A"
        exact = False

        if labels is not None:
            expected = {tuple(p) for p in labels}
            predicted = {tuple(p["nodes"]) for p in pred_paths}
            tp = len(expected & predicted)
            fp = len(predicted - expected)
            fn = len(expected - predicted)
            total_tp += tp
            total_fp += fp
            total_fn += fn

            prec_str = f"{(tp / (tp + fp)) * 100:.2f}%" if (tp + fp) else "N/A"
            rec_str = f"{(tp / (tp + fn)) * 100:.2f}%" if (tp + fn) else "N/A"
            f1_str = f"{(2 * tp / (2 * tp + fp + fn)) * 100:.2f}%" if (2 * tp + fp + fn) else "N/A"
            exact = expected == predicted

        rows.append({
            "Environment": file_path.name,
            "Scenario": data.get("scenario_name", ""),
            "Findings": len(det_findings),
            "Rules Matched": f"{len(matched_rules)} / {len(expected_rules)}",
            "Precision": prec_str,
            "Recall": rec_str,
            "F1 Score": f1_str,
            "Exact Match": "Yes" if exact else "No",
        })

    agg_prec = f"{(total_tp / (total_tp + total_fp)) * 100:.2f}%" if (total_tp + total_fp) else "N/A"
    agg_rec = f"{(total_tp / (total_tp + total_fn)) * 100:.2f}%" if (total_tp + total_fn) else "N/A"
    agg_f1 = (
        f"{(2 * total_tp / (2 * total_tp + total_fp + total_fn)) * 100:.2f}%"
        if (2 * total_tp + total_fp + total_fn)
        else "N/A"
    )
    agg_cov = f"{(total_matched / total_required) * 100:.2f}%" if total_required else "N/A"

    return {
        "aggregates": {
            "precision": agg_prec,
            "recall": agg_rec,
            "f1_score": agg_f1,
            "coverage": agg_cov,
        },
        "rows": rows,
    }