import json
from pathlib import Path
from evaluate import evaluate,evaluate_benchmark,evaluate_real
from cloudsentinel.engine import decision,drift,build_graph

def test_dataset():
    r=evaluate(); assert r['fp']==r['fn']==0; assert r['paths_removed']==r['total_paths']
def test_benchmark_160():
    r=evaluate_benchmark(); assert r['cases']==160
    assert r['fp']==r['fn']==0 and r['findings_missed']==0 and not r['mismatched']
    assert r['paths_removed']==r['total_paths']
def test_every_benchmark_file_loads():
    files=sorted(Path('data/benchmark/synthetic').glob('synthetic_*.json')); assert len(files)==160
    assert len(list(Path('data/benchmark/baselines').glob('baseline_*.json')))==160
    for f in files: build_graph(json.loads(f.read_text()))
def test_deny():
    s=dict(actions=['s3:*'],resources=['*']); assert decision([dict(s,effect='Allow'),dict(s,effect='Deny')],'s3:GetObject','bucket/key')=='denied'
def test_condition():
    assert decision([dict(actions=['*'],resources=['*'],effect='Allow',condition=True)],'s3:GetObject','x')=='unknown'
def test_drift_empty_baseline_vs_baseline_file():
    s=json.loads(Path('data/benchmark/synthetic/synthetic_017.json').read_text())
    b=json.loads(Path('data/benchmark/baselines/baseline_017.json').read_text())
    assert len(drift(b,s))>=1   # iam_configuration_drift scenario must show drift

def test_finding_attack_mapping():
    import json
    from pathlib import Path
    from cloudsentinel.engine import findings,RULES,RULE_TECH
    assert set(RULE_TECH)==set(RULES)          # every rule has a mapping entry
    s=json.loads(Path('data/benchmark/synthetic/synthetic_001.json').read_text())   # missing MFA
    f=[x for x in findings(s) if x['rule']=='IAM_MFA'][0]
    assert 'T1078.004' in f['techniques']


def test_real_iam_vulnerable_cases():
    r=evaluate_real()
    assert r['scenarios']==31                      # all published scenarios imported
    assert r['modeled_paths_found']==r['modeled_paths_expected']==1
    assert r['false_positive_paths']==0
    assert len(r['not_modeled'])==30               # documented gaps, tracked honestly

def test_explicit_deny_still_blocks_trust():
    from cloudsentinel.engine import build_graph
    snap={'resources':[
        {'id':'arn:aws:iam::1:user/u','type':'user','entry':True,
         'statements':[{'effect':'Deny','actions':['sts:AssumeRole'],'resources':['*']}]},
        {'id':'arn:aws:iam::1:role/r','type':'role','trust':['arn:aws:iam::1:user/u'],'statements':[]}]}
    assert build_graph(snap).number_of_edges()==0

def test_trust_by_arn_is_enough_in_same_account():
    from cloudsentinel.engine import build_graph
    snap={'resources':[
        {'id':'arn:aws:iam::1:user/u','type':'user','entry':True,'statements':[]},
        {'id':'arn:aws:iam::1:role/r','type':'role','trust':['arn:aws:iam::1:user/u'],'statements':[]}]}
    assert build_graph(snap).number_of_edges()==1



def test_sensitive_iam_policy_mutation_is_detected():
    from cloudsentinel.engine import findings
    snapshot = {"resources": [{
        "id": "arn:aws:iam::123456789012:user/operator",
        "type": "user", "mfa": True, "statements": [{
            "effect": "Allow",
            "actions": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
            "resources": ["*"]
        }]
    }]}
    rules = {finding["rule"] for finding in findings(snapshot)}
    assert "IAM_PRIVILEGE_ESCALATION" in rules


def test_passrole_with_wildcard_resource_is_detected():
    from cloudsentinel.engine import findings
    snapshot = {"resources": [{
        "id": "arn:aws:iam::123456789012:role/deployer",
        "type": "role", "trust": [], "statements": [{
            "effect": "Allow", "actions": ["iam:PassRole"], "resources": ["*"]
        }]
    }]}
    assert any(f["rule"] == "IAM_PRIVILEGE_ESCALATION" for f in findings(snapshot))


def test_external_role_trust_is_reported():
    from cloudsentinel.engine import findings
    snapshot = {"resources": [{
        "id": "arn:aws:iam::123456789012:role/vendor-access",
        "type": "role",
        "trust": ["arn:aws:iam::999999999999:root"],
        "statements": []
    }]}
    assert any(f["rule"] == "IAM_CROSS_ACCOUNT_TRUST" for f in findings(snapshot))


def test_wildcard_role_trust_is_reported():
    from cloudsentinel.engine import findings
    snapshot = {"resources": [{
        "id": "arn:aws:iam::123456789012:role/public-trust",
        "type": "role", "trust": ["*"], "statements": []
    }]}
    assert any(f["rule"] == "IAM_CROSS_ACCOUNT_TRUST" for f in findings(snapshot))


def test_synthetic_environment_api_lists_benchmark_and_original_samples():
    from fastapi.testclient import TestClient
    from app import app
    client = TestClient(app)
    response = client.get("/api/environments")
    assert response.status_code == 200
    payload = response.json()
    assert len(payload["synthetic"]) == 160
    assert len(payload["legacy"]) == 24


def test_synthetic_environment_uses_same_analysis_engine():
    from fastapi.testclient import TestClient
    from app import app
    client = TestClient(app)
    response = client.post("/api/analyze", json={
        "dataset_source": "synthetic",
        "environment_id": "synthetic_001",
        "cutoff": 5,
        "path_limit": 1000,
        "use_intelligence": False
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["synthetic"] is True
    assert payload["snapshot"]["environment_id"] == "synthetic-001"
    assert isinstance(payload["findings"], list)


def test_iam_vulnerable_published_scenarios_have_specific_detection_coverage():
    from pathlib import Path
    from cloudsentinel.engine import findings, build_graph, paths
    specific = {
        "IAM_POLICY_VERSION_MANIPULATION", "IAM_POLICY_ATTACHMENT",
        "IAM_TRUST_POLICY_MODIFICATION", "IAM_CREDENTIAL_PERSISTENCE",
        "IAM_PASSROLE_SERVICE_EXECUTION", "IAM_REMOTE_COMMAND_EXECUTION",
        "IAM_CLOUDFORMATION_EXECUTION", "IAM_GROUP_MEMBERSHIP_CHANGE",
        "IAM_MANAGED_WORKLOAD_ACCESS"
    }
    cases = sorted(Path("data/benchmark/iam_vulnerable").glob("privesc*.json"))
    assert len(cases) == 31
    detected = []
    for case in cases:
        snapshot = json.loads(case.read_text())
        matched = {item["rule"] for item in findings(snapshot)} & specific
        if matched or paths(build_graph(snapshot)):
            detected.append(case.name)
    assert len(detected) == 31, f"Specific IAM detection missed: {sorted(set(p.name for p in cases)-set(detected))}"



def test_remediation_includes_finding_actions_without_attack_paths():
    from cloudsentinel.engine import remediation
    import networkx as nx

    graph = nx.DiGraph()
    finding = {
        "resource": "/subscriptions/sub/providers/test/resource",
        "resource_type": "azure_role_assignment",
        "rule": "AZURE_RBAC_OWNER_SCOPE",
        "severity": "critical",
        "category": "Azure Identity and Access",
        "description": "Subscription-scoped Owner assignment",
        "evidence": "role=Owner; scope=/subscriptions/sub",
        "recommendation": "Replace broad Owner access with least privilege.",
        "techniques": ["T1078.004", "T1098"],
    }
    plan, simulated = remediation(graph, [], [finding])
    assert len(plan) == 1
    assert plan[0]["kind"] == "finding_remediation"
    assert plan[0]["severity"] == "critical"
    assert plan[0]["recommendation"].startswith("Replace broad Owner")
