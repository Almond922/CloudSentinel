import json,time
from pathlib import Path
from cloudsentinel.engine import build_graph,findings,paths,remediation,drift

ROOT=Path(__file__).parent/'data'

def _score(files,check_findings=False):
    tp=fp=fn=0; start=time.perf_counter(); removed=total=0
    ftp=ffn=0; mismatched=[]
    for f in files:
        s=json.loads(f.read_text()); g=build_graph(s); p=paths(g)
        actual={tuple(x['nodes']) for x in p}; expected={tuple(x) for x in s['expected_paths']}
        tp+=len(actual&expected); fp+=len(actual-expected); fn+=len(expected-actual)
        if actual!=expected: mismatched.append(f.name)
        _,sim=remediation(g,p); total+=len(p); removed+=len(p)-len(paths(sim))
        if check_findings:
            found={x['rule'] for x in findings(s)}; need=set(s.get('expected_required_findings',[]))
            ftp+=len(found&need); ffn+=len(need-found)
    precision=tp/max(1,tp+fp); recall=tp/max(1,tp+fn)
    out=dict(cases=len(files),tp=tp,fp=fp,fn=fn,precision=precision,recall=recall,
             f1=2*precision*recall/max(1e-12,precision+recall),paths_removed=removed,
             total_paths=total,seconds=time.perf_counter()-start,mismatched=mismatched)
    if check_findings: out.update(findings_found=ftp,findings_missed=ffn)
    return out

def evaluate():
    """Legacy 24 hand-written cases (data/case_*.json)."""
    return _score(sorted(ROOT.glob('case_*.json')))

def evaluate_benchmark():
    """Full synthetic benchmark (data/benchmark/synthetic/*.json) - 160 environments."""
    return _score(sorted((ROOT/'benchmark'/'synthetic').glob('synthetic_*.json')),check_findings=True)

def evaluate_real():
    """Real published configs (data/benchmark/iam_vulnerable) - BishopFox IAM Vulnerable.

    Ground truth is the lab's documentation, not CloudSentinel output. Only the
    sts:AssumeRole scenario can be represented by the graph model; the other
    scenarios change IAM state (attach/put/create policy etc.), which is not
    modeled, so they are reported as coverage gaps, not as errors.
    """
    files=sorted((ROOT/'benchmark'/'iam_vulnerable').glob('privesc*.json'))
    out=dict(scenarios=len(files),modeled=0,modeled_paths_expected=0,modeled_paths_found=0,
             false_positive_paths=0,scenarios_with_generic_iam_findings=0,
             scenarios_with_detection_coverage=0, specific_findings=0, not_modeled=[])
    for f in files:
        s=json.loads(f.read_text()); g=build_graph(s); p=paths(g)
        actual={tuple(x['nodes']) for x in p}; expected={tuple(x) for x in s['expected_paths']}
        out['false_positive_paths']+=len(actual-expected)
        if s['modeled_by_cloudsentinel']:
            out['modeled']+=1; out['modeled_paths_expected']+=len(expected); out['modeled_paths_found']+=len(actual&expected)
        else:
            out['not_modeled'].append(s['documented_technique'])
        scenario_findings=findings(s)
        if any(x['rule'] not in ('ANALYSIS_LIMIT','IAM_CONDITIONAL') for x in scenario_findings):
            out['scenarios_with_generic_iam_findings']+=1
        specific=[x for x in scenario_findings if x['rule'] in {
            'IAM_POLICY_VERSION_MANIPULATION','IAM_POLICY_ATTACHMENT',
            'IAM_TRUST_POLICY_MODIFICATION','IAM_CREDENTIAL_PERSISTENCE',
            'IAM_PASSROLE_SERVICE_EXECUTION','IAM_REMOTE_COMMAND_EXECUTION',
            'IAM_CLOUDFORMATION_EXECUTION','IAM_GROUP_MEMBERSHIP_CHANGE',
            'IAM_MANAGED_WORKLOAD_ACCESS'
        }]
        if specific or p: out['scenarios_with_detection_coverage']+=1
        out['specific_findings']+=len(specific)
    out['attack_path_coverage']=f"{out['modeled_paths_found']}/{out['scenarios']} documented techniques"
    out['detection_coverage']=f"{out['scenarios_with_detection_coverage']}/{out['scenarios']} scenarios with a specific finding or modeled attack path"
    return out

if __name__=='__main__':
    print(json.dumps(dict(legacy_cases=evaluate(),benchmark=evaluate_benchmark(),real_iam_vulnerable=evaluate_real()),indent=2))
