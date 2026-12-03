import argparse,json
from pathlib import Path
from cloudsentinel.engine import build_graph,findings,paths,remediation,drift
from cloudsentinel.intel import technique_weights,cve_context

def analyze(s,weights=None):
    g=build_graph(s); p=paths(g,weights); plan,sim=remediation(g,p)
    return dict(findings=findings(s),paths=p,remediation=plan,remaining_paths=len(paths(sim,weights)),limitations=s.get('limitations',[]))
if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--snapshot',default='data/case_00.json'); parser.add_argument('--profile'); parser.add_argument('--region',default='ap-south-1'); parser.add_argument('--output'); parser.add_argument('--baseline'); parser.add_argument('--intel',action='store_true'); args=parser.parse_args()
    if args.profile:
        from cloudsentinel.collector import collect
        s=collect(args.profile,args.region)
        if args.output:Path(args.output).write_text(json.dumps(s,indent=2,default=str))
    else:s=json.loads(Path(args.snapshot).read_text())
    result=analyze(s,technique_weights() if args.intel else None)
    if args.intel:result['cve_context']=cve_context([c for n in s['resources'] for c in n.get('verified_cves',[])])
    if args.baseline:result['drift']=drift(json.loads(Path(args.baseline).read_text()),s)
    print(json.dumps(result,indent=2))
