"""Group E: oracle-aligned, plan-only policy evaluation. Standard library only.
Place in 06_Python_Scripts. No Docker, Terraform, AWS, or API calls.
The original verifier supplies narrow policy logic; reference-only cases remain
UNKNOWN because the old reference proof additionally required source inspection.
"""
import csv
import hashlib
import importlib.util
import json
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AN = ROOT / '08_Data_Analysis'
MAN = AN / 'combined_analysis_20261128_182617_446743' / 'combined_manifest.csv'
GT = AN / 'Ground_Truth_Verification_v2.csv'
ORIG = ROOT / '05_Terraform_Plans' / 'plans_20261126_074740_096611'
VERIFIER = Path(__file__).with_name('04_Verify_Ground_Truth_v2.py')
OUT = ROOT / '15_Deterministic_Results' / 'group_e_v1'
VARIANTS = {'variable','local','local_chain','cross_file_variable','conditional'}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def readcsv(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def local(path):
    p = (ROOT / path).resolve()
    require(p.is_relative_to(ROOT) and p.is_file(), f'Invalid plan path: {p}')
    return p

def load_verifier():
    spec = importlib.util.spec_from_file_location('previous_verifier', VERIFIER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def predict(verifier, policy, plan):
    require(plan.get('errored') is not True and plan.get('complete') is not False, 'Invalid plan')
    root = plan['planned_values']['root_module']
    require(not root.get('child_modules'), 'Child modules not supported')
    resources, changes = root['resources'], plan['resource_changes']
    require(all(r.get('mode') == 'managed' for r in resources), 'Unexpected resource mode')
    require(all(r.get('mode') == 'managed' and r['change'].get('actions') == ['create'] for r in changes), 'Unexpected change mode/actions')
    require(len({r['address'] for r in resources}) == len(resources) and len({r['address'] for r in changes}) == len(changes), 'Duplicate addresses')
    require({r['address'] for r in resources} == {r['address'] for r in changes}, 'Resource mismatch')
    verdict, _ = verifier.evaluate(policy, resources, changes)
    # Do not export raw evidence values: the previous verifier may include them.
    return {'COMPLIANT':'PASS','VIOLATION':'FAIL','INCONCLUSIVE':'UNKNOWN'}[verdict]

def main():
    verifier = load_verifier()
    gt, manifest = readcsv(GT), readcsv(MAN)
    cases = {r['case']:r for r in gt}
    require(len(gt)==len(cases)==30 and len(manifest)==150, 'Unexpected dataset size')
    require({(r['case'],r['variant']) for r in manifest} == {(c,v) for c in cases for v in VARIANTS}, 'Incomplete/duplicate variants')
    require(all(r['status'] in ('VALIDATED_PROPERTY','VALIDATED_REFERENCE') for r in manifest), 'Unvalidated transformation')
    policies = set(verifier.SPECS) | {'NET-NO-FLOW-LOGS'}
    require({r['case_pair'] for r in gt}==policies, 'Unexpected policy catalogue')
    items = [(c,'original',local(ORIG/c/'plan.json'),r['case_pair']) for c,r in cases.items()]
    items += [(r['case'],r['variant'],local(r['plan_json']),cases[r['case']]['case_pair']) for r in manifest]
    items.sort(key=lambda x:(x[0],x[1]))
    hashes = {f'{c}/{v}':sha(p) for c,v,p,_ in items}
    rows=[]
    # Prediction receives only policy identifier and plan content, never expected verdict.
    for case,variant,path,policy in items:
        start=time.perf_counter_ns()
        plan=json.loads(path.read_text(encoding='utf-8-sig'))
        prediction=predict(verifier,policy,plan)
        elapsed=(time.perf_counter_ns()-start)/1e6
        rows.append(dict(case=case,variant=variant,policy=policy,prediction=prediction,
                         elapsed_ms=round(elapsed,6),plan=path.relative_to(ROOT).as_posix(),
                         plan_sha256=hashes[f'{case}/{variant}']))
    # Join labels only after predictions are complete.
    for row in rows:
        g=cases[row['case']]
        require(g['status'] in ('VERIFIED_PROPERTY','VERIFIED_REFERENCE'), 'Unverified original')
        row['expected']={'COMPLIANT':'PASS','VIOLATION':'FAIL'}[g['expected']]
        row['ground_truth_status']=g['status']
        row['outcome']='UNKNOWN' if row['prediction']=='UNKNOWN' else 'CORRECT' if row['prediction']==row['expected'] else 'INCORRECT'
    require(hashes=={f'{c}/{v}':sha(p) for c,v,p,_ in items}, 'Plan changed during evaluation')
    provenance=dict(script_sha256=sha(Path(__file__)),verifier_sha256=sha(VERIFIER),manifest_sha256=sha(MAN),ground_truth_sha256=sha(GT),plans=hashes,
                    scope='Oracle-aligned property evaluator; reference-only proofs excluded from prediction; not independent ground truth; timings include JSON parsing and evaluation.')
    require(not OUT.exists(), f'Output exists: {OUT}; preserve or rename before rerunning')
    OUT.mkdir(parents=True)
    with (OUT/'predictions.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    (OUT/'provenance.json').write_text(json.dumps(provenance,indent=2),encoding='utf-8')
    print('Plans evaluated:',len(rows))
    print('Verdicts:',dict(Counter(r['prediction'] for r in rows)))
    print('Outcomes:',dict(Counter(r['outcome'] for r in rows)))
    print('Unknown by policy:',dict(Counter(r['policy'] for r in rows if r['prediction']=='UNKNOWN')))
    print('Plan integrity: unchanged')
    print('Results:',OUT)
    print('Oracle-aligned baseline; UNKNOWN is not a correct detection. No API calls.')

if __name__=='__main__':
    main()
