"""Targeted plan-assisted source normalization; no apply, no new plans."""
import csv, json, re, hashlib, runpy, subprocess
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
ROOT=Path(__file__).resolve().parent.parent
EXP='experiment_20261126_131054_453571'
DATA=ROOT/'08_Data_Analysis'/EXP
BASE=ROOT/'07_Scanner_Results/baseline_20261125_173844'
RUN=ROOT/'07_Scanner_Results/transformed_20261126_190645_806360'

def load(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def rows(p):
    with p.open(encoding='utf-8-sig',newline='') as f: return list(csv.DictReader(f))
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def write(p,rr):
    with p.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rr[0])); w.writeheader(); w.writerows(rr)
def normalize(files,specs,plan,variant):
    resources={r['address']:r['values'] for r in plan['planned_values']['root_module']['resources']}
    changes={r['address']:r['change'] for r in plan['resource_changes']}
    out=dict(files); audit=[]
    if plan.get('errored') or plan.get('complete') is False: raise ValueError('Invalid plan')
    for i,(addr,path,safe,bad) in enumerate(specs):
        v=resources[addr]; mask=changes[addr].get('after_unknown',{}); sensitive=changes[addr].get('after_sensitive',{})
        for k in path:
            if mask is True or sensitive is True: raise ValueError('Unknown/sensitive value')
            v=v[k]
            mask=mask.get(k,False) if isinstance(mask,dict) else mask[k] if isinstance(mask,list) and isinstance(k,int) and k<len(mask) else False
            sensitive=sensitive.get(k,False) if isinstance(sensitive,dict) else sensitive[k] if isinstance(sensitive,list) and isinstance(k,int) and k<len(sensitive) else False
        if mask is True or sensitive is True or not isinstance(v,(str,bool,int,float)): raise ValueError('Nonresolved scalar')
        name=f'research_mr_{i}'; ref=name+('_next' if variant=='local_chain' else '')
        pat=re.compile(r'(?m)^([ \t]*'+re.escape(path[-1])+r'\s*=\s*)local\.'+re.escape(ref)+r'([ \t]*(?:#.*|//.*)?)(?=\r?$)')
        matches=[(f,m) for f,s in out.items() for m in pat.finditer(s)]
        if len(matches)!=1: raise ValueError(f'Expected unique assignment: {ref}')
        f,m=matches[0]; lit=json.dumps(v,ensure_ascii=False)
        out[f]=out[f][:m.start()]+m.group(1)+lit+m.group(2)+out[f][m.end():]
        audit.append(dict(address=addr,property=list(path),resolved_value=v,file=f,expression='local.'+ref))
    # Keep local declarations unchanged: only resource attribute expressions are normalized.
    return out,audit

def main():
    batch=runpy.run_path(str(Path(__file__).with_name('06_Batch_Scan.py')))
    helper=runpy.run_path(str(Path(__file__).with_name('02_Baseline_Analysis.py')))
    gt=runpy.run_path(str(Path(__file__).with_name('04_Verify_Ground_Truth_v2.py')))
    gen=runpy.run_path(str(Path(__file__).with_name('05_Generate_And_Validate.py')))
    manifest=DATA/'transformation_summary.csv'; prov=load(RUN/'provenance.json')
    ids=load(BASE/'image_ids.json'); img=ids['kics']
    if sha(manifest)!=prov['manifest_sha256'] or ids!=prov['image_ids']: raise SystemExit('Provenance mismatch')
    check=subprocess.run(['docker','image','inspect','--format','{{.Id}}',img],capture_output=True)
    if check.returncode or check.stdout.decode().strip()!=img: raise SystemExit('Original KICS image missing')
    mapping={(r['case'],r['variant']):r for r in rows(manifest)}
    changed=rows(DATA/'consistency_analysis/changed_rules.csv'); groups=defaultdict(list)
    for r in changed:
        if r['scanner']!='kics' or r['variant'] not in ('local','local_chain') or r['scope']!='target_property' or r['validation']!='VALIDATED_PROPERTY': raise SystemExit('Unexpected discrepancy')
        groups[r['case'],r['variant']].append(r)
    if len(changed)!=28 or len(groups)!=24 or len({(r['case'],r['variant'],r['rule_id']) for r in changed})!=28: raise SystemExit('Unexpected discrepancy counts')
    stamp=datetime.now(timezone.utc).strftime('mitigation_%Y%m%d_%H%M%S_%f'); out=DATA/stamp; out.mkdir()
    (out/'provenance.json').write_text(json.dumps(dict(image=img,manifest_sha256=sha(manifest),changed_sha256=sha(DATA/'consistency_analysis/changed_rules.csv')),indent=2))
    def job(item):
        (case,variant),rr=item; m=mapping[case,variant]; name=case+'__'+variant; dest=out/name; dest.mkdir(); src=dest/'source'; src.mkdir(); report=dest/'report'; report.mkdir()
        hits=set(); status='error'; reason=''
        try:
            original=(ROOT/m['source_dir']).resolve(); pp=(ROOT/m['plan_json']).resolve()
            if not original.is_relative_to(ROOT/'03_Transformed_Code'/EXP) or not pp.is_relative_to(ROOT/'05_Terraform_Plans'/EXP): raise ValueError('Unexpected path')
            files={p.name:p.read_text(encoding='utf-8-sig') for p in sorted(original.glob('*.tf'))}
            if {p.name:sha(p) for p in original.iterdir() if p.is_file()}!=prov['source_sha256'][str(original.relative_to(ROOT))]: raise ValueError('Source hash mismatch')
            if set(files)!={p.name for p in original.iterdir()}: raise ValueError('Unexpected source layout')
            plan=load(pp); baseline=load(ROOT/'05_Terraform_Plans/plans_20261126_074740_096611'/case/'plan.json')
            if gen['canonical'](gen['signature'](plan))!=gen['canonical'](gen['signature'](baseline)): raise ValueError('Saved plan equivalence mismatch')
            pair,label=case.rsplit('-',1); specs=gt['SPECS'][pair]
            for addr,path,safe,bad in specs:
                v=next(r['values'] for r in plan['planned_values']['root_module']['resources'] if r['address']==addr)
                for k in path: v=v[k]
                expected=safe if label=='SAFE' else bad
                if type(v)!=type(expected) or v!=expected: raise ValueError('Ground truth mismatch')
            normalized,audit=normalize(files,specs,plan,variant)
            for n,s in normalized.items(): (src/n).write_text(s,encoding='utf-8')
            (dest/'normalization.json').write_text(json.dumps(dict(plan_sha256=sha(pp),audit=audit),indent=2),encoding='utf-8')
            cmd=['docker','run','--rm','--mount',f'type=bind,source={src},target=/input,readonly','--mount',f'type=bind,source={report},target=/output',img,*batch['ARGS']['kics']]
            (dest/'command.json').write_text(json.dumps(cmd),encoding='utf-8')
            p=subprocess.run(cmd,capture_output=True,timeout=600); (dest/'stdout.txt').write_bytes(p.stdout); (dest/'stderr.txt').write_bytes(p.stderr)
            obj=load(report/'results.json')
            if p.returncode or not batch['valid_report']('kics',obj): raise ValueError('KICS scan failed')
            hits={i for i,_ in helper['extract'](obj,'kics')}; status='completed'
        except Exception as e: reason=str(e)
        result=[]
        for r in rr:
            new=int(r['rule_id'].upper() in hits) if status=='completed' else ''
            result.append(dict(**r,normalized_hit=new,outcome=('recovered' if r['label']=='VULN' else 'cleared') if status=='completed' and new==int(r['baseline_hit']) else 'unchanged' if status=='completed' else 'error',scan_status=status,error=reason))
        write(dest/'outcomes.csv',result); print(f'{name}: {status}',flush=True); return result
    with ThreadPoolExecutor(max_workers=3) as pool: result=[r for rr in pool.map(job,sorted(groups.items())) for r in rr]
    write(out/'mitigation_results.csv',result)
    print('Outcome counts:',dict(Counter(r['outcome'] for r in result)))
    for label,target in [('VULN','recovered'),('SAFE','cleared')]:
        subset=[r for r in result if r['label']==label]; ok=sum(r['outcome']==target for r in subset); errors=sum(r['outcome']=='error' for r in subset)
        print(f'{label}: {ok}/{len(subset)} {target}; errors={errors}; rate={100*ok/len(subset):.2f}% of attempted observations')
    print('Output:',out)
    if any(r['outcome']=='error' for r in result): raise SystemExit('Review errors before drawing conclusions')
if __name__=='__main__': main()
