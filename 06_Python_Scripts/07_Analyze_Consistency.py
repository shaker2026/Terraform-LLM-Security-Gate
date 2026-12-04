"""Read existing reports only; compare case-level mapped rule presence, not runtime security."""
import csv,json,runpy,hashlib
from pathlib import Path
from collections import defaultdict
ROOT=Path(__file__).resolve().parent.parent
BASE=ROOT/'07_Scanner_Results/baseline_20261125_173844'
RUN=ROOT/'07_Scanner_Results/transformed_20261126_190645_806360'
DATA=ROOT/'08_Data_Analysis'
MAN=DATA/'experiment_20261126_131054_453571/transformation_summary.csv'
OUT=DATA/'experiment_20261126_131054_453571/consistency_analysis'
def rows(p):
    with p.open(encoding='utf-8-sig',newline='') as f: return list(csv.DictReader(f))
def load(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def write(p,rr):
    if not rr: return
    with p.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rr[0]));w.writeheader();w.writerows(rr)
def main():
    helper=runpy.run_path(str(Path(__file__).with_name('02_Baseline_Analysis.py')))
    validator=runpy.run_path(str(Path(__file__).with_name('06_Batch_Scan.py')))
    extract=helper['extract']; canon=helper['canonical_id']; valid=validator['valid_report']
    scanners=('checkov','trivy','kics')
    prov=load(RUN/'provenance.json')
    if prov['manifest_sha256']!=hashlib.sha256(MAN.read_bytes()).hexdigest() or prov['image_ids']!=load(BASE/'image_ids.json'): raise SystemExit('Provenance mismatch')
    mapping={r['case_pair']:r for r in rows(DATA/'Security_Rule_Coverage_Preliminary.csv') if r['screening_status']=='candidate_pattern'}
    manifest={(r['case'],r['variant']):r for r in rows(MAN) if r['status'] in ('VALIDATED_PROPERTY','VALIDATED_REFERENCE')}
    b=rows(BASE/'execution_summary.csv'); t=rows(RUN/'execution_summary.csv')
    bi={(r['case'],r['scanner']):r for r in b}; ti={(r['case'],r['variant'],r['scanner']):r for r in t}
    expected={(c,v,s) for c,v in manifest for s in scanners}
    if len(mapping)!=15 or len(manifest)!=145 or len(t)!=435 or len(ti)!=len(t) or set(ti)!=expected or len(bi)!=len(b): raise SystemExit('Unexpected scan coverage or duplicates')
    def findings(r,s):
        if r['status']!='completed' or r['json_valid'].lower()!='true': raise ValueError('Incomplete scan')
        obj=load(ROOT/r['report'])
        if not valid(s,obj): raise ValueError('Invalid report')
        return {i for i,_ in extract(obj,s)}
    detail=[]; errors=[]; cache={}
    for (c,v,s),r in sorted(ti.items()):
        pair,label=c.rsplit('-',1); m=manifest[c,v]
        key={'checkov':'checkov_vuln_mapped_hits','trivy':'trivy_vuln_mapped_hits','kics':'kics_vuln_only_ids'}[s]
        ids={canon(i) for i in mapping[pair][key].split(';') if i.strip()}
        try:
            if not ids: raise ValueError('No mapped rules')
            if (c,s) not in cache: cache[c,s]=findings(bi[c,s],s)
            before=cache[c,s]; after=findings(r,s)
        except (ValueError,OSError,KeyError,TypeError) as e:
            errors.append(dict(case=c,variant=v,scanner=s,error=str(e)));continue
        for i in sorted(ids):
            old=int(i in before); new=int(i in after)
            detail.append(dict(case=c,pair=pair,label=label,variant=v,scanner=s,scope=m['scope'],validation=m['status'],rule_id=i,baseline_hit=old,transformed_hit=new,transition=f'{old}->{new}',analysis_group='primary' if m['scope']=='target_property' and pair not in ('STO-PUBLIC-BUCKET','CMP-MUTABLE-IMAGE-TAGS','MON-NO-LOG-ENCRYPTION','NET-NO-FLOW-LOGS') else 'supplementary'))
    OUT.mkdir(parents=True,exist_ok=True)
    write(OUT/'rule_transitions.csv',detail);write(OUT/'analysis_errors.csv',errors)
    write(OUT/'changed_rules.csv',[r for r in detail if r['baseline_hit']!=r['transformed_hit']])
    groups=defaultdict(list)
    for r in detail:
        for group in ('ALL',r['analysis_group']):
            for variant in ('ALL',r['variant']): groups[r['scanner'],group,variant,r['label']].append(r)
    summary=[]
    for (s,g,v,l),rr in sorted(groups.items()):
        n=len(rr); hits=sum(x['baseline_hit'] for x in rr); new=sum(x['transformed_hit'] for x in rr); loss=sum(x['transition']=='1->0' for x in rr); gain=sum(x['transition']=='0->1' for x in rr)
        summary.append(dict(scanner=s,group=g,variant=v,label=l,rule_observations=n,baseline_hits=hits,transformed_hits=new,lost=loss,gained=gain,consistency_pct=round(100*(n-loss-gain)/n,2),conditional_loss_pct=round(100*loss/hits,2) if hits else '',new_flag_pct=round(100*gain/(n-hits),2) if n>hits else ''))
    write(OUT/'scanner_metrics.csv',summary)
    for r in summary:
        if r['variant']=='ALL': print(r)
    print('Rule observations:',len(detail),'Changed:',sum(r['baseline_hit']!=r['transformed_hit'] for r in detail),'Report errors:',len(errors));print('Output:',OUT)
    if errors: raise SystemExit('Review analysis_errors.csv before interpreting metrics')
if __name__=='__main__': main()
