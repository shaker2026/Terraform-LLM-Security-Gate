"""Merge original and ECR supplemental evidence in memory; never overwrite inputs."""
import csv, json, hashlib, runpy
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone
ROOT=Path(__file__).resolve().parent.parent
DATA=ROOT/'08_Data_Analysis'
BASE=ROOT/'07_Scanner_Results/baseline_20261125_173844'
EXPS=['experiment_20261126_131054_453571','experiment_20261128_131421_379400']
RUNS=[ROOT/'07_Scanner_Results'/x for x in ('transformed_20261126_190645_806360','ecr_supplement_20261128_182107_936915')]
SCANNERS=('checkov','trivy','kics')
TARGET='CMP-MUTABLE-IMAGE-TAGS-VULN'
KINDS={'variable','local','local_chain','cross_file_variable','conditional'}
VALID={'VALIDATED_PROPERTY','VALIDATED_REFERENCE'}
def rows(p):
    with p.open(encoding='utf-8-sig',newline='') as f: return list(csv.DictReader(f))
def load(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def require(ok,msg):
    if not ok: raise SystemExit(msg)
def write(p,rr,fields=None):
    with p.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields or list(rr[0])); w.writeheader(); w.writerows(rr)
def main():
    helper=runpy.run_path(str(Path(__file__).with_name('02_Baseline_Analysis.py')))
    batch=runpy.run_path(str(Path(__file__).with_name('06_Batch_Scan.py')))
    extract,canon,valid=helper['extract'],helper['canonical_id'],batch['valid_report']
    ids=load(BASE/'image_ids.json'); manifests=[]; scans=[]; sources=[]
    for index,(exp,run) in enumerate(zip(EXPS,RUNS)):
        mp=DATA/exp/'transformation_summary.csv'; prov=load(run/'provenance.json'); mm=rows(mp); tt=rows(run/'execution_summary.csv')
        require(prov['experiment']==exp and prov['manifest_sha256']==sha(mp) and prov['image_ids']==ids,'Provenance mismatch: '+exp)
        require(len(mm)==(150 if index==0 else 10) and len({(r['case'],r['variant']) for r in mm})==len(mm),'Manifest count/duplicates: '+exp)
        selected=[r for r in mm if r['status'] in VALID and (index==0 or r['case']==TARGET)]
        require(len(selected)==(145 if index==0 else 5),'Unexpected accepted count: '+exp)
        expected={(r['case'],r['variant'],s) for r in selected for s in SCANNERS}
        require(len(tt)==len(expected) and {(r['case'],r['variant'],r['scanner']) for r in tt}==expected,'Scan coverage mismatch: '+exp)
        for r in selected:
            src=(ROOT/r['source_dir']).resolve(); pp=(ROOT/r['plan_json']).resolve()
            require(src.is_relative_to(ROOT/'03_Transformed_Code'/exp) and pp.is_relative_to(ROOT/'05_Terraform_Plans'/exp) and pp.is_file(),'Invalid paths')
            require({p.name:sha(p) for p in src.iterdir() if p.is_file()}==prov['source_sha256'][str(src.relative_to(ROOT))],'Source hash mismatch: '+str(src))
        bykey={(r['case'],r['variant']):r for r in selected}
        for r in tt:
            m=bykey[r['case'],r['variant']]
            require(r['scope']==m['scope'] and r['validation_status']==m['status'],'Scan metadata mismatch')
            require((ROOT/r['report']).resolve().is_relative_to(run.resolve()),'Report path mismatch')
        if index==0:
            rejected=[r for r in mm if r['status'] not in VALID]
            require(len(rejected)==5 and {(r['case'],r['variant']) for r in rejected}=={(TARGET,v) for v in KINDS},'Unexpected rejected set')
        else:
            require({r['variant'] for r in selected}==KINDS and all(r['status']=='VALIDATED_PROPERTY' for r in selected),'Unexpected ECR variants')
        manifests.extend(selected); scans.extend(tt); sources.append({'experiment':exp,'manifest_sha256':sha(mp),'scan_run':str(run.relative_to(ROOT)),'execution_sha256':sha(run/'execution_summary.csv')})
    manifest={(r['case'],r['variant']):r for r in manifests}; ti={(r['case'],r['variant'],r['scanner']):r for r in scans}
    require(len(manifest)==len(manifests)==150 and len(ti)==len(scans)==450 and set(ti)=={(c,v,s) for c,v in manifest for s in SCANNERS},'Combined coverage mismatch')
    mapping={r['case_pair']:r for r in rows(DATA/'Security_Rule_Coverage_Preliminary.csv') if r['screening_status']=='candidate_pattern'}
    b=rows(BASE/'execution_summary.csv'); bi={(r['case'],r['scanner']):r for r in b}; require(len(mapping)==15 and len(bi)==len(b)==138,'Unexpected baseline/mapping coverage')
    def findings(r,s):
        require(r['status']=='completed' and r['json_valid'].lower()=='true','Incomplete report: '+str(r))
        obj=load(ROOT/r['report']); require(valid(s,obj),'Invalid report: '+r['report']); return {i for i,_ in extract(obj,s)}
    detail=[]; cache={}
    for (c,v,s),r in sorted(ti.items()):
        pair,label=c.rsplit('-',1); m=manifest[c,v]
        key={'checkov':'checkov_vuln_mapped_hits','trivy':'trivy_vuln_mapped_hits','kics':'kics_vuln_only_ids'}[s]
        mapped={canon(i) for i in mapping[pair][key].split(';') if i.strip()}; require(bool(mapped),'No mapped rules')
        if (c,s) not in cache: cache[c,s]=findings(bi[c,s],s)
        before,after=cache[c,s],findings(r,s)
        for i in sorted(mapped):
            old,new=int(i in before),int(i in after)
            detail.append(dict(case=c,pair=pair,label=label,variant=v,scanner=s,scope=m['scope'],validation=m['status'],rule_id=i,baseline_hit=old,transformed_hit=new,transition=f'{old}->{new}',analysis_group='primary' if m['scope']=='target_property' and pair not in ('STO-PUBLIC-BUCKET','CMP-MUTABLE-IMAGE-TAGS','MON-NO-LOG-ENCRYPTION','NET-NO-FLOW-LOGS') else 'supplementary'))
    # Confirm the original 525 observations reproduce exactly before adding ECR.
    old=rows(DATA/EXPS[0]/'consistency_analysis/rule_transitions.csv')
    key=lambda r:(r['case'],r['variant'],r['scanner'],r['rule_id'])
    orig={key(r):{k:str(v) for k,v in r.items()} for r in detail if r['case']!=TARGET}
    require(len(old)==len(orig)==525 and {key(r):r for r in old}==orig,'Original analysis does not reproduce exactly')
    groups=defaultdict(list)
    for r in detail:
        for g in ('ALL',r['analysis_group']):
            for v in ('ALL',r['variant']):
                for label in ('ALL',r['label']): groups[r['scanner'],g,v,label].append(r)
    summary=[]
    for (s,g,v,l),rr in sorted(groups.items()):
        n=len(rr); hits=sum(x['baseline_hit'] for x in rr); new=sum(x['transformed_hit'] for x in rr); loss=sum(x['transition']=='1->0' for x in rr); gain=sum(x['transition']=='0->1' for x in rr)
        bp=sum(x['label']=='VULN' and x['baseline_hit']==1 for x in rr); bn=sum(x['label']=='SAFE' and x['baseline_hit']==0 for x in rr)
        vl=sum(x['label']=='VULN' and x['transition']=='1->0' for x in rr); sg=sum(x['label']=='SAFE' and x['transition']=='0->1' for x in rr)
        summary.append(dict(scanner=s,group=g,variant=v,label=l,rule_observations=n,baseline_hits=hits,transformed_hits=new,lost=loss,gained=gain,consistency_pct=round(100*(n-loss-gain)/n,2),baseline_positive_vulnerable=bp,baseline_negative_compliant=bn,vulnerable_lost=vl,compliant_new_flags=sg,DLR_pct=round(100*vl/bp,2) if bp else '',NFR_pct=round(100*sg/bn,2) if bn else ''))
    changed=[r for r in detail if r['baseline_hit']!=r['transformed_hit']]; extra=[r for r in detail if r['case']==TARGET]; newchanges=[r for r in extra if r['baseline_hit']!=r['transformed_hit']]
    out=DATA/('combined_analysis_'+datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')); out.mkdir()
    write(out/'combined_manifest.csv',manifests); write(out/'combined_execution_summary.csv',scans); write(out/'rule_transitions.csv',detail); write(out/'changed_rules.csv',changed,list(detail[0])); write(out/'ecr_rule_transitions.csv',extra); write(out/'scanner_metrics.csv',summary)
    (out/'provenance.json').write_text(json.dumps({'inputs':sources,'image_ids':ids,'mapping_sha256':sha(DATA/'Security_Rule_Coverage_Preliminary.csv')},indent=2),encoding='utf-8')
    for r in summary:
        if r['variant']=='ALL' and r['label']=='ALL': print(f"{r['group']} {r['scanner']}: DCR={r['consistency_pct']}%, DLR={r['DLR_pct']}% ({r['vulnerable_lost']}/{r['baseline_positive_vulnerable']}), NFR={r['NFR_pct']}% ({r['compliant_new_flags']}/{r['baseline_negative_compliant']})")
    print('Rule observations:',len(detail),'ECR added:',len(extra),'Total discrepancies:',len(changed),'New ECR discrepancies:',len(newchanges))
    for r in newchanges: print(r)
    print('Output:',out)
if __name__=='__main__': main()
