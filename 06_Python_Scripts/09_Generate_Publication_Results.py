"""Generate publication tables and figures from existing experiment CSVs. No scans or plans."""
import argparse, csv, json, hashlib, shutil
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

EXP='experiment_20261126_131054_453571'
BASE='baseline_20261125_173844'
SCAN='transformed_20261126_190645_806360'
MIT='mitigation_20261126_203317_450087'
SCANNERS=('checkov','trivy','kics')
VARIANTS=('variable','local','local_chain','cross_file_variable','conditional')
VERSIONS={'checkov':'3.4.11','trivy':'0.76.2','kics':'2.2.1'}

def read(p):
    with p.open(encoding='utf-8-sig',newline='') as f: return list(csv.DictReader(f))
def write(p,rows):
    if not rows: raise ValueError(f'Empty table: {p.name}')
    with p.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
def require(ok,msg):
    if not ok: raise ValueError(msg)
def pct(n,d): return round(100*n/d,2) if d else ''
def key(r): return (r['case'],r['variant'],r['scanner'],r['rule_id'])
def metrics(rows):
    n=len(rows); b=sum(int(r['baseline_hit']) for r in rows); t=sum(int(r['transformed_hit']) for r in rows)
    lost=sum(r['baseline_hit']=='1' and r['transformed_hit']=='0' for r in rows)
    gain=sum(r['baseline_hit']=='0' and r['transformed_hit']=='1' for r in rows)
    return dict(observations=n,baseline_hits=b,transformed_hits=t,lost=lost,new_flags=gain,consistency_pct=pct(n-lost-gain,n),conditional_loss_pct=pct(lost,b),new_flag_pct=pct(gain,n-b))
def make_figures(out,summary,tech,mit):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':9,'pdf.fonttype':42,'axes.spines.top':False,'axes.spines.right':False})
    def save(fig,name):
        fig.tight_layout(); fig.savefig(out/(name+'.pdf'),bbox_inches='tight'); fig.savefig(out/(name+'.png'),dpi=600,bbox_inches='tight'); plt.close(fig)
    colors=['#365f82','#7799ad','#b75c36']
    fig,ax=plt.subplots(figsize=(3.5,2.7)); s=[r for r in summary if r['group']=='primary' and r['label']=='VULN']; vals=[r['consistency_pct'] for r in s]
    bars=ax.bar([r['scanner'].title() for r in s],vals,color=colors,edgecolor='black',linewidth=.4); ax.set_ylim(0,114); ax.set_yticks([0,25,50,75,100]); ax.set_ylabel('Detection consistency (%)'); ax.bar_label(bars,labels=[f'{v:.1f}%' for v in vals],padding=3); save(fig,'Fig1_Primary_Consistency')
    fig,ax=plt.subplots(figsize=(6.2,2.8)); x=list(range(5)); labels=['Variable','Local','Local chain','Cross-file\nvariable','Conditional']; rr=[r for r in tech if r['scanner']=='kics']; d={r['variant']:r for r in rr}; a=ax.bar([i-.18 for i in x],[d[v]['lost'] for v in VARIANTS],.36,label='Lost detections',color=colors[0]); b=ax.bar([i+.18 for i in x],[d[v]['new_flags'] for v in VARIANTS],.36,label='New flags',color=colors[2],hatch='//'); ax.set_xticks(x,labels); ax.set_ylabel('Rule observations'); ax.set_ylim(0,max(1,max(d[v]['lost'] for v in VARIANTS))*1.35); ax.legend(frameon=False,ncol=2,loc='upper center'); ax.bar_label(a,padding=2); ax.bar_label(b,padding=2); save(fig,'Fig2_KICS_Transitions')
    fig,ax=plt.subplots(figsize=(3.5,2.7)); labels=['Missed\ndetections','New flags']; before=[r['attempted'] for r in mit]; after=[r['remaining'] for r in mit]; a=ax.bar([-.18,.82],before,.36,label='Before',color=colors[2]); b=ax.bar([.18,1.18],after,.36,label='After',color=colors[0]); ax.set_xticks([0,1],labels); ax.set_ylabel('Affected rule observations'); ax.set_ylim(0,max(before)*1.3); ax.bar_label(a,padding=2); ax.bar_label(b,padding=2); ax.legend(frameon=False); save(fig,'Fig3_Targeted_Mitigation')

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent); ap.add_argument('--tables-only',action='store_true'); args=ap.parse_args(); root=args.root.resolve(); data=root/'08_Data_Analysis'; exp=data/EXP; analysis=exp/'consistency_analysis'; mitigation=exp/MIT; baseline=root/'07_Scanner_Results'/BASE; scan=root/'07_Scanner_Results'/SCAN
    paths={'manifest':exp/'transformation_summary.csv','ground_truth':data/'Ground_Truth_Verification_v2.csv','baseline':baseline/'execution_summary.csv','transformed':scan/'execution_summary.csv','transitions':analysis/'rule_transitions.csv','changes':analysis/'changed_rules.csv','mitigation':mitigation/'mitigation_results.csv','mapping':data/'Security_Rule_Coverage_Preliminary.csv'}
    r={k:read(p) for k,p in paths.items()}; m=r['manifest']; gt=r['ground_truth']; b=r['baseline']; t=r['transformed']; tr=r['transitions']; ch=r['changes']; mi=r['mitigation']; mapping=[x for x in r['mapping'] if x['screening_status']=='candidate_pattern']
    valid=[x for x in m if x['status'] in ('VALIDATED_PROPERTY','VALIDATED_REFERENCE')]; validkeys={(x['case'],x['variant']) for x in valid}; expected={(c,v,s) for c,v in validkeys for s in SCANNERS}
    require(len(m)==150 and len({(x['case'],x['variant']) for x in m})==150 and len(validkeys)==145 and len(valid)==145,'Unexpected manifest coverage')
    require(len(gt)==30 and len({x['case'] for x in gt})==30 and all(x['status'] in ('VERIFIED_PROPERTY','VERIFIED_REFERENCE') for x in gt),'Ground truth incomplete')
    require(len(b)==138 and len({(x['case'],x['scanner']) for x in b})==138 and len(t)==435 and {(x['case'],x['variant'],x['scanner']) for x in t}==expected,'Scan coverage mismatch')
    require(all(x['status']=='completed' and x['json_valid'].lower()=='true' for x in b+t),'Incomplete scans')
    require(len(mapping)==15,'Rule mapping mismatch')
    require(len(tr)==525 and len({key(x) for x in tr})==525 and all(x['baseline_hit'] in ('0','1') and x['transformed_hit'] in ('0','1') and (x['case'],x['variant'],x['scanner']) in expected and x['analysis_group'] in ('primary','supplementary') for x in tr),'Invalid rule observations')
    require({(x['case'],x['variant'],x['scanner']) for x in tr}==expected,'Missing observations')
    actual={key(x):x for x in tr if x['baseline_hit']!=x['transformed_hit']}
    require(len(ch)==28 and len(actual)==28 and {key(x):x for x in ch}==actual,'Changed-rule mismatch')
    require(len(mi)==28 and len({key(x) for x in mi})==28 and {key(x) for x in mi}==set(actual) and all(x['scan_status']=='completed' and x['normalized_hit'] in ('0','1') and x['baseline_hit']==actual[key(x)]['baseline_hit'] and x['transformed_hit']==actual[key(x)]['transformed_hit'] for x in mi),'Mitigation coverage mismatch')
    ids=json.loads((baseline/'image_ids.json').read_text(encoding='utf-8-sig')); prov=json.loads((scan/'provenance.json').read_text(encoding='utf-8-sig')); mp=json.loads((mitigation/'provenance.json').read_text(encoding='utf-8-sig'))
    sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    require(prov['manifest_sha256']==sha(paths['manifest']) and prov['image_ids']==ids and mp['image']==ids['kics'] and mp['manifest_sha256']==sha(paths['manifest']) and mp['changed_sha256']==sha(paths['changes']),'Provenance mismatch')
    out=exp/datetime.now(timezone.utc).strftime('publication_results_%Y%m%d_%H%M%S_%f'); out.mkdir()
    counts=Counter(x['status'] for x in m); gcounts=Counter(x['status'] for x in gt)
    inventory=[('Baseline configurations',len({x['case'] for x in b})),('Selected original configurations',len(gt)),('Selected pairs',len({x['case_pair'] for x in gt})),('Original property verification',gcounts['VERIFIED_PROPERTY']),('Original reference verification',gcounts['VERIFIED_REFERENCE']),('Attempted transformations',len(m)),('Property-level validated variants',counts['VALIDATED_PROPERTY']),('Reference-level validated variants',counts['VALIDATED_REFERENCE']),('Rejected variants',len(m)-len(valid)),('Vulnerable variants',sum(x['case'].endswith('-VULN') for x in valid)),('Compliant variants',sum(x['case'].endswith('-SAFE') for x in valid)),('Baseline scans',len(b)),('Transformed scans',len(t)),('Mitigation scans',len({(x['case'],x['variant']) for x in mi})),('Total scanner executions',len(b)+len(t)+len({(x['case'],x['variant']) for x in mi})),('Rule observations',len(tr)),('Changed rule observations',len(ch))]
    write(out/'Table1_Experiment_Inventory.csv',[dict(metric=k,value=v) for k,v in inventory]); write(out/'Table2_Scanner_Versions.csv',[dict(scanner=s,reported_version=VERSIONS[s],docker_image_id=ids[s],version_source='Previously recorded experimental version; verify against Tool_Versions.txt') for s in SCANNERS]);
    for name in ('Tool_Versions.txt','Dataset_Version.txt','Docker_Images.txt'):
        p=root/'11_Documentation'/name
        if p.exists(): shutil.copy2(p,out/name)
    summary=[dict(scanner=s,group=g,label=l,**metrics([x for x in tr if x['scanner']==s and x['label']==l and (g=='ALL' or x['analysis_group']==g)])) for g in ('ALL','primary','supplementary') for s in SCANNERS for l in ('VULN','SAFE')]
    write(out/'Table3_Scanner_Metrics.csv',summary)
    tech=[dict(scanner=s,variant=v,lost=sum(x['transition']=='1->0' for x in tr if x['scanner']==s and x['variant']==v),new_flags=sum(x['transition']=='0->1' for x in tr if x['scanner']==s and x['variant']==v)) for s in SCANNERS for v in VARIANTS]; write(out/'Table4_Transformation_Changes.csv',tech)
    techdetail=[dict(scanner=s,group=g,variant=v,label=l,**metrics([x for x in tr if x['scanner']==s and x['variant']==v and x['label']==l and (g=='ALL' or x['analysis_group']==g)])) for s in SCANNERS for g in ('ALL','primary','supplementary') for v in VARIANTS for l in ('VULN','SAFE')]; write(out/'Table4b_Transformation_Metrics.csv',techdetail)
    write(out/'Table5_Affected_Rules.csv',[dict(pair=p,label=l,rule_id=i,observations=len(rr),variants='; '.join(sorted({x['variant'] for x in rr})),transition=rr[0]['transition']) for p,l,i in sorted({(x['pair'],x['label'],x['rule_id']) for x in ch}) for rr in [[x for x in ch if (x['pair'],x['label'],x['rule_id'])==(p,l,i)]]]);
    mit=[]
    for l in ('VULN','SAFE'):
        rr=[x for x in mi if x['label']==l]; ok=sum(x['normalized_hit']==x['baseline_hit'] for x in rr); mit.append(dict(label=l,attempted=len(rr),restored=ok,remaining=len(rr)-ok,recovery_pct=pct(ok,len(rr))))
    write(out/'Table6_Mitigation.csv',mit); write(out/'Table7_Rejected_Transformations.csv',[x for x in m if x not in valid]); write(out/'Table8_Rule_Mapping.csv',mapping); write(out/'Table9_Ground_Truth.csv',gt); write(out/'Table10_Mitigation_Detail.csv',mi)
    (out/'README.txt').write_text('Publication results: descriptive, selected rule-level observations only.\nPrimary group excludes S3 public bucket, ECR mutable tags, CloudTrail KMS and VPC flow logs.\nObservations are clustered within configurations and rules; not independent samples.\nRule presence is case-level, not resource-level matching. New flags are scoped to the selected security properties.\nDetection loss denominator: baseline-positive observations; new flag denominator: baseline-negative observations.\nTargeted mitigation was tested only on observed discrepancies, not an independent holdout or all findings.\nNo native KICS plan scanning or runtime AWS validation. Exact internal root cause and exact cross-scanner rule equivalence are not established.\nTrivy checks bundle version may be an additional reproducibility limitation.\nFigures: primary VULN consistency; all KICS changes by technique; targeted mitigation.\n',encoding='utf-8')
    (out/'input_sha256.json').write_text(json.dumps({str(p.relative_to(root)):sha(p) for p in paths.values()},indent=2),encoding='utf-8')
    if not args.tables_only:
        try: make_figures(out,summary,tech,mit)
        except ImportError: print('Tables saved. Install matplotlib: python -m pip install matplotlib; then rerun for figures.')
    print('Publication results:',out); print('Tables:',len(list(out.glob('*.csv'))),'PDF figures:',len(list(out.glob('*.pdf'))),'PNG figures:',len(list(out.glob('*.png')))); print('Mitigation:',mit)
if __name__=='__main__': main()
