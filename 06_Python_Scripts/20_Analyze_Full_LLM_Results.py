"""Offline, standard-library analysis of full_v1; never calls APIs."""
import csv, json, math, statistics as st
from pathlib import Path
from collections import Counter, defaultdict
ROOT=Path(__file__).resolve().parent.parent
SRC=ROOT/'16_LLM_Results'/'full_v1'
OUT=ROOT/'16_LLM_Results'/'analysis_full_v1'
SUP={'CMP-MUTABLE-IMAGE-TAGS','MON-NO-LOG-ENCRYPTION','NET-NO-FLOW-LOGS','STO-PUBLIC-BUCKET'}
REPS=('hcl','resolved'); PROVIDERS=('gpt','claude')
def read(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def require(ok,msg):
    if not ok: raise ValueError(msg)
def export(name,rows):
    if not rows: return
    with (OUT/name).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
def div(a,b): return a/b if b else None
def rnd(x): return round(x,6) if x is not None else None
def metrics(rows):
    n=len(rows); c=Counter((r['expected'],r['predicted']) for r in rows)
    tp,tn,fp,fn=(c['FAIL','FAIL'],c['PASS','PASS'],c['PASS','FAIL'],c['FAIL','PASS'])
    uv,uc=c['FAIL','UNKNOWN'],c['PASS','UNKNOWN']; d=tp+tn+fp+fn
    den=math.sqrt((tp+fp)*(tp+fn)*(tn+fp)*(tn+fn))
    times=sorted(r['latency_seconds'] for r in rows)
    return dict(n=n,tp=tp,tn=tn,fp=fp,fn=fn,unknown_violation=uv,unknown_compliant=uc,accuracy=rnd(div(tp+tn,n)),coverage=rnd(div(d,n)),decided_accuracy=rnd(div(tp+tn,d)),precision_decided=rnd(div(tp,tp+fp)),recall_decided=rnd(div(tp,tp+fn)),recall_all_violations=rnd(div(tp,tp+fn+uv)),f1_decided=rnd(div(2*tp,2*tp+fp+fn)),mcc_decided=rnd(div(tp*tn-fp*fn,den)),mean_latency_s=rnd(st.mean(times)),median_latency_s=rnd(st.median(times)),p95_latency_s=rnd(times[math.ceil(.95*n)-1]),input_tokens=sum(r['input_tokens'] for r in rows),output_tokens=sum(r['output_tokens'] for r in rows),cost_usd=rnd(sum(r['cost_usd'] for r in rows)))
def main():
    require(not (SRC/'run.lock').exists(),'Experiment still locked; stop analysis')
    with (ROOT/'12_LLM_Inputs/private/input_manifest.csv').open(encoding='utf-8-sig',newline='') as f: manifest=list(csv.DictReader(f))
    m={r['input_id']:r for r in manifest}; require(len(m)==len(manifest)==180,'Manifest mismatch')
    require(Counter(r['expected'] for r in manifest)=={'COMPLIANT':90,'VIOLATION':90},'Ground truth mismatch')
    require(len({r['case_pair'] for r in manifest})==15 and SUP<={r['case_pair'] for r in manifest},'Pair scope mismatch')
    require(sum(r['case_pair'] in SUP for r in manifest)==48,'Supplementary count mismatch')
    protocol=read(SRC/'protocol.json'); expected={(p,j['input_id'],j['representation'],j['repetition']):j['prompt_sha256'] for p in PROVIDERS for j in protocol['jobs'][p]}
    design={(p,i,rep,k) for p in PROVIDERS for i in m for rep in REPS for k in (1,2,3)}
    require(set(expected)==design and len(expected)==2160,'Protocol job mismatch')
    rows=[]; seen=set(); attempts=[]; models=defaultdict(set)
    for p in PROVIDERS:
        for f in sorted((SRC/p).glob('*.json')):
            r=read(f); key=(r['provider'],r['input_id'],r['representation'],r['repetition']); require(key in expected and key[0]==p,'Unknown job '+str(f))
            require(r['prompt_sha256']==expected[key] and r['requested_model']==protocol['models'][p][0],'Protocol mismatch '+str(f))
            require(r['job_id']==f'{p}_{key[1]}_{key[2]}_r{key[3]}' and f.stem==r['job_id']+f"_a{r['attempt']}",'Attempt identity mismatch')
            attempts.append(dict(provider=p,job_id=r['job_id'],attempt=r['attempt'],status=r['status'],accounted_usd=r['accounted_usd']))
            if r['status']!='COMPLETED': continue
            require(key not in seen,'Duplicate completed job'); seen.add(key)
            g=m[key[1]]; v=r['verdict']['verdict']; require(v in ('PASS','FAIL','UNKNOWN'),'Invalid verdict')
            models[p].add(r['returned_model']); require(bool(r['returned_model']),'Missing returned model')
            rows.append(dict(provider=p,representation=key[2],repetition=key[3],input_id=key[1],case=g['case'],case_pair=g['case_pair'],variant=g['variant'],scope=g['scope'],validation=g['validation'],partition='supplementary' if g['case_pair'] in SUP else 'primary',expected={'COMPLIANT':'PASS','VIOLATION':'FAIL'}[g['expected']],predicted=v,returned_model=r['returned_model'],latency_seconds=r['latency_seconds'],input_tokens=r['input_tokens'],output_tokens=r['output_tokens'],cost_usd=r['estimated_usd']))
    require(seen==design,f'Missing {len(design-seen)} completed jobs')
    for p in PROVIDERS: require(len(models[p])==1,f'Multiple returned models for {p}: {models[p]}')
    groups=defaultdict(list)
    for r in rows:
        for part in ('all',r['partition']):
            groups[part,r['provider'],r['representation'],'all','all'].append(r)
            groups[part,r['provider'],r['representation'],'variant',r['variant']].append(r)
            groups[part,r['provider'],r['representation'],'policy',r['case_pair']].append(r)
    summaries=[dict(partition=k[0],provider=k[1],representation=k[2],group_type=k[3],group=k[4],**metrics(v)) for k,v in sorted(groups.items())]
    lookup={(r['provider'],r['representation'],r['case'],r['variant'],r['repetition']):r for r in rows}
    stability=[]; metamorphic=[]; paired=[]
    for r in rows:
        p,rep,case,var,k=(r[x] for x in ('provider','representation','case','variant','repetition'))
        base={x:r[x] for x in ('provider','representation','case','case_pair','partition','variant','expected')}
        if k==1:
            votes=[lookup[p,rep,case,var,i]['predicted'] for i in (1,2,3)]
            stability.append(dict(**base,r1=votes[0],r2=votes[1],r3=votes[2],unanimous=len(set(votes))==1,all_correct=all(v==r['expected'] for v in votes)))
        if var!='original':
            o=lookup[p,rep,case,'original',k]['predicted']; v=r['predicted']
            metamorphic.append(dict(**base,scope=r['scope'],repetition=k,original_verdict=o,transformed_verdict=v,consistent=o==v,both_correct=o==v==r['expected'],degradation=o==r['expected'] and v!=r['expected'],improvement=o!=r['expected'] and v==r['expected']))
        if rep=='hcl':
            other=lookup[p,'resolved',case,var,k]['predicted']; v=r['predicted']; e=r['expected']
            paired.append(dict(provider=p,case=case,case_pair=r['case_pair'],partition=r['partition'],variant=var,repetition=k,expected=e,hcl=v,resolved=other,hcl_correct=v==e,resolved_correct=other==e))
    def aggregate(records,keys,flags):
        g=defaultdict(list)
        for r in records:
            for part in ('all',r['partition']): g[(part,)+tuple(r[k] for k in keys)].append(r)
        return [dict(partition=k[0],**dict(zip(keys,k[1:])),n=len(v),**{flag+'_count':sum(r[flag] for r in v) for flag in flags},**{flag+'_rate':rnd(sum(r[flag] for r in v)/len(v)) for flag in flags}) for k,v in sorted(g.items())]
    stab=aggregate(stability,['provider','representation'],['unanimous','all_correct'])
    meta=aggregate(metamorphic,['provider','representation'],['consistent','both_correct','degradation','improvement'])
    meta_variant=aggregate(metamorphic,['provider','representation','variant'],['consistent','both_correct','degradation','improvement'])
    for r in paired:
        r['resolved_only_correct']=r['resolved_correct'] and not r['hcl_correct']; r['hcl_only_correct']=r['hcl_correct'] and not r['resolved_correct']
    pair_summary=aggregate(paired,['provider'],['hcl_correct','resolved_correct','resolved_only_correct','hcl_only_correct'])
    OUT.mkdir(parents=True,exist_ok=True)
    for name,data in [('observations.csv',rows),('classification_metrics.csv',summaries),('repetition_details.csv',stability),('repetition_summary.csv',stab),('metamorphic_details.csv',metamorphic),('metamorphic_summary.csv',meta),('metamorphic_by_variant.csv',meta_variant),('paired_representation_details.csv',paired),('paired_representation_summary.csv',pair_summary),('attempt_accounting.csv',attempts),('noncorrect_verdicts.csv',[r for r in rows if r['predicted']!=r['expected']])]: export(name,data)
    print('Validated unique completed jobs:',len(seen)); print('Returned models:',dict(models)); print('Attempt statuses:',dict(Counter((r['provider'],r['status']) for r in attempts)))
    for r in summaries:
        if r['group_type']=='all': print(r['partition'],r['provider'],r['representation'], 'n=',r['n'],'accuracy=',r['accuracy'],'TP/TN/FP/FN=',(r['tp'],r['tn'],r['fp'],r['fn']),'UNKNOWN=',r['unknown_violation']+r['unknown_compliant'],'MCC_decided=',r['mcc_decided'],'mean_s=',r['mean_latency_s'],'cost=',r['cost_usd'])
    print('\nMETAMORPHIC (same repetition baseline; descriptive):')
    for r in meta: print(r)
    print('\nREPETITION AGREEMENT:')
    for r in stab: print(r)
    print('\nPAIRED REPRESENTATIONS:')
    for r in pair_summary: print(r)
    print('\nFull-run accounted cost by provider (excludes pilot):',{p:rnd(sum(r['accounted_usd'] for r in attempts if r['provider']==p)) for p in PROVIDERS})
    print('Results:',OUT)
if __name__=='__main__': main()
