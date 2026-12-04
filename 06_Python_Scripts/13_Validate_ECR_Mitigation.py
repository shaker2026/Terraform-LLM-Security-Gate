"""Validate the two newly discovered ECR discrepancies using the existing mitigation protocol. Never apply.
Run beside scripts 02, 03, 04_v2, 05, 06 and 08. Existing data are read only.
"""
import argparse, csv, json, os, re, shutil, subprocess, runpy, hashlib
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict, Counter

ROOT = Path(__file__).resolve().parent.parent
EXP = 'experiment_20261128_131421_379400'
DATA = ROOT/'08_Data_Analysis'/EXP
BASE = ROOT/'07_Scanner_Results/baseline_20261125_173844'
RUN = ROOT/'07_Scanner_Results/ecr_supplement_20261128_182107_936915'
PLANS = ROOT/'05_Terraform_Plans/plans_20261126_074740_096611'
COMBINED = ROOT/'08_Data_Analysis/combined_analysis_20261128_182617_446743'
TARGET = 'CMP-MUTABLE-IMAGE-TAGS-VULN'

def load(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def rows(p):
    with p.open(encoding='utf-8-sig', newline='') as f: return list(csv.DictReader(f))
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def dump(p, obj): p.write_text(json.dumps(obj, indent=2), encoding='utf-8')
def write(p, records):
    if not records: return
    with p.open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(records[0])); w.writeheader(); w.writerows(records)
def require(condition, message):
    if not condition: raise ValueError(message)
def module(filename): return runpy.run_path(str(Path(__file__).with_name(filename)))
def source_files(p):
    require(p.is_dir() and all(x.is_file() and x.suffix=='.tf' for x in p.iterdir()), 'Unexpected source layout')
    result={x.name:x.read_text(encoding='utf-8-sig') for x in sorted(p.glob('*.tf'))}
    require(result, 'Empty source directory'); return result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    args=ap.parse_args()
    gen=module('05_Generate_And_Validate.py'); gt=module('04_Verify_Ground_Truth_v2.py')
    helper=module('03_Generate_Plans.py'); batch=module('06_Batch_Scan.py')
    extractor=module('02_Baseline_Analysis.py'); mit=module('08_Evaluate_Mitigation.py')
    manifest=DATA/'transformation_summary.csv'; transition=COMBINED/'ecr_rule_transitions.csv'
    changed=COMBINED/'changed_rules.csv'
    prov=load(RUN/'provenance.json'); ids=load(BASE/'image_ids.json'); img=ids['kics']
    require(sha(manifest)==prov['manifest_sha256'] and ids==prov['image_ids'], 'Original scan provenance mismatch')
    cp=load(COMBINED/'provenance.json')
    require(cp['image_ids']==ids and any(x['experiment']==EXP and x['manifest_sha256']==sha(manifest) and x['execution_sha256']==sha(RUN/'execution_summary.csv') for x in cp['inputs']), 'Combined provenance mismatch')
    check=subprocess.run(['docker','image','inspect','--format','{{.Id}}',img],capture_output=True,timeout=60)
    require(check.returncode==0 and check.stdout.decode().strip()==img, 'Original KICS image unavailable; do not substitute a newer one')
    tv=subprocess.run(['terraform','version','-json'],capture_output=True,timeout=60,check=True)
    require(json.loads(tv.stdout)['terraform_version']=='1.17.2','Terraform version must match original experiment (1.17.2)')
    allm=rows(manifest); accepted={(r['case'],r['variant']):r for r in allm if r['case']==TARGET and r['status']=='VALIDATED_PROPERTY'}
    require(len(allm)==10 and len(accepted)==5,'Unexpected manifest count')
    trans=rows(transition); require(len(trans)==15,'Unexpected observation count')
    groups=defaultdict(list)
    for r in trans:
        if r['scanner']=='kics': groups[r['case'],r['variant']].append(r)
    require(set(groups)==set(accepted) and sum(map(len,groups.values()))==5,'Unexpected KICS coverage')
    key=lambda r:(r['case'],r['variant'],r['rule_id'])
    actual=[r for rr in groups.values() for r in rr if r['baseline_hit']!=r['transformed_hit']]
    require(len(actual)==2 and {key(r) for r in actual}=={key(r) for r in rows(changed) if r['case']==TARGET and r['scanner']=='kics'},'Unexpected discrepancy records')
    affected={(r['case'],r['variant']) for r in actual}
    require(len(affected)==2,'Unexpected affected configuration count')
    eligible={k for k,m in accepted.items() if m['variant'] in ('local','local_chain') and m['scope']=='target_property' and m['status']=='VALIDATED_PROPERTY'}
    require(affected<=eligible,'Unexpected affected scope')
    controls=eligible-affected
    require(not controls and {v for _,v in affected}=={'local','local_chain'} and all(r['baseline_hit']=='1' and r['transformed_hit']=='0' for r in actual),'Unexpected ECR eligibility or transitions')
    jobs=sorted(eligible)
    stamp=datetime.now(timezone.utc).strftime('mitval_ecr_%Y%m%d_%H%M%S_%f')
    out=DATA/stamp; out.mkdir()
    planroot=ROOT/'05_Terraform_Plans'/stamp; planroot.mkdir()
    cache=ROOT/'05_Terraform_Plans/provider_cache'; cache.mkdir(exist_ok=True)
    for n in ('empty_aws_config','empty_aws_credentials'): (planroot/n).touch()
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('AWS_','TF_CLI_ARGS','TF_VAR_')) and k.upper() not in ('TF_DATA_DIR','TF_CLI_CONFIG_FILE','TF_WORKSPACE','TF_LOG','TF_LOG_PATH')}
    env.update(TF_PLUGIN_CACHE_DIR=str(cache),TF_IN_AUTOMATION='1',TF_INPUT='0',AWS_ACCESS_KEY_ID='offline-test-key',AWS_SECRET_ACCESS_KEY='offline-test-secret',AWS_REGION='us-east-1',AWS_DEFAULT_REGION='us-east-1',AWS_EC2_METADATA_DISABLED='true',AWS_CONFIG_FILE=str(planroot/'empty_aws_config'),AWS_SHARED_CREDENTIALS_FILE=str(planroot/'empty_aws_credentials'))
    offline=dict(env,**{k:'http://127.0.0.1:1' for k in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy')},NO_PROXY='',no_proxy='')
    def execute(work,stage,cmd,e):
        r=subprocess.run(['terraform',*cmd],cwd=work,env=e,capture_output=True,timeout=240)
        (work/f'{stage}.stdout.log').write_bytes(r.stdout); (work/f'{stage}.stderr.log').write_bytes(r.stderr)
        require(r.returncode==0,f'{stage} exit {r.returncode}'); return r.stdout
    scan_index={(r['case'],r['variant']):r for r in rows(RUN/'execution_summary.csv') if r['scanner']=='kics'}
    def hits(report):
        obj=load(report); require(batch['valid_report']('kics',obj),'Invalid KICS report')
        return {i for i,_ in extractor['extract'](obj,'kics')}
    dump(out/'provenance.json',dict(image=img,provider=helper['PROVIDER'],terraform='1.17.2',manifest_sha256=sha(manifest),transitions_sha256=sha(transition),changed_sha256=sha(changed),eligible_affected=len(affected),eligible_controls=len(controls),jobs=jobs,script_sha256={n:sha(Path(__file__).with_name(n)) for n in ('02_Baseline_Analysis.py','03_Generate_Plans.py','04_Verify_Ground_Truth_v2.py','05_Generate_And_Validate.py','06_Batch_Scan.py','08_Evaluate_Mitigation.py',Path(__file__).name)}))
    write(out/'eligibility.csv',[dict(case=k[0],variant=k[1],scope=m['scope'],validation=m['status'],eligible=k in eligible,cohort='affected' if k in affected else 'control' if k in controls else 'excluded',reason='eligible target-property local expression' if k in eligible else 'not a property-validated target-property local expression',scheduled=k in jobs) for k,m in sorted(accepted.items())])
    print(f'Eligible: {len(affected)} affected + {len(controls)} unaffected controls; scheduled: {len(jobs)}',flush=True)
    config_results=[]; detail=[]
    for j,k in enumerate(jobs,1):
        case,variant=k; m=accepted[k]; rr=groups[k]; cohort='affected' if k in affected else 'control'
        name=case+'__'+variant; dest=out/name; dest.mkdir(); src=dest/'source'; src.mkdir(); report=dest/'report'; report.mkdir(); work=planroot/name; work.mkdir()
        record=dict(case=case,variant=variant,cohort=cohort,plan_status='not_run',scan_status='not_run',ground_truth='',mapped_observations=len(rr),new_mapped_discrepancies='',unmapped_added_ids='',unmapped_removed_ids='',error='')
        newhits=None
        try:
            original=(ROOT/m['source_dir']).resolve(); pp=(ROOT/m['plan_json']).resolve()
            require(original.is_relative_to(ROOT/'03_Transformed_Code'/EXP) and pp.is_relative_to(ROOT/'05_Terraform_Plans'/EXP),'Unexpected paths')
            files=source_files(original)
            require({n:sha(original/n) for n in files}==prov['source_sha256'][str(original.relative_to(ROOT))],'Source hash mismatch')
            plan=load(pp); baseline=load(PLANS/case/'plan.json')
            signature=lambda p:gen['canonical'](gen['signature'](p))
            require(signature(plan)==signature(baseline),'Stored plan equivalence mismatch')
            pair,label=case.rsplit('-',1); expected='COMPLIANT' if label=='SAFE' else 'VIOLATION'
            normalized,audit=mit['normalize'](files,gt['SPECS'][pair],plan,variant)
            for n,s in normalized.items(): (src/n).write_text(s,encoding='utf-8')
            dump(dest/'normalization.json',dict(plan_sha256=sha(pp),audit=audit,source_sha256={n:sha(src/n) for n in normalized}))
            record['plan_status']='error'; count=0
            for n,s in normalized.items():
                require(not re.search(r'provider\s+"aws"|\b(?:backend|cloud)\s*(?:"|\{)|\b(?:module|data)\s+"|\bresource\s+"(?!aws_)',s),'Unexpected provider/backend/module/data/resource')
                s,c=gen['pin'](s); count+=c; (work/n).write_text(s,encoding='utf-8')
            require(count==1,'Expected one provider pin')
            (work/'research_provider.tf').write_text(helper['PROVIDER_CONFIG'],encoding='utf-8')
            lock=PLANS/case/'.terraform.lock.hcl'; require(lock.is_file(),'Original provider lockfile missing'); shutil.copy2(lock,work/lock.name)
            execute(work,'init',['init','-backend=false','-input=false','-no-color','-lockfile=readonly'],env)
            execute(work,'validate',['validate','-no-color'],offline)
            execute(work,'plan',['plan','-refresh=false','-input=false','-no-color','-out=tfplan'],offline)
            raw=execute(work,'show',['show','-json','tfplan'],offline); (work/'plan.json').write_bytes(raw); fresh=json.loads(raw)
            require(not fresh.get('errored') and fresh.get('complete') is not False,'Incomplete or errored plan')
            require(signature(fresh)==signature(plan),'Fresh normalized plan signature differs')
            observed,evidence=gt['evaluate'](pair,fresh['planned_values']['root_module']['resources'],fresh['resource_changes'])
            record['ground_truth']=observed; require(observed==expected,'Fresh ground truth differs: '+evidence)
            record['plan_status']='preserved'
            dump(dest/'validation.json',dict(fresh_plan=str((work/'plan.json').relative_to(ROOT)),fresh_sha256=sha(work/'plan.json'),ground_truth=observed,evidence=evidence,signature_equal=True))
            previous=scan_index[k]; require(previous['status']=='completed' and previous['json_valid'].lower()=='true','Original scan incomplete')
            before=hits(ROOT/previous['report']); mapped={r['rule_id'] for r in rr}
            baser=[x for x in rows(BASE/'execution_summary.csv') if x['case']==case and x['scanner']=='kics']
            require(len(baser)==1 and baser[0]['status']=='completed' and baser[0]['json_valid'].lower()=='true','Baseline scan incomplete')
            basehits=hits(ROOT/baser[0]['report'])
            require(all(int(r['baseline_hit'])==int(r['rule_id'] in basehits) for r in rr),'Baseline report mismatch')
            require(all(int(r['transformed_hit'])==int(r['rule_id'] in before) for r in rr),'Stored transitions differ from original report')
            record['scan_status']='error'
            cmd=['docker','run','--rm','--mount',f'type=bind,source={src},target=/input,readonly','--mount',f'type=bind,source={report},target=/output',img,*batch['ARGS']['kics']]
            dump(dest/'command.json',cmd); p=subprocess.run(cmd,capture_output=True,timeout=600)
            (dest/'stdout.txt').write_bytes(p.stdout); (dest/'stderr.txt').write_bytes(p.stderr)
            require(p.returncode==0,'KICS scan failed'); newhits=hits(report/'results.json'); record['scan_status']='completed'
            record['new_mapped_discrepancies']=sum(int(r['baseline_hit'])==int(r['transformed_hit']) and int(r['baseline_hit'])!=int(r['rule_id'] in newhits) for r in rr)
            record['unmapped_added_ids']=';'.join(sorted((newhits-before)-mapped)); record['unmapped_removed_ids']=';'.join(sorted((before-newhits)-mapped))
        except Exception as e: record['error']=str(e)
        local=[]
        for r in rr:
            new=int(r['rule_id'] in newhits) if record['scan_status']=='completed' else ''
            b=int(r['baseline_hit']); t=int(r['transformed_hit'])
            outcome='error' if new=='' else ('preserved' if new==b else 'new_discrepancy') if b==t else ('recovered' if b==1 else 'cleared') if new==b else 'not_recovered'
            local.append(dict(**r,cohort=cohort,normalized_hit=new,outcome=outcome,plan_status=record['plan_status'],scan_status=record['scan_status']))
        write(dest/'outcomes.csv',local); dump(dest/'result.json',record)
        detail.extend(local); config_results.append(record)
        write(out/'configuration_results.csv',config_results); write(out/'rule_results.csv',detail)
        print(f'{j}/{len(jobs)} {name}: {record["plan_status"]}, {record["scan_status"]} {record["error"]}',flush=True)
    summary={}
    for cohort in ('affected','control'):
        configs=[r for r in config_results if r['cohort']==cohort]; obs=[r for r in detail if r['cohort']==cohort]
        summary[cohort]=dict(configurations=len(configs),plans_preserved=sum(r['plan_status']=='preserved' for r in configs),scans_completed=sum(r['scan_status']=='completed' for r in configs),mapped_observations=len(obs),outcomes=dict(Counter(r['outcome'] for r in obs)),configs_with_unmapped_rule_id_changes=sum(bool(r['unmapped_added_ids'] or r['unmapped_removed_ids']) for r in configs),errors=sum(bool(r['error']) for r in configs))
    dump(out/'summary.json',summary); print(json.dumps(summary,indent=2)); print('Output:',out)
    if any(r['error'] for r in config_results): raise SystemExit('Review errors; do not interpret incomplete runs as successful')
    if any(r['outcome'] in ('new_discrepancy','not_recovered') for r in detail): raise SystemExit('Review observed discrepancies; do not discard negative results')
if __name__=='__main__': main()
