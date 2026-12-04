"""Generate five controlled HCL variants per case and validate with offline Terraform plans.
Standard library only. Never applies. Source and planning directories are separate.
"""
import argparse, csv, json, os, re, shutil, subprocess, importlib.util
from collections import Counter
from datetime import datetime
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
BASE=ROOT/'05_Terraform_Plans/plans_20261126_074740_096611'
KINDS=('variable','local','local_chain','cross_file_variable','conditional')

def load_module(name, filename):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(filename)); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

def read_json(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def literal(v): return json.dumps(v,ensure_ascii=False)
def pin(s): return re.subn(r'(version\s*=\s*")~>\s*5\.0(")',r'\g<1>5.100.0\2',s)
def signature(p):
    # Preserve all planned resource values, actions and unknown/sensitive masks, not just target fields.
    root=p['planned_values']['root_module']
    if root.get('child_modules'): raise ValueError('Unexpected child module')
    return dict(resources=sorted(root['resources'],key=lambda r:r['address']),changes=sorted(p['resource_changes'],key=lambda r:r['address']),outputs=p['planned_values'].get('outputs',{}),output_changes=p.get('output_changes',{}))
def canonical(x): return json.dumps(x,sort_keys=True,separators=(',',':'))
def choose_targets(case,gt,baseline):
    pair,suffix=case.rsplit('-',1)
    if pair=='NET-NO-FLOW-LOGS':
        # No scalar expresses the missing relationship; retain it and vary a nearby known property.
        addr,key=('aws_flow_log.target','traffic_type') if suffix=='SAFE' else ('aws_vpc.target','cidr_block')
        r=next(r for r in baseline['planned_values']['root_module']['resources'] if r['address']==addr)
        return [(key,r['values'][key])],'auxiliary_property'
    if pair=='MON-NO-LOG-ENCRYPTION':
        r=next(r for r in baseline['planned_values']['root_module']['resources'] if r['address']=='aws_cloudtrail.target')
        return [('is_multi_region_trail',r['values']['is_multi_region_trail'])],'auxiliary_property'
    return [(path[-1],safe if suffix=='SAFE' else bad) for _,path,safe,bad in gt.SPECS[pair]],'target_property'

def transform(files,targets,kind):
    out=dict(files); declarations=[]; separate=[]
    if any('research_mr_' in s for s in files.values()): raise ValueError('Reserved identifier collision')
    for i,(key,value) in enumerate(targets):
        name=f'research_mr_{i}'; lit=literal(value)
        if not isinstance(value,(str,bool,int,float)): raise ValueError('Unsupported literal')
        # Only rewrite a unique, standalone exact assignment. Never guess at ambiguous source.
        pattern=re.compile(r'(?m)^(\s*'+re.escape(key)+r'\s*=\s*)'+re.escape(lit)+r'([ \t]*(?:#.*|//.*)?)(?=\r?$)')
        matches=[(f,m) for f,s in out.items() for m in pattern.finditer(s)]
        if len(matches)!=1: raise ValueError(f'{key}: expected one literal assignment, found {len(matches)}')
        f,m=matches[0]; typ='bool' if isinstance(value,bool) else 'string' if isinstance(value,str) else 'number'
        var=f'variable "{name}" {{\n  type = {typ}\n  default = {lit}\n}}\n'
        if kind=='variable': expr=f'var.{name}'; declarations.append(var)
        elif kind=='local': expr=f'local.{name}'; declarations.append(f'locals {{\n  {name} = {lit}\n}}\n')
        elif kind=='local_chain': expr=f'local.{name}_next'; declarations.append(f'locals {{\n  {name} = {lit}\n  {name}_next = local.{name}\n}}\n')
        elif kind=='cross_file_variable': expr=f'var.{name}'; separate.append(var)
        else:
            # Both branches are type-compatible, and the guard is a known constant.
            alt=literal(not value) if isinstance(value,bool) else literal('research_alternate') if isinstance(value,str) else literal(value+1)
            expr=f'true ? {lit} : {alt}'
        out[f]=out[f][:m.start()]+m.group(1)+expr+m.group(2)+out[f][m.end():]
    if declarations:
        f=next(iter(out)); out[f]+='\n\n'+'\n'.join(declarations)
    if separate:
        if 'research_mr_inputs.tf' in out: raise ValueError('Filename collision')
        out['research_mr_inputs.tf']='\n'.join(separate)
    return out

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--pilot',action='store_true'); args=ap.parse_args()
    gt=load_module('ground_truth','04_Verify_Ground_Truth_v2.py'); helper=load_module('plan_helper','03_Generate_Plans.py')
    cases=sorted([p for folder in ('02_Original_Code','04_Secure_Controls') for p in (ROOT/folder).iterdir() if p.is_dir() and p.name.endswith(('-VULN','-SAFE'))],key=lambda p:p.name)
    if len(cases)!=30: raise SystemExit(f'Expected 30 source cases; found {len(cases)}')
    if args.pilot: cases=[p for p in cases if p.name.startswith('CMP-MUTABLE-IMAGE-TAGS-')]
    for p in cases:
        if not (BASE/p.name/'plan.json').is_file(): raise SystemExit(f'Missing baseline plan: {p.name}')
    stamp=datetime.now().strftime('experiment_%Y%m%d_%H%M%S_%f'); src_run=ROOT/'03_Transformed_Code'/stamp; plan_run=ROOT/'05_Terraform_Plans'/stamp; analysis=ROOT/'08_Data_Analysis'/stamp
    for p in (src_run,plan_run,analysis): p.mkdir(parents=True)
    cache=ROOT/'05_Terraform_Plans/provider_cache'; cache.mkdir(exist_ok=True)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('AWS_','TF_CLI_ARGS','TF_VAR_')) and k.upper() not in ('TF_DATA_DIR','TF_CLI_CONFIG_FILE','TF_WORKSPACE','TF_LOG','TF_LOG_PATH')}
    for n in ('empty_aws_config','empty_aws_credentials'): (plan_run/n).touch()
    env.update(TF_PLUGIN_CACHE_DIR=str(cache),TF_IN_AUTOMATION='1',TF_INPUT='0',AWS_ACCESS_KEY_ID='offline-test-key',AWS_SECRET_ACCESS_KEY='offline-test-secret',AWS_REGION='us-east-1',AWS_DEFAULT_REGION='us-east-1',AWS_EC2_METADATA_DISABLED='true',AWS_CONFIG_FILE=str(plan_run/'empty_aws_config'),AWS_SHARED_CREDENTIALS_FILE=str(plan_run/'empty_aws_credentials'))
    offline=dict(env,**{k:'http://127.0.0.1:1' for k in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy')},NO_PROXY='',no_proxy='')
    def execute(work,stage,cmd,e):
        r=subprocess.run(['terraform',*cmd],cwd=work,env=e,capture_output=True,timeout=240)
        (work/f'{stage}.stdout.log').write_bytes(r.stdout); (work/f'{stage}.stderr.log').write_bytes(r.stderr)
        if r.returncode: raise RuntimeError(f'{stage} exit {r.returncode}')
        return r.stdout
    counts=Counter(); fields=['case','variant','scope','status','reason','source_dir','plan_json']
    with (analysis/'transformation_summary.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader()
        for source in cases:
            original=read_json(BASE/source.name/'plan.json'); pair,suffix=source.name.rsplit('-',1)
            for kind in KINDS:
                name=source.name+'__'+kind; dest=src_run/name; work=plan_run/name
                row=dict(case=source.name,variant=kind,scope='',status='GENERATION_REJECTED',reason='',source_dir='',plan_json='')
                try:
                    files={p.name:p.read_text(encoding='utf-8-sig') for p in sorted(source.glob('*.tf'))}
                    if not files or list(source.glob('*.tf.json')) or list(source.glob('*.tfvars*')) or any(p.is_dir() for p in source.iterdir()): raise ValueError('Unexpected source layout')
                    # Verify original HCL matches the baseline planning copy (except provider pin).
                    for n,s in files.items():
                        if pin(s)[0]!=(BASE/source.name/n).read_text(encoding='utf-8-sig'): raise ValueError(f'Baseline source mismatch: {n}')
                    targets,scope=choose_targets(source.name,gt,original); row['scope']=scope
                    transformed=transform(files,targets,kind)
                    dest.mkdir(); work.mkdir(); row['source_dir']=str(dest.relative_to(ROOT))
                    for n,s in transformed.items(): (dest/n).write_text(s,encoding='utf-8')
                    row['status']='PLAN_ERROR'; count=0
                    for n,s in transformed.items():
                        if re.search(r'provider\s+"aws"|\b(?:backend|cloud)\s*(?:"|\{)|\b(?:module|data)\s+"|\bresource\s+"(?!aws_)',s): raise ValueError('Unexpected provider/backend/module/data/resource')
                        s,c=pin(s); count+=c; (work/n).write_text(s,encoding='utf-8')
                    if count!=1: raise ValueError('Expected one provider pin')
                    (work/'research_provider.tf').write_text(helper.PROVIDER_CONFIG,encoding='utf-8')
                    lock=BASE/source.name/'.terraform.lock.hcl'
                    if lock.is_file(): shutil.copy2(lock,work/lock.name)
                    execute(work,'init',['init','-backend=false','-input=false','-no-color'],env)
                    execute(work,'validate',['validate','-no-color'],offline)
                    execute(work,'plan',['plan','-refresh=false','-input=false','-no-color','-out=tfplan'],offline)
                    raw=execute(work,'show',['show','-json','tfplan'],offline); plan=json.loads(raw)
                    (work/'plan.json').write_bytes(raw); row['plan_json']=str((work/'plan.json').relative_to(ROOT))
                    row['status']='EQUIVALENCE_REJECTED'
                    if plan.get('errored') or plan.get('complete') is False: raise ValueError('Incomplete or errored plan')
                    if canonical(signature(original))!=canonical(signature(plan)): raise ValueError('Planned resource values/actions/unknown masks or outputs differ')
                    expected='COMPLIANT' if suffix=='SAFE' else 'VIOLATION'
                    observed,detail=gt.evaluate(pair,plan['planned_values']['root_module']['resources'],plan['resource_changes'])
                    status='VALIDATED_PROPERTY'
                    if observed!=expected:
                        if source.name not in gt.REFS: raise ValueError('Ground truth mismatch: '+detail)
                        ok,detail=gt.verify_reference(source.name,plan,transformed.get('main.tf',''))
                        if not ok: raise ValueError('Reference ground truth mismatch: '+detail)
                        status='VALIDATED_REFERENCE'
                    row.update(status=status,reason=detail)
                except Exception as e: row['reason']=str(e)
                counts[row['status']]+=1; w.writerow(row); f.flush(); print(f'{name}: {row["status"]}',flush=True)
    print('Summary:',dict(counts)); print('Manifest:',analysis/'transformation_summary.csv')
if __name__=='__main__': main()
