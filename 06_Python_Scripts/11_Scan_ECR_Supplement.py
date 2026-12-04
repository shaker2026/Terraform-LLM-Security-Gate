"""Scan five newly validated vulnerable ECR variants using the exact baseline Docker image IDs.
Run from any directory. No AWS deployment. Standard library only.
"""
import argparse, csv, json, subprocess, hashlib
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
ROOT=Path(__file__).resolve().parent.parent
EXPERIMENT='experiment_20261128_131421_379400'
BASE=ROOT/'07_Scanner_Results/baseline_20261125_173844'
ARGS={'checkov':['-d','/input','--framework','terraform','-o','json','--soft-fail'], 'trivy':['config','--format','json','--exit-code','0','/input'], 'kics':['scan','-p','/input','-o','/output','--report-formats','json','--ignore-on-exit','results']}
def load(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def run(cmd): return subprocess.run(cmd,capture_output=True,timeout=600)
def valid_report(scanner,obj):
    if scanner=='checkov':
        blocks=obj if isinstance(obj,list) else [obj]
        return bool(blocks) and all(isinstance(b,dict) and isinstance(b.get('results'),dict) and isinstance(b['results'].get('failed_checks'),list) and not b['results'].get('parsing_errors') for b in blocks)
    if scanner=='trivy': return isinstance(obj,dict) and ('SchemaVersion' in obj or 'Results' in obj) and isinstance(obj.get('Results') or [],list)
    return isinstance(obj,dict) and 'queries' in obj and (obj['queries'] is None or isinstance(obj['queries'],list)) and not obj.get('files_failed_to_scan',0)

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--workers',type=int,default=3); ap.add_argument('--resume',type=Path); args=ap.parse_args()
    if not 1<=args.workers<=6: ap.error('workers must be 1-6')
    manifest=ROOT/'08_Data_Analysis'/EXPERIMENT/'transformation_summary.csv'
    rows=list(csv.DictReader(manifest.open(encoding='utf-8-sig',newline='')))
    selected=[r for r in rows if r['case']=='CMP-MUTABLE-IMAGE-TAGS-VULN' and r['status']=='VALIDATED_PROPERTY']
    if len(rows)!=10 or len(selected)!=5 or len({(r['case'],r['variant']) for r in rows})!=10 or {r['variant'] for r in selected}!={'variable','local','local_chain','cross_file_variable','conditional'}: raise SystemExit('Unexpected ECR manifest counts or duplicates')
    ids=load(BASE/'image_ids.json')
    if set(ids)!=set(ARGS): raise SystemExit('Unexpected baseline scanner list')
    for name,img in ids.items():
        if not isinstance(img,str) or not img.startswith('sha256:'): raise SystemExit(f'Invalid image ID {name}')
        r=run(['docker','image','inspect','--format','{{.Id}}',img]);
        if r.returncode or r.stdout.decode().strip()!=img: raise SystemExit(f'Baseline image missing: {name} {img}')
    jobs=[]
    for r in selected:
        src=(ROOT/r['source_dir']).resolve(); plan=(ROOT/r['plan_json']).resolve()
        if not src.is_relative_to(ROOT/'03_Transformed_Code'/EXPERIMENT) or not plan.is_relative_to(ROOT/'05_Terraform_Plans'/EXPERIMENT) or not src.is_dir() or not plan.is_file(): raise SystemExit(f'Missing/invalid source or plan: {r}')
        if not list(src.glob('*.tf')): raise SystemExit(f'No HCL: {src}')
        if any(p.is_dir() for p in src.iterdir()): raise SystemExit(f'Unexpected subdirectory: {src}')
        for scanner in ARGS: jobs.append((r,src,scanner))
    out=args.resume.resolve() if args.resume else ROOT/'07_Scanner_Results'/datetime.now(timezone.utc).strftime('ecr_supplement_%Y%m%d_%H%M%S_%f')
    provenance={'experiment':EXPERIMENT,'manifest_sha256':hashlib.sha256(manifest.read_bytes()).hexdigest(),'image_ids':ids,'source_sha256':{str(src.relative_to(ROOT)):{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(src.iterdir()) if p.is_file()} for _,src,_ in jobs}}
    if args.resume:
        if load(out/'provenance.json')!=provenance: raise SystemExit('Resume provenance mismatch')
    else:
        out.mkdir(parents=True); (out/'provenance.json').write_text(json.dumps(provenance,indent=2),encoding='utf-8')
        (out/'image_ids.json').write_text(json.dumps(ids,indent=2),encoding='utf-8')
    def scan(job):
        r,src,name=job; dest=out/(r['case']+'__'+r['variant'])/name; dest.mkdir(parents=True,exist_ok=True)
        record=dest/'execution.json'; report=dest/('results.json' if name=='kics' else 'report.json')
        if record.exists():
            old=load(record)
            if old['status']=='completed':
                try:
                    if valid_report(name,load(report)): return old
                except (OSError,ValueError): pass
        # Preserve unsuccessful attempts when resuming.
        if any(dest.iterdir()):
            archive=dest/('attempt_'+datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')); archive.mkdir()
            for p in list(dest.iterdir()):
                if p.is_file(): p.rename(archive/p.name)
        cmd=['docker','run','--rm','--mount',f'type=bind,source={src},target=/input,readonly','--mount',f'type=bind,source={dest},target=/output',ids[name],*ARGS[name]]
        (dest/'command.json').write_text(json.dumps(cmd),encoding='utf-8')
        row={k:r[k] for k in ('case','variant','scope')}; row.update(validation_status=r['status'],scanner=name,exit_code='',json_valid=False,status='error',report=str(report.relative_to(ROOT)),reason='')
        try:
            result=run(cmd); row['exit_code']=result.returncode
            (dest/'stdout.txt').write_bytes(result.stdout); (dest/'stderr.txt').write_bytes(result.stderr)
            if name!='kics': report.write_bytes(result.stdout)
            try:
                obj=load(report); row['json_valid']=valid_report(name,obj)
            except (OSError,ValueError): pass
            if result.returncode==0 and row['json_valid']: row['status']='completed'
            else: row['reason']='Nonzero exit or unexpected report schema/parse errors'
        except (OSError,subprocess.TimeoutExpired) as e:
            row['reason']=str(e)
            if isinstance(e,subprocess.TimeoutExpired):
                (dest/'stdout.txt').write_bytes(e.stdout or b''); (dest/'stderr.txt').write_bytes(e.stderr or b'')
        record.write_text(json.dumps(row,indent=2),encoding='utf-8'); return row
    print(f'{len(jobs)} scans; output: {out}',flush=True)
    counts=Counter(); fields=['case','variant','scope','validation_status','scanner','exit_code','json_valid','status','report','reason']
    with (out/'execution_summary.csv').open('w',newline='',encoding='utf-8-sig') as f, ThreadPoolExecutor(max_workers=args.workers) as pool:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader()
        # Individual execution records also survive interruption.
        for i,row in enumerate(pool.map(scan,jobs),1):
            w.writerow(row); f.flush(); counts[row['status']]+=1
            print(f'{i}/{len(jobs)} {row["case"]}__{row["variant"]} {row["scanner"]}: {row["status"]}',flush=True)
    print('Summary:',dict(counts)); print('Results:',out)
    if counts['completed']!=15: raise SystemExit('Review unsuccessful scans before merging results')
if __name__=='__main__': main()
