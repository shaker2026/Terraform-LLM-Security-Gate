import csv
import json
import subprocess
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / '01_Datasets/IaCSecBench/benchmark/internal/cases'
OUT = ROOT / '07_Scanner_Results' / datetime.now(timezone.utc).strftime('baseline_%Y%m%d_%H%M%S')
IMAGES = {'checkov':'bridgecrew/checkov:latest','trivy':'aquasec/trivy:latest','kics':'checkmarx/kics:latest'}
ARGS = {'checkov':['-d','/input','--framework','terraform','-o','json','--soft-fail'], 'trivy':['config','--format','json','--exit-code','0','/input'], 'kics':['scan','-p','/input','-o','/output','--report-formats','json','--ignore-on-exit','results']}

def run(args):
    return subprocess.run(args, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=600)

def main():
    pairs = [(p, CASES / (p.name[:-5]+'-SAFE')) for p in sorted(CASES.glob('*-VULN')) if not p.name.startswith('K8S-')]
    pairs = [(v,s) for v,s in pairs if s.is_dir()]
    if not pairs: raise SystemExit(f'No case pairs found: {CASES}')
    OUT.mkdir(parents=True)
    ids = {}
    for name,tag in IMAGES.items():
        r=run(['docker','image','inspect','--format','{{.Id}}',tag])
        if r.returncode: raise SystemExit(r.stderr)
        ids[name]=r.stdout.strip()
    (OUT/'image_ids.json').write_text(json.dumps(ids,indent=2),encoding='utf-8')
    print(f'{len(pairs)} pairs; {len(pairs)*6} scans',flush=True)
    with (OUT/'execution_summary.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f); w.writerow(['case','scanner','exit_code','json_valid','status','report'])
        for pair in pairs:
            for case in pair:
                for name,image in ids.items():
                    dest=OUT/case.name/name; dest.mkdir(parents=True)
                    cmd=['docker','run','--rm','--mount',f'type=bind,source={case},target=/input,readonly','--mount',f'type=bind,source={dest},target=/output',image,*ARGS[name]]
                    (dest/'command.json').write_text(json.dumps(cmd),encoding='utf-8')
                    print(f'{case.name}: {name}',flush=True)
                    code=''; valid=False; status='error'; report=dest/('results.json' if name=='kics' else 'report.json')
                    try:
                        r=run(cmd); code=r.returncode
                        (dest/'stdout.txt').write_text(r.stdout,encoding='utf-8'); (dest/'stderr.txt').write_text(r.stderr,encoding='utf-8')
                        if name!='kics': report.write_text(r.stdout,encoding='utf-8')
                        try:
                            obj=json.loads(report.read_text(encoding='utf-8-sig')); valid=isinstance(obj,(dict,list))
                        except (OSError,ValueError): pass
                        if code==0 and valid: status='completed'
                    except (OSError,subprocess.TimeoutExpired) as e:
                        (dest/'error.txt').write_text(str(e),encoding='utf-8')
                    w.writerow([case.name,name,code,valid,status,str(report.relative_to(ROOT))]); f.flush()
    print(f'Results: {OUT}')

if __name__=='__main__': main()
