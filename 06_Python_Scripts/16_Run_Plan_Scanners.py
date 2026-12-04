"""Group B: scan original Terraform-generated JSON, offline, with pinned images.
Run from any directory; place in 06_Python_Scripts. Standard library only.
Re-running resumes verified successful reports; failed jobs are retried.
"""
import csv
import hashlib
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AN = ROOT / '08_Data_Analysis'
MAN = AN / 'combined_analysis_20261128_182617_446743' / 'combined_manifest.csv'
GT = AN / 'Ground_Truth_Verification_v2.csv'
ORIG = ROOT / '05_Terraform_Plans' / 'plans_20261126_074740_096611'
CACHE = ROOT / '13_Trivy_Cache'
OUT = ROOT / '14_Plan_Scanner_Results' / 'group_b_v1'
IMAGES = {
    'checkov': 'sha256:68da9ede242807850ab346b533dc1e4d2b00e15a9e6b4b595654d39c7f2e2566',
    'trivy': 'sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb',
}
VARIANTS = {'variable', 'local', 'local_chain', 'cross_file_variable', 'conditional'}

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def readcsv(p):
    with p.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))

def readjson(p):
    return json.loads(p.read_text(encoding='utf-8-sig'))

def writejson(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + '.tmp')
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    tmp.replace(p)

def relative(p):
    return p.relative_to(ROOT).as_posix()

def local(p):
    p = (ROOT / p).resolve()
    require(p.is_relative_to(ROOT) and p.is_file(), f'Invalid input: {p}')
    return p

def cache_snapshot():
    # Hash the entire persistent cache, not just the Docker image.
    files = sorted(p for p in CACHE.rglob('*') if p.is_file())
    require(files and any(p.stat().st_size > 0 for p in files), 'Trivy cache empty; complete Step 5.4 first')
    return {p.relative_to(CACHE).as_posix(): sha(p) for p in files}

def command(scanner, plan, name):
    args = ['docker', 'run', '--rm', '--pull=never', '--network', 'none', '--name', name,
            '-v', f'{plan}:/input/plan.json:ro']
    if scanner == 'checkov':
        return args + ['-e', 'CKV_NO_INTERNET=true', IMAGES[scanner], '-f', '/input/plan.json',
                       '--framework', 'terraform_plan', '-o', 'json', '--soft-fail']
    return args + ['-v', f'{CACHE}:/cache:ro', IMAGES[scanner], '--cache-dir', '/cache', 'config',
                   '--skip-check-update', '--skip-version-check', '--misconfig-scanners', 'terraformplan-json',
                   '--include-non-failures', '--format', 'json', '--exit-code', '0', '/input/plan.json']

def validate_report(scanner, data):
    if scanner == 'checkov':
        blocks = data if isinstance(data, list) else [data]
        require(bool(blocks), 'Empty Checkov report')
        require(all(isinstance(b, dict) and isinstance(b.get('results'), dict) and isinstance(b.get('summary'), dict) for b in blocks), 'Unexpected Checkov JSON schema')
        require(all(not b['results'].get('parsing_errors') and not b['summary'].get('parsing_errors') for b in blocks), 'Checkov parsing errors')
        require(sum(sum(len(b['results'].get(k, [])) for k in ('passed_checks','failed_checks','skipped_checks')) for b in blocks) > 0, 'No Checkov check evidence')
    else:
        require(isinstance(data, dict) and isinstance(data.get('Results'), list), 'Unexpected Trivy JSON schema or no Results')
        results = data['Results']
        require(any(str(r.get('Type','')).startswith('terraformplan') for r in results), 'No Terraform plan result in Trivy report')
        require(any(r.get('Misconfigurations') or r.get('MisconfSummary') for r in results), 'No Trivy check evidence')

def inventory():
    gt, man = readcsv(GT), readcsv(MAN)
    cases = {r['case'] for r in gt}
    require(len(gt)==len(cases)==30 and len(man)==150, 'Unexpected dataset counts')
    require({(r['case'],r['variant']) for r in man} == {(c,v) for c in cases for v in VARIANTS}, 'Incomplete or duplicate transformations')
    require(all(r['status'] in ('VALIDATED_PROPERTY','VALIDATED_REFERENCE') for r in man), 'Unvalidated transformation')
    items = [(c,'original',local(ORIG / c / 'plan.json')) for c in sorted(cases)]
    items += [(r['case'],r['variant'],local(r['plan_json'])) for r in man]
    for c,v,p in items:
        d = readjson(p)
        require(not d.get('errored') and d.get('complete') is not False and bool(d.get('resource_changes')), f'Invalid plan {c}/{v}')
    return sorted(items, key=lambda x:(x[0], x[1]!='original', x[1]))

def main():
    items = inventory()
    for s, image in IMAGES.items():
        got = subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',image],text=True).strip()
        require(got == image, f'Incorrect image for {s}')
    cache = cache_snapshot()
    OUT.mkdir(parents=True, exist_ok=True)
    provenance = {'images':IMAGES,'cache_files_sha256':cache,'manifest_sha256':sha(MAN), 'ground_truth_sha256':sha(GT),
                  'script_sha256':sha(Path(__file__)), 'plans':{f'{c}/{v}':{'path':relative(p),'sha256':sha(p)} for c,v,p in items},
                  'scope':'full original Terraform plan JSON; no sanitized LLM payloads; offline scanner runs'}
    pp = OUT / 'provenance.json'
    if pp.exists():
        require(readjson(pp)==provenance, 'Provenance changed. Preserve old run and use a new run directory.')
    else:
        writejson(pp, provenance)
    rows=[]
    for c,v,p in items:
        for s in IMAGES:
            folder=OUT/c/v/s
            folder.mkdir(parents=True, exist_ok=True)
            report=folder/'report.json'; record=folder/'execution.json'
            row={'case':c,'variant':v,'scanner':s,'plan':relative(p),'report':relative(report),'plan_sha256':sha(p)}
            name='terraform-groupb-'+hashlib.sha256(f'{c}/{v}/{s}'.encode()).hexdigest()[:20]
            args=command(s,p,name)
            reused=False
            if record.exists() and report.exists():
                try:
                    old=readjson(record)
                    require(old['status']=='completed' and old['report_sha256']==sha(report) and old['plan_sha256']==row['plan_sha256'] and old['command']==args,'Cannot resume')
                    validate_report(s,readjson(report)); row=old; reused=True
                except Exception:
                    pass
            if not reused:
                start=time.monotonic()
                row.update(command=args,status='failed',json_valid=False,exit_code=None,reason='')
                try:
                    proc=subprocess.run(args,capture_output=True,timeout=600)
                    (folder/'stdout.log').write_bytes(proc.stdout)
                    (folder/'stderr.log').write_bytes(proc.stderr)
                    row['exit_code']=proc.returncode
                    require(proc.returncode==0,f'Exit code {proc.returncode}; see stderr.log')
                    # Trivy may fall back to bundled checks if cache loading fails; reject such diagnostics.
                    logs=proc.stderr.decode('utf-8',errors='replace').lower()
                    if s=='trivy':
                        require(not any(t in logs for t in ('falling back','fallback','failed to load','failed to download','embedded checks','embedded policies','need to update the checks bundle','downloading the checks bundle')), 'Trivy cache/update/fallback warning; inspect stderr.log')
                    data=json.loads(proc.stdout.decode('utf-8-sig'))
                    validate_report(s,data)
                    writejson(report,data)
                    row.update(status='completed',json_valid=True,report_sha256=sha(report))
                except subprocess.TimeoutExpired:
                    subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=30)
                    row['reason']='Timeout (600 seconds)'
                except Exception as e:
                    row['reason']=str(e)
                row['elapsed_seconds']=round(time.monotonic()-start,3)
                writejson(record,row)
            rows.append(row)
            fields=['case','variant','scanner','plan','plan_sha256','report','report_sha256','status','json_valid','exit_code','elapsed_seconds','reason']
            tmp=OUT/'execution_summary.csv.tmp'
            with tmp.open('w',encoding='utf-8',newline='') as f:
                writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore'); writer.writeheader(); writer.writerows(rows)
            tmp.replace(OUT/'execution_summary.csv')
            print(f'[{len(rows)}/360] {s} {c}/{v}: {row["status"]}' + (' (resumed)' if reused else ''),flush=True)
            if row['status']!='completed':
                raise SystemExit(f'Stopped to avoid repeated failures: {row["reason"]}\nLogs: {folder}\nFix the issue and rerun to resume.')
    require(cache_snapshot()==cache,'Trivy cache changed during run')
    require(all(sha(p)==provenance['plans'][f'{c}/{v}']['sha256'] for c,v,p in items),'Input plans changed during run')
    print('Completed scans:',len(rows))
    for s in IMAGES:
        print(f'{s}: {sum(r["scanner"]==s and r["status"]=="completed" for r in rows)}')
    print('Failed scans: 0\nCache integrity: unchanged\nPlan integrity: unchanged')
    print('Results:',OUT)
    print('Execution success is not policy accuracy; evaluate mapped rule applicability separately.')

if __name__=='__main__':
    main()
