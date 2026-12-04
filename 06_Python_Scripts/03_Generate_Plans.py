"""Generate offline-oriented AWS Terraform plans; never apply. Python stdlib only."""
import argparse, csv, os, shutil, subprocess, json, re
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parent.parent
PROVIDER = '5.100.0'
PROVIDER_CONFIG = '''provider "aws" {
  region                      = "us-east-1"
  access_key                  = "offline-test-key"
  secret_key                  = "offline-test-secret"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
'''

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pilot', action='store_true', help='Only the ECR mutable-tags pair')
    args = parser.parse_args()
    base = ROOT / '05_Terraform_Plans'
    cache = base / 'provider_cache'
    cache.mkdir(parents=True, exist_ok=True)
    run = base / ('plans_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    run.mkdir()
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith(('AWS_', 'TF_CLI_ARGS', 'TF_VAR_')) and k.upper() not in ('TF_DATA_DIR','TF_CLI_CONFIG_FILE','TF_WORKSPACE','TF_LOG','TF_LOG_PATH')}
    env.update(TF_PLUGIN_CACHE_DIR=str(cache), TF_IN_AUTOMATION='1', TF_INPUT='0', AWS_ACCESS_KEY_ID='offline-test-key', AWS_SECRET_ACCESS_KEY='offline-test-secret', AWS_REGION='us-east-1', AWS_DEFAULT_REGION='us-east-1', AWS_EC2_METADATA_DISABLED='true', AWS_CONFIG_FILE=str(run/'empty_aws_config'), AWS_SHARED_CREDENTIALS_FILE=str(run/'empty_aws_credentials'))
    for name in ('empty_aws_config','empty_aws_credentials'):
        (run/name).touch()
    # Block external AWS requests via a deliberately unreachable local proxy during plan.
    # Provider installation uses the normal network settings, not this proxy.
    plan_env = dict(env, HTTP_PROXY='http://127.0.0.1:1', HTTPS_PROXY='http://127.0.0.1:1', ALL_PROXY='http://127.0.0.1:1', NO_PROXY='', http_proxy='http://127.0.0.1:1', https_proxy='http://127.0.0.1:1', all_proxy='http://127.0.0.1:1', no_proxy='')
    cases = sorted([p for folder in ('02_Original_Code','04_Secure_Controls') for p in (ROOT/folder).iterdir() if p.is_dir() and p.name.endswith(('-VULN','-SAFE'))], key=lambda p:p.name)
    if args.pilot:
        cases = [p for p in cases if p.name.startswith('CMP-MUTABLE-IMAGE-TAGS-')]
    if len(cases) != (2 if args.pilot else 30):
        raise SystemExit(f'Unexpected case count: {len(cases)}. Check source folders.')
    def execute(work, stage, arguments, execution_env):
        try:
            r = subprocess.run(['terraform', *arguments], cwd=work, env=execution_env, capture_output=True, timeout=240)
            (work/f'{stage}.stdout.log').write_bytes(r.stdout)
            (work/f'{stage}.stderr.log').write_bytes(r.stderr)
            return r.returncode, r.stdout
        except (OSError, subprocess.TimeoutExpired) as e:
            (work/f'{stage}.stderr.log').write_text(str(e),encoding='utf-8')
            return -1, b''
    with (run/'plan_summary.csv').open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['case','status','failed_stage','provider','plan_json'])
        writer.writeheader()
        for source in cases:
            work = run/source.name
            work.mkdir()
            row = dict(case=source.name,status='failed',failed_stage='prepare',provider=PROVIDER,plan_json='')
            try:
                # IaCSecBench cases are flat, self-contained HCL; refuse unexpected layouts rather than silently altering them.
                for p in source.iterdir():
                    if p.is_file() and (p.name.endswith(('.tf','.tf.json','.tfvars','.tfvars.json'))):
                        shutil.copy2(p, work/p.name)
                files = list(work.glob('*.tf'))
                if not files or list(work.glob('*.tf.json')):
                    raise ValueError('Unexpected configuration layout')
                # Pin the original AWS provider constraint in the planning copy only.
                count = 0
                for p in files:
                    s = p.read_text(encoding='utf-8-sig')
                    if re.search(r'provider\s+"aws"',s) or re.search(r'\b(?:backend|cloud)\s*(?:"|\{)',s) or re.search(r'\bmodule\s+"',s):
                        raise ValueError('Explicit provider, backend, cloud or module requires manual review')
                    if re.search(r'\bdata\s+"',s):
                        raise ValueError('Data source requires manual offline review')
                    if re.search(r'\bresource\s+"(?!aws_)',s):
                        raise ValueError('Non-AWS resource requires review')
                    s,n = re.subn(r'(version\s*=\s*")~>\s*5\.0(")',rf'\g<1>{PROVIDER}\2',s)
                    if n: p.write_text(s,encoding='utf-8')
                    count += n
                if count != 1: raise ValueError(f'Expected one AWS provider constraint; found {count}')
                (work/'research_provider.tf').write_text(PROVIDER_CONFIG, encoding='utf-8')
                for stage,cmd,e in [('init',['init','-backend=false','-input=false','-no-color'],env),('validate',['validate','-no-color'],plan_env),('plan',['plan','-refresh=false','-input=false','-no-color','-out=tfplan'],plan_env),('show',['show','-json','tfplan'],plan_env)]:
                    row['failed_stage']=stage
                    code,out = execute(work,stage,cmd,e)
                    if code != 0: break
                    if stage == 'show':
                        obj=json.loads(out)
                        if not isinstance(obj.get('planned_values'),dict) or obj.get('errored') is True:
                            raise ValueError('Missing or invalid planned values')
                        (work/'plan.json').write_bytes(out)
                        row.update(status='completed',failed_stage='',plan_json=str((work/'plan.json').relative_to(ROOT)))
            except Exception as e:
                (work/'research_error.log').write_text(str(e),encoding='utf-8')
            writer.writerow(row); f.flush()
            print(f"{source.name}: {row['status']} {row['failed_stage']}",flush=True)
    print(f'Results: {run}')

if __name__ == '__main__':
    main()
