"""Compare baseline report rule IDs with published reports; no scanner execution."""
import csv
import json
import re
from collections import Counter
from pathlib import Path
import argparse

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / '01_Datasets' / 'IaCSecBench'

def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))

def canonical_id(value):
    value = str(value).strip().upper()
    return value.removeprefix('AVD-') if value.startswith('AVD-AWS-') else value

def extract(obj, scanner):
    findings = []
    if scanner == 'checkov':
        blocks = obj if isinstance(obj, list) else [obj]
        if not blocks or any(not isinstance(b, dict) or not isinstance(b.get('results'), dict) or 'failed_checks' not in b['results'] for b in blocks):
            raise ValueError('Unrecognized Checkov report schema')
        for b in blocks:
            if b['results'].get('parsing_errors'):
                raise ValueError('Checkov reported parsing errors')
            for f in b['results']['failed_checks']:
                findings.append((canonical_id(f['check_id']), str(f.get('resource',''))))
    elif scanner == 'trivy':
        if not isinstance(obj, dict) or not ('Results' in obj or 'SchemaVersion' in obj):
            raise ValueError('Unrecognized Trivy report schema')
        for b in obj.get('Results') or []:
            for f in b.get('Misconfigurations') or []:
                if str(f.get('Status','FAIL')).upper() != 'FAIL':
                    continue
                findings.append((canonical_id(f.get('AVDID') or f['ID']), str((f.get('CauseMetadata') or {}).get('Resource',''))))
    elif scanner == 'kics':
        if not isinstance(obj, dict) or 'queries' not in obj:
            raise ValueError('Unrecognized KICS report schema')
        if obj.get('files_failed_to_scan', 0):
            raise ValueError('KICS reported failed files')
        for q in obj.get('queries') or []:
            for f in q.get('files') or []:
                findings.append((canonical_id(q['query_id']), str(f.get('resource_name') or f.get('search_key') or '')))
    return findings

def tokens(s):
    return tuple(re.findall(r'[A-Z0-9]+', s.upper()))

def original_match(paths, case):
    key = tokens(case)
    exact = [p for p in paths if tokens(p.stem) == key]
    if exact:
        return exact
    # Accept a case ID as a complete suffix, e.g. internal__CASE-ID.
    return [p for p in paths if tokens(p.stem)[-len(key):] == key]

def write_csv(path, rows, fields):
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)

def joined(xs):
    return '; '.join(sorted(xs))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', default='baseline_20261125_173844')
    args = parser.parse_args()
    baseline = ROOT / '07_Scanner_Results' / args.run
    out = ROOT / '08_Data_Analysis' / (args.run + '_comparison')
    out.mkdir(parents=True, exist_ok=True)
    controls = load(DATA/'evaluation/control_map.json')['controls']
    originals = {s:list((DATA/'results/raw'/s).rglob('*.json')) for s in ('checkov','trivy')}
    with (baseline/'execution_summary.csv').open(encoding='utf-8-sig',newline='') as f:
        scans = list(csv.DictReader(f))
    rows, details = [], []
    for scan in scans:
        case, scanner = scan['case'], scan['scanner']
        control = case.rsplit('-',1)[0].replace('-','_')
        mapped = {canonical_id(x) for x in controls.get(control,{}).get('tools',{}).get(scanner,[])}
        row = dict(case=case,scanner=scanner,execution_status=scan['status'],comparison_status='',current_count='',original_count='',current_rule_ids='',original_rule_ids='',only_current='',only_original='',mapped_rule_ids=joined(mapped),current_mapped_hits='',original_mapped_hits='',original_report='',note='')
        try:
            if scan['status']!='completed' or scan['json_valid'].lower()!='true':
                raise ValueError('Execution not completed or JSON invalid')
            current = extract(load(ROOT/scan['report']),scanner)
            a = {r for r,_ in current}
            row.update(current_count=len(current),current_rule_ids=joined(a),current_mapped_hits=joined(a & mapped))
            for r, resource in current:
                details.append(dict(case=case,scanner=scanner,source='current',rule_id=r,resource=resource))
        except (OSError,ValueError,KeyError,TypeError) as e:
            row.update(comparison_status='current_report_error',note=str(e)); rows.append(row); continue
        if scanner=='kics':
            row.update(comparison_status='new_baseline',note='No published KICS report or control mapping'); rows.append(row); continue
        matches = original_match(originals[scanner],case)
        if len(matches)!=1:
            row.update(comparison_status='original_missing' if not matches else 'original_ambiguous',note='; '.join(str(p.relative_to(DATA)) for p in matches)); rows.append(row); continue
        p=matches[0]; row['original_report']=str(p.relative_to(DATA))
        try:
            old=extract(load(p),scanner); b={r for r,_ in old}
            row.update(original_count=len(old),original_rule_ids=joined(b),only_current=joined(a-b),only_original=joined(b-a),original_mapped_hits=joined(b & mapped))
            row['comparison_status']='rule_ids_match' if a==b else 'rule_ids_differ'
            if a==b and Counter(r for r,_ in current)!=Counter(r for r,_ in old):
                row['comparison_status']='rule_counts_differ'
            for r, resource in old:
                details.append(dict(case=case,scanner=scanner,source='original',rule_id=r,resource=resource))
        except (OSError,ValueError,KeyError,TypeError) as e:
            row.update(comparison_status='original_report_error',note=str(e))
        rows.append(row)
    if not rows: raise SystemExit('No scan rows found')
    write_csv(out/'baseline_comparison.csv',rows,list(rows[0]))
    write_csv(out/'finding_details.csv',details,['case','scanner','source','rule_id','resource'])
    print(f'Scan rows: {len(rows)}; unique case/scanner pairs: {len({(r["case"],r["scanner"]) for r in rows})}')
    for (s,status),n in sorted(Counter((r['scanner'],r['comparison_status']) for r in rows).items()):
        print(f'{s:8} {status:25} {n}')
    print(f'Output: {out}')
    print('Rule-ID comparison only; not proof of resource-level agreement, rule applicability, or ground truth. Mapped hits are preliminary.')

if __name__=='__main__': main()
