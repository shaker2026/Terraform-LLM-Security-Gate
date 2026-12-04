"""Prepare local paired inputs. No API calls, no Terraform execution. Python stdlib only."""
import csv, hashlib, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / '12_LLM_Inputs'
AN = ROOT / '08_Data_Analysis'
MAN = AN / 'combined_analysis_20261128_182617_446743' / 'combined_manifest.csv'
GT = AN / 'Ground_Truth_Verification_v2.csv'
ORIG = ROOT / '05_Terraform_Plans' / 'plans_20261126_074740_096611'

def readcsv(p):
    with p.open(encoding='utf-8-sig', newline='') as f: return list(csv.DictReader(f))
def digest(b): return hashlib.sha256(b).hexdigest()
def inside(p):
    p = (ROOT / p).resolve()
    if not p.is_relative_to(ROOT) or not p.exists(): raise ValueError(f'Invalid local path: {p}')
    return p

def dump(obj): return (json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2)+'\n').encode('utf-8')

def clean_hcl(text):
    # Remove standalone comments only, never alter string literals or heredoc contents.
    # Inline/block comments and heredocs are flagged for manual review rather than guessed at.
    lines = text.splitlines(keepends=True); result=[]; removed=0; flags=set(); heredoc=None; block=False
    for line in lines:
        s=line.strip()
        if heredoc:
            result.append(line)
            if s == heredoc: heredoc=None
            continue
        if block:
            result.append(line)
            if '*/' in line: block=False
            continue
        if s.startswith(('#','//')):
            removed+=1; continue
        if '/*' in line:
            flags.add('possible_block_comment'); block='*/' not in line.split('/*',1)[1]
        m=re.search(r'<<-?\s*([A-Za-z_][A-Za-z0-9_]*)',line)
        if m:
            heredoc=m.group(1); flags.add('heredoc_review')
        # Conservative review flag; may match literal URLs or strings.
        if '#' in line or '//' in line: flags.add('possible_inline_comment')
        result.append(line)
    if heredoc or block: flags.add('unclosed_lexical_region')
    return ''.join(result), removed, flags

def redact(value, mask):
    if mask is True: return {'__redacted_sensitive__': True}
    if isinstance(value,dict): return {k:redact(v,mask.get(k,False) if isinstance(mask,dict) else False) for k,v in value.items()}
    if isinstance(value,list): return [redact(v,mask[i] if isinstance(mask,list) and i<len(mask) else False) for i,v in enumerate(value)]
    return value

def refs(obj, path=()):
    result=[]
    if isinstance(obj,dict):
        for k,v in obj.items():
            if k=='references' and isinstance(v,list):
                # Preserve resource dependencies, not var/local expression structure.
                r=sorted(set(x for x in v if isinstance(x,str) and x.startswith(('aws_','data.aws_','module.'))))
                if r: result.append({'path':list(path),'references':r})
            elif k!='constant_value': result.extend(refs(v,path+(k,)))
    elif isinstance(obj,list):
        for i,v in enumerate(obj): result.extend(refs(v,path+(i,)))
    return result

def plan_input(p):
    raw=json.loads(p.read_text(encoding='utf-8-sig'))
    if raw.get('errored') or raw.get('complete') is False: raise ValueError(f'Incomplete/errored plan: {p}')
    root=raw['planned_values']['root_module']; conf=raw['configuration']['root_module']
    if root.get('child_modules') or conf.get('module_calls'): raise ValueError(f'Modules require explicit support: {p}')
    cfg={r['address']:r for r in conf.get('resources',[])}
    planned={r['address']:r for r in root.get('resources',[])}
    resources=[]; flags=set()
    for r in sorted(raw['resource_changes'],key=lambda r:r['address']):
        a=r['address']; c=r['change']
        if r.get('mode')!='managed' or c.get('actions')!=['create'] or a not in planned: raise ValueError(f'Unexpected resource/action: {p}: {a}')
        if 'after' not in c or not isinstance(c['after'],dict): raise ValueError(f'Missing after values: {p}: {a}')
        sm=c.get('after_sensitive',{}); pm=planned[a].get('sensitive_values',{})
        # Apply both masks independently; preserve unknown mask separately.
        values=redact(redact(c['after'],sm),pm)
        if values!=c['after']: flags.add('sensitive_values_redacted')
        resources.append({'address':a,'type':r['type'],'values':values,'after_unknown':c.get('after_unknown',{}),'after_sensitive':sm,'planned_sensitive':pm,'resource_references':refs(cfg.get(a,{}).get('expressions',{}))})
    if {r['address'] for r in resources}!=set(planned): raise ValueError(f'Planned/change resource mismatch: {p}')
    if not resources: raise ValueError(f'No resources: {p}')
    return {'resources':resources},flags

LEAK=re.compile(r'(?i)\b(?:expected\s*:|rationale\s*:|ground[_ -]?truth|(?:[A-Z]{3}-[A-Z0-9-]+)-(?:SAFE|VULN)\b|vulnerable|compliant|violation|insecure)\b')
SECRET=re.compile(r'(?i)(?:\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:password|secret_access_key|api_key|access_key|client_secret)["\s]*[:=]\s*"[^"\n]+")')

def main():
    if OUT.exists(): raise SystemExit(f'Output already exists: {OUT}. Do not overwrite; review or rename it first.')
    gt=readcsv(GT); m=readcsv(MAN)
    assert len(gt)==30 and len(m)==150 and len({x['case'] for x in gt})==30
    g={x['case']:x for x in gt}; rows=[]
    for x in gt:
        case=x['case']; assert x['status'] in ('VERIFIED_PROPERTY','VERIFIED_REFERENCE')
        assert x['expected'] in ('COMPLIANT','VIOLATION')
        assert x['observed']==x['expected'] or (x['expected']=='COMPLIANT' and x['observed']=='COMPLIANT_REFERENCE')
        folder='04_Secure_Controls' if x['expected']=='COMPLIANT' else '02_Original_Code'
        rows.append(dict(case=case,variant='original',scope='original',status=x['status'],source_dir=f'{folder}/{case}',plan_json=str((ORIG/case/'plan.json').relative_to(ROOT))))
    for x in m:
        assert x['case'] in g and x['status'] in ('VALIDATED_PROPERTY','VALIDATED_REFERENCE'); rows.append(x)
    assert len({(x['case'],x['variant']) for x in rows})==180
    assert all(sum(x['case']==c for x in rows)==6 for c in g)
    # Build everything in memory first; no partial output if validation fails.
    prepared=[]
    for x in rows:
        case=x['case']; variant=x['variant']; ident='cfg_'+digest(('llm-input-v1|'+case+'|'+variant).encode())[:20]
        src=inside(x['source_dir']); p=inside(x['plan_json']); flags=set(); hcl=[]; source_hashes={}; removed=0
        files=sorted(src.glob('*.tf'))
        if not files: raise ValueError(f'No HCL files: {src}')
        # This fixed corpus has root-level .tf files. Stop on extra Terraform input types.
        for q in src.rglob('*'):
            if q.is_file() and '.terraform' not in q.parts and (q.name.endswith(('.tf.json','.tfvars','.tfvars.json')) or (q.suffix=='.tf' and q.parent!=src)):
                raise ValueError(f'Additional Terraform input requires review: {q}')
        for q in files:
            b=q.read_bytes(); source_hashes[q.name]=digest(b)
            t,n,f=clean_hcl(b.decode('utf-8-sig')); removed+=n; flags.update(f)
            if LEAK.search(q.name) or LEAK.search(t): flags.add('possible_label_leak_hcl')
            if SECRET.search(t): flags.add('possible_secret_hcl')
            # File names are neutralized; source boundaries remain intact.
            if re.search(r'(?i)\b(?:file|templatefile|fileset|filebase64|fileexists)\s*\(',t): flags.add('file_path_dependency_review')
            hcl.append(t)
        hb=dump({'files':[{'filename':f'file_{i:02d}.tf','hcl':t} for i,t in enumerate(hcl,1)]})
        obj,f=plan_input(p); flags.update(f); jb=dump(obj); jt=jb.decode()
        if LEAK.search(jt): flags.add('possible_label_leak_plan')
        if SECRET.search(jt): flags.add('possible_secret_plan')
        rec={'input_id':ident,'case':case,'case_pair':g[case]['case_pair'],'expected':g[case]['expected'],'variant':variant,'scope':x['scope'],'validation':x['status'],'source_dir':str(src.relative_to(ROOT)),'plan_json':str(p.relative_to(ROOT)),'source_sha256':json.dumps(source_hashes,sort_keys=True),'plan_sha256':digest(p.read_bytes()),'hcl_sha256':digest(hb),'resolved_sha256':digest(jb),'comments_removed':removed,'review_flags':';'.join(sorted(flags))}
        prepared.append((ident,hb,jb,rec))
    assert len({x[0] for x in prepared})==180
    for name in ('hcl','resolved','private'): (OUT/name).mkdir(parents=True,exist_ok=True)
    for ident,hb,jb,rec in prepared:
        (OUT/'hcl'/f'{ident}.json').write_bytes(hb); (OUT/'resolved'/f'{ident}.json').write_bytes(jb)
    with (OUT/'private'/'input_manifest.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(prepared[0][3])); w.writeheader(); w.writerows(x[3] for x in prepared)
    flagged=[x[3] for x in prepared if x[3]['review_flags']]
    from collections import Counter
    print('HCL inputs:',len(prepared)); print('Resolved inputs:',len(prepared)); print('Comments removed:',sum(x[3]['comments_removed'] for x in prepared)); print('Inputs requiring review:',len(flagged)); print('Review flag counts:',dict(Counter(f for r in flagged for f in r['review_flags'].split(';')))); print('Unique resolved payloads:',len({x[3]['resolved_sha256'] for x in prepared})); print('Manifest:',OUT/'private'/'input_manifest.csv'); print('LOCAL DRAFT INPUTS ONLY — do not transmit to APIs until review is complete.')

if __name__=='__main__': main()
