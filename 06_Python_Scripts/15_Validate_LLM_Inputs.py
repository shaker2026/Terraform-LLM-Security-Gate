"""Read-only validation of prepared LLM inputs; no API or Terraform calls."""
import csv, json, hashlib, re
from pathlib import Path
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / '12_LLM_Inputs'
def read(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def local(s):
    p = (ROOT / s).resolve()
    if not p.is_relative_to(ROOT): raise ValueError('Path outside project')
    return p

def require(ok, msg):
    if not ok: raise ValueError(msg)

def masked_paths(mask, prefix=()):
    if mask is True: yield prefix
    elif isinstance(mask, dict):
        for k,v in mask.items(): yield from masked_paths(v, prefix+(k,))
    elif isinstance(mask, list):
        for i,v in enumerate(mask): yield from masked_paths(v, prefix+(i,))

def compare_values(raw, out, masks, path=()):
    if path in masks:
        require(out == {'__redacted_sensitive__': True}, 'Sensitive mask not preserved: '+str(path))
        return
    require(type(raw) is type(out), 'Value type changed: '+str(path))
    if isinstance(raw, dict):
        require(raw.keys()==out.keys(), 'Object keys changed: '+str(path))
        for k in raw: compare_values(raw[k],out[k],masks,path+(k,))
    elif isinstance(raw,list):
        require(len(raw)==len(out),'Array length changed: '+str(path))
        for i,v in enumerate(raw): compare_values(v,out[i],masks,path+(i,))
    else: require(raw==out,'Value changed: '+str(path))

def expected_refs(node,path=()):
    if isinstance(node,dict):
        for k,v in node.items():
            if k=='references' and isinstance(v,list):
                rr=tuple(sorted({x for x in v if isinstance(x,str) and x.startswith(('aws_','data.aws_','module.'))}))
                if rr: yield (path,rr)
            elif k!='constant_value': yield from expected_refs(v,path+(k,))
    elif isinstance(node,list):
        for i,v in enumerate(node): yield from expected_refs(v,path+(i,))

def main():
    with (OUT/'private/input_manifest.csv').open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
    require(len(rows)==180 and len({r['input_id'] for r in rows})==180,'Manifest count/IDs')
    require(len({(r['case'],r['variant']) for r in rows})==180,'Duplicate case/variant')
    require(Counter(r['expected'] for r in rows)=={'COMPLIANT':90,'VIOLATION':90},'Label balance')
    for folder in ('hcl','resolved'):
        require({p.stem for p in (OUT/folder).glob('*.json')}=={r['input_id'] for r in rows},'Output inventory mismatch: '+folder)
    errors=[]; review=Counter(); families=defaultdict(set); flagged=0
    for r in rows:
        try:
            ident=r['input_id']; hp=OUT/'hcl'/f'{ident}.json'; jp=OUT/'resolved'/f'{ident}.json'; pp=local(r['plan_json']); src=local(r['source_dir'])
            require(sha(hp)==r['hcl_sha256'] and sha(jp)==r['resolved_sha256'] and sha(pp)==r['plan_sha256'],'Hash mismatch')
            files=sorted(src.glob('*.tf')); h=read(hp)['files']; require(len(files)==len(h),'HCL file count mismatch')
            require({p.name:sha(p) for p in files}==json.loads(r['source_sha256']),'Source hashes mismatch')
            # Independent conservative check: only leading standalone comments may disappear.
            for i,(p,item) in enumerate(zip(files,h),1):
                require(item['filename']==f'file_{i:02d}.tf','Filename mapping mismatch')
                lines=p.read_bytes().decode('utf-8-sig').splitlines(keepends=True)
                kept=[]; header=True
                for line in lines:
                    if header and line.lstrip().startswith(('#','//')): continue
                    if line.strip(): header=False
                    kept.append(line)
                require(''.join(kept)==item['hcl'],'HCL differs beyond leading comments: '+p.name)
            raw=read(pp); out=read(jp); require(set(out)=={'resources'},'Unexpected output fields')
            planned={x['address']:x for x in raw['planned_values']['root_module']['resources']}
            config={x['address']:x for x in raw['configuration']['root_module']['resources']}
            changes={x['address']:x for x in raw['resource_changes']}
            got={x['address']:x for x in out['resources']}
            require(len(got)==len(out['resources']) and got.keys()==changes.keys()==planned.keys(),'Resource inventory mismatch')
            has_redaction=False
            for a,x in changes.items():
                y=got[a]; c=x['change']; sm=c.get('after_sensitive',{}); pm=planned[a].get('sensitive_values',{})
                require(y['type']==x['type'] and y['after_unknown']==c.get('after_unknown',{}) and y['after_sensitive']==sm and y['planned_sensitive']==pm,'Resource type or mask mismatch: '+a)
                masks=set(masked_paths(sm))|set(masked_paths(pm))
                compare_values(c['after'],y['values'],masks)
                refs={(tuple(z['path']),tuple(z['references'])) for z in y['resource_references']}
                require(refs==set(expected_refs(config.get(a,{}).get('expressions',{}))),'Resource references mismatch: '+a)
                for path in masks:
                    value=c['after']
                    try:
                        for k in path: value=value[k]
                    except (KeyError,IndexError,TypeError): continue
                    has_redaction=True
                    review[(r['case_pair'],x['type'],'.'.join(map(str,path)))]+=1
            if has_redaction: flagged+=1
            families[r['case']].add(sha(jp))
        except Exception as e: errors.append((r['input_id'],str(e)))
    print('Input pairs checked:',len(rows)); print('Validation failures:',len(errors))
    print('Families with identical resolved payloads:',sum(len(v)==1 for v in families.values()),'/',len(families))
    print('Inputs with sensitive paths present:',flagged)
    print('Sensitive property review (paths only; no values):')
    for (pair,typ,path),n in sorted(review.items()): print(f'{pair} | {typ} | {path} | {n}')
    for ident,msg in errors: print('FAIL',ident,msg)
    print('LOCAL ONLY — review sensitive paths and label leakage before API use.')
    if errors: raise SystemExit(1)
if __name__=='__main__': main()
