"""Verify targeted planned properties, not runtime security or scanner verdicts.
Run from project root. Standard library only. Unknown values remain inconclusive.
"""
import argparse, csv, json, re
from pathlib import Path
from collections import Counter

# Each specification: resource, attribute path, compliant value, violating value.
# Scope: explicit planned settings, not effective account-level controls.
SPECS = {
 'CMP-MUTABLE-IMAGE-TAGS': [('aws_ecr_repository.target', ('image_tag_mutability',), 'IMMUTABLE', 'MUTABLE')],
 'CMP-NO-IMAGE-SCANNING': [('aws_ecr_repository.target', ('image_scanning_configuration',0,'scan_on_push'), True, False)],
 'CMP-NO-IMDSV2': [('aws_instance.target', ('metadata_options',0,'http_tokens'), 'required','optional')],
 'ENC-NO-KEY-ROTATION': [('aws_kms_key.target', ('enable_key_rotation',), True, False)],
 'ENC-UNENCRYPTED-DATABASE': [('aws_db_instance.target', ('storage_encrypted',), True, False)],
 'ENC-UNENCRYPTED-VOLUME': [('aws_ebs_volume.target', ('encrypted',), True, False)],
 'MON-NO-LOG-ENCRYPTION': [('aws_cloudtrail.target', ('kms_key_id',), 'NONEMPTY_KEY', None)],
 'MON-NO-TRAIL-VALIDATION': [('aws_cloudtrail.target', ('enable_log_file_validation',), True, False)],
 'MON-TRAIL-NOT-MULTIREGION': [('aws_cloudtrail.target', ('is_multi_region_trail',), True, False)],
 'NET-ALB-INVALID-HEADERS': [('aws_lb.target', ('drop_invalid_header_fields',), True, False)],
 'NET-NO-HTTPS-REDIRECT': [('aws_cloudfront_distribution.target', ('default_cache_behavior',0,'viewer_protocol_policy'), 'redirect-to-https','allow-all')],
 'SRV-NO-API-AUTHORIZATION': [('aws_api_gateway_method.target', ('authorization',), 'AWS_IAM','NONE')],
 'STO-PUBLIC-BUCKET': [('aws_s3_bucket_public_access_block.target',(k,),True,False) for k in ('block_public_acls','block_public_policy','ignore_public_acls','restrict_public_buckets')],
 'STO-PUBLIC-DATABASE': [('aws_db_instance.target', ('publicly_accessible',), False, True)],
}
MISSING=object()
def get(obj,path):
 for k in path:
  if isinstance(obj,dict): obj=obj.get(k,MISSING)
  elif isinstance(obj,list) and isinstance(k,int) and k<len(obj): obj=obj[k]
  else: return MISSING
 return obj

def unknown(mask,path):
 for k in path:
  if mask is True: return True
  mask=get(mask,(k,))
 return mask is True

def same(a,b): return type(a) is type(b) and a==b

def evaluate(pair, resources, changes):
 r={x['address']:x for x in resources if x.get('mode')=='managed'}
 c={x['address']:x['change'] for x in changes if x.get('mode')=='managed'}
 if pair=='NET-NO-FLOW-LOGS':
  if 'aws_vpc.target' not in r: return 'INCONCLUSIVE','Target VPC missing'
  flows=[x for x in r.values() if x['type']=='aws_flow_log']
  if not flows: return 'VIOLATION','No flow log resource in planned configuration'
  vpc=get(r['aws_vpc.target']['values'],('id',))
  for f in flows:
   ch=c.get(f['address'],{})
   if isinstance(vpc,str) and vpc and not unknown(c.get('aws_vpc.target',{}).get('after_unknown',{}),('id',)) and not unknown(ch.get('after_unknown',{}),('vpc_id',)) and get(f['values'],('vpc_id',))==vpc:
    return 'COMPLIANT','Resolved flow log links to target VPC'
  return 'INCONCLUSIVE','Flow log exists but target VPC link is unresolved'
 if pair not in SPECS: return 'INCONCLUSIVE','No specification'
 states=[]; evidence=[]
 for addr,path,safe,bad in SPECS[pair]:
  ch=c.get(addr); res=r.get(addr)
  if not ch or not res or 'after_unknown' not in ch or 'after' not in ch or unknown(ch['after_unknown'],path):
   states.append('INCONCLUSIVE'); evidence.append(f'{addr}.{path}: missing or unknown'); continue
  val=get(res['values'],path); after=get(ch['after'],path)
  if val is MISSING or after is MISSING or not same(val,after):
   states.append('INCONCLUSIVE'); evidence.append(f'{addr}.{path}: missing or inconsistent'); continue
  good=(isinstance(val,str) and bool(val.strip())) if safe=='NONEMPTY_KEY' else same(val,safe)
  states.append('COMPLIANT' if good else 'VIOLATION' if same(val,bad) else 'INCONCLUSIVE')
  evidence.append(f'{addr}.{path}={json.dumps(val)}')
 # S3 scope is flags on the block resource, not effective public access or resolved bucket attachment.
 if pair=='STO-PUBLIC-BUCKET': evidence.append('Scope: four block flags only; bucket association/effective access not established')
 if pair=='MON-NO-LOG-ENCRYPTION': evidence.append('Scope: explicit KMS setting only, not absence of all encryption')
 result=states[0] if len(set(states))==1 else 'INCONCLUSIVE'
 return result,'; '.join(evidence)

# Narrow baseline-only check: direct reference in source AND plan configuration,
# matching managed resource and planned create action. Not a runtime assertion.
REFS = {
 'MON-NO-LOG-ENCRYPTION-SAFE': ('aws_cloudtrail.target','kms_key_id','aws_kms_key.trail','arn'),
 'NET-NO-FLOW-LOGS-SAFE': ('aws_flow_log.target','vpc_id','aws_vpc.target','id'),
}
def verify_reference(case, plan, source):
 addr,attr,target,target_attr=REFS[case]
 ref=f'{target}.{target_attr}'
 resources=plan['planned_values']['root_module']['resources']
 r={x['address']:x for x in resources if x.get('mode')=='managed'}
 c={x['address']:x['change'] for x in plan['resource_changes'] if x.get('mode')=='managed'}
 cfg={x['address']:x for x in plan['configuration']['root_module']['resources'] if x.get('mode')=='managed'}
 if not all(a in r and a in c and a in cfg for a in (addr,target)):
  return False,'Required managed resource missing'
 if not all(c[a].get('actions')==['create'] for a in (addr,target)):
  return False,'Unexpected planned action'
 refs=cfg[addr].get('expressions',{}).get(attr,{}).get('references',[])
 if set(refs)!={ref,target}: return False,'Unexpected plan expression references'
 # Exact direct assignment, in the expected resource block of these fixed baseline files.
 typ,name=addr.split('.')
 block=re.search(r'(?ms)^resource\s+"'+re.escape(typ)+r'"\s+"'+re.escape(name)+r'"\s*\{(.*?)^\}',source)
 if not block or not re.search(r'(?m)^\s*'+re.escape(attr)+r'\s*=\s*'+re.escape(ref)+r'\s*$',block.group(1)):
  return False,'Direct source reference not confirmed'
 if not unknown(c[addr].get('after_unknown',{}),(attr,)) or not unknown(c[target].get('after_unknown',{}),(target_attr,)):
  return False,'Expected unresolved planned references not confirmed'
 if case.startswith('MON-') and r[target]['values'].get('key_usage')!='ENCRYPT_DECRYPT':
  return False,'Expected encryption key usage not confirmed'
 if case.startswith('NET-') and r[addr]['values'].get('traffic_type')!='ALL':
  return False,'Expected traffic type not confirmed'
 return True,f'{addr}.{attr} directly references {ref}; both resources planned for creation; runtime value remains unknown'

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--plans',type=Path,default=Path('05_Terraform_Plans/plans_20261126_074740_096611')); ap.add_argument('--export',type=Path,help='Optional combined Planned_Resources.json for audit'); ap.add_argument('--output',type=Path,default=Path('08_Data_Analysis/Ground_Truth_Verification_v2.csv')); args=ap.parse_args()
 if args.export:
  data=json.loads(args.export.read_text(encoding='utf-8-sig'))
 else:
  data=[]
  for f in sorted(args.plans.glob('*/plan.json')):
   p=json.loads(f.read_text(encoding='utf-8-sig'))
   data.append({'Case':f.parent.name,'Resources':p['planned_values']['root_module']['resources'],'Changes':p['resource_changes']})
 expected_cases={f'{pair}-{suffix}' for pair in set(SPECS)|{'NET-NO-FLOW-LOGS'} for suffix in ('SAFE','VULN')}
 if len(data)!=len(expected_cases) or {x['Case'] for x in data}!=expected_cases: raise SystemExit('Unexpected or missing case IDs; verify input directory')
 rows=[]
 for x in sorted(data,key=lambda x:x['Case']):
  pair,suffix=x['Case'].rsplit('-',1); expected='COMPLIANT' if suffix=='SAFE' else 'VIOLATION'
  observed,evidence=evaluate(pair,x['Resources'],x['Changes'])
  status='VERIFIED_PROPERTY' if observed==expected else 'INCONCLUSIVE' if observed=='INCONCLUSIVE' else 'MISMATCH'
  if status=='INCONCLUSIVE' and x['Case'] in REFS and not args.export:
   try:
    plan=json.loads((args.plans/x['Case']/'plan.json').read_text(encoding='utf-8-sig'))
    source=(Path('04_Secure_Controls')/x['Case']/'main.tf').read_text(encoding='utf-8-sig')
    ok,detail=verify_reference(x['Case'],plan,source)
    evidence+='; '+detail
    if ok: status='VERIFIED_REFERENCE'; observed='COMPLIANT_REFERENCE'
   except (OSError,ValueError,KeyError,TypeError) as exc:
    evidence+='; Reference check unavailable: '+str(exc)
  rows.append(dict(case=x['Case'],case_pair=pair,expected=expected,observed=observed,status=status,evidence=evidence))
 args.output.parent.mkdir(parents=True,exist_ok=True)
 with args.output.open('w',newline='',encoding='utf-8-sig') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
 for r in rows: print(r['case'],r['status'])
 print('Summary:',dict(Counter(r['status'] for r in rows)))
 print('Pairs with both properties verified:',sum(all(r['status']=='VERIFIED_PROPERTY' for r in rows if r['case_pair']==pair) for pair in set(SPECS)|{'NET-NO-FLOW-LOGS'}))
 print('Pairs verified at property or reference level:',sum(all(r['status'] in ('VERIFIED_PROPERTY','VERIFIED_REFERENCE') for r in rows if r['case_pair']==pair) for pair in set(SPECS)|{'NET-NO-FLOW-LOGS'}))
 print('Output:',args.output.resolve())
if __name__=='__main__': main()
