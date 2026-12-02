#!/usr/bin/env python3
"""Replay the ready synthetic captures and report the documented native miss.

Uses Python standard libraries and a cached pinned Docker image. --zeek uses
an installed local binary instead. Output stays outside the checkout.
"""
import argparse,concurrent.futures,hashlib,json,os,pathlib,subprocess,sys
sys.dont_write_bytecode=True
from oracle import validate
HERE=pathlib.Path(__file__).resolve().parent
PACKAGE=HERE.parent
IMAGE='zeek/zeek@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0'

def check(case,out,stdout):
 actual=validate(out,stdout)
 observed=[]
 for n in actual['notices']:
  e=dict(v.split('=',1) for v in n['sub'].split(';'))
  assert n['msg']=='Complete PE retrieved by a declared Windows WebDAV client'
  assert (n['src'],n['dst'])==('192.0.2.10','198.51.100.20')
  observed.append((n['id.orig_p'],n['id.resp_p'],int(e['trans_depth']),bytes.fromhex(e['uri_hex']).decode(),int(e['observed_bytes']),e['format'],bytes.fromhex(e['user_agent_hex']).decode(),bytes.fromhex(e['authority_hex']).decode()))
 wanted=[(m['sport'],m['port'],m['depth'],m['uri'],m['bytes'],m['format'],m['user_agent'],m['authority']) for m in case['expected_matches']]
 assert sorted(observed)==sorted(wanted),(case['id'],observed,wanted)
 assert len(observed)==case['expected_notices']
 known=case['category']=='known_native_limit'
 if known:assert case['intended_notices']>len(observed)
 return dict(id=case['id'],category=case['category'],expected_notices=case['expected_notices'],intended_notices=case['intended_notices'],observed_notices=len(observed),status='known_miss_reproduced' if known else 'pass',health=actual['health'])

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--output',type=pathlib.Path,required=True,help='New output directory outside the repository')
 p.add_argument('--zeek',help='Installed local Zeek binary instead of Docker')
 p.add_argument('--image',default=IMAGE,help='Cached Docker image; default pins Zeek 9.0.1')
 p.add_argument('--workers',type=int,default=3,help='Concurrent independent replays')
 args=p.parse_args();output=args.output.resolve();repo=PACKAGE.parent
 if output==repo or repo in output.parents:p.error('--output must be outside the repository')
 if output.exists():p.error('--output must be a new directory')
 if args.workers<1:p.error('--workers must be positive')
 if not args.zeek:
  try:r=subprocess.run(['docker','image','inspect',args.image],capture_output=True,text=True)
  except FileNotFoundError:p.error('Docker is unavailable; use --zeek or install Docker')
  if r.returncode:p.error('Pinned image is not installed; pull the documented image explicitly')
 manifest=json.loads((PACKAGE/'pcap/manifest.json').read_text());cases=manifest['cases']
 assert len(cases)==len({c['id'] for c in cases})
 for case in cases:assert hashlib.sha256((PACKAGE/'pcap'/case['file']).read_bytes()).hexdigest()==case['sha256']
 output.mkdir(parents=True)
 def run(case):
  out=output/case['id'];out.mkdir()
  if args.zeek:command=[args.zeek,'-C','-r',str(PACKAGE/'pcap'/case['file']),str(HERE/'observer.zeek'),'LogAscii::use_json=T']
  else:command=['docker','run','--rm','--pull','never','--network=none','--read-only','--pids-limit=64','--memory=2g','--user='+str(os.getuid())+':'+str(os.getgid()),'--mount',f'type=bind,src={PACKAGE},dst=/package,readonly','--mount',f'type=bind,src={out},dst=/out','-w','/out',args.image,'zeek','-C','-r','/package/pcap/'+case['file'],'/package/tests/observer.zeek','LogAscii::use_json=T']
  r=subprocess.run(command,cwd=out,capture_output=True,text=True,timeout=90)
  (out/'engine.json').write_text(json.dumps(dict(command=command,exit_code=r.returncode,stdout=r.stdout,stderr=r.stderr),indent=2)+'\n')
  try:
   assert r.returncode==0 and not r.stderr,(r.returncode,r.stderr)
   result=check(case,out,r.stdout)
  except Exception as error:result=dict(id=case['id'],status='unexpected_failure',error=str(error))
  (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');return result
 results=[]
 with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
  for result in pool.map(run,cases):results.append(result);print(f"{result['id']}: {result['status']}",flush=True)
 summary=dict(cases=len(results),meets_intended=sum(r['status']=='pass' for r in results),known_miss_cases=sum(r['status']=='known_miss_reproduced' for r in results),unexpected_failures=sum(r['status']=='unexpected_failure' for r in results),observed_notices=sum(r.get('observed_notices',0) for r in results),source_sha256={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in (PACKAGE/'Zeek').glob('*.zeek')},results=results)
 from mutations import exercise
 if summary['unexpected_failures']:
  (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
  print(json.dumps({k:v for k,v in summary.items() if k not in ['source_sha256','results']}))
  return 1
 positive=next(c for c in cases if c['id']=='positive-pe32')
 actual=json.loads((output/positive['id']/'engine.json').read_text())
 rejected=exercise(positive,output/positive['id'],actual['stdout'],output/'oracle-mutations',check)
 summary['oracle_mutations_rejected']=rejected
 (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
 print(json.dumps({k:v for k,v in summary.items() if k not in ['source_sha256','results']}))
 return bool(summary['unexpected_failures'])
if __name__=='__main__':raise SystemExit(main())
