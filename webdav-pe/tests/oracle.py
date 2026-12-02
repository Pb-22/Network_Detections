"""Check real Notice, HTTP, file and companion evidence for each replay."""
import collections,json
REQUIRED={'evidence','uid','trans_depth','fuid','method','status','uri_hex','authority_hex','user_agent_hex','format','observed_bytes','declared_bytes'}

def rows(path):
 return [json.loads(s) for s in path.read_text().splitlines() if s and not s.startswith('#')] if path.exists() else []

def validate(out,stdout):
 notices=[v for v in rows(out/'notice.log') if v.get('note')=='WebDAV_PE::Executable_Retrieval']
 health_lines=[s[7:] for s in stdout.splitlines() if s.startswith('HEALTH ')]
 assert len(health_lines)==1,'missing/duplicate health receipt'
 health=json.loads(health_lines[0])
 for key in ['active_contexts','retained_prefix_bytes']:assert health.get(key)==0,(key,health)
 assert health.get('peak_active_contexts',0)<=128 and health.get('peak_retained_prefix_bytes',0)<=128*65536
 for key in ['raw_uri_contexts','raw_uri_bytes']:assert health.get(key,0)==0,(key,health)
 assert health.get('peak_raw_uri_contexts',0)<=128 and health.get('peak_raw_uri_bytes',0)<=128*4096,('raw cache bound',health)
 http=rows(out/'http.log');files=rows(out/'files.log')
 companion=[]
 for line in stdout.splitlines():
  if line.startswith('COMPANION '):
   _,fuid,received,seen=line.split();assert received==seen,('companion truncation',line);companion.append((fuid,int(seen)))
 expected_companion=[(v['fuid'],v['seen_bytes']) for v in files if v.get('source')=='HTTP' and v.get('is_orig') is False and not v.get('parent_fuid')]
 assert collections.Counter(companion)==collections.Counter(expected_companion),('companion lifecycles',companion,expected_companion)
 terminal=[s.split() for s in stdout.splitlines() if s.startswith('TERMINAL ')]
 assert len(terminal)==1 and int(terminal[0][2])==0,('terminal evidence',terminal)
 identities=set()
 for n in notices:
  pairs=[s.split('=',1) for s in n['sub'].split(';')];assert all(len(p)==2 for p in pairs)
  e=dict(pairs);assert len(e)==len(pairs) and REQUIRED<=set(e),('evidence schema',n)
  identity=(n['uid'],int(e['trans_depth']),n['fuid']);assert identity not in identities;identities.add(identity)
  assert e['uid']==n['uid'] and e['fuid']==n['fuid'] and e['method']=='GET' and e['status']=='200'
  hh=[h for h in http if h.get('uid')==n['uid'] and h.get('trans_depth')==int(e['trans_depth'])];assert len(hh)==1,(n,hh)
  h=hh[0];assert h.get('method')=='GET' and h.get('status_code')==200 and n['fuid'] in h.get('resp_fuids',[])
  assert (n['src'],n['dst'])==(h['id.orig_h'],h['id.resp_h'])
  for field in ['id.orig_h','id.orig_p','id.resp_h','id.resp_p']:assert n[field]==h[field]
  assert bytes.fromhex(e['user_agent_hex']).decode()==h.get('user_agent','').strip()
  assert bytes.fromhex(e['authority_hex']).decode()==h.get('host','').strip()
  from urllib.parse import unquote_to_bytes
  raw_uri=bytes.fromhex(e['uri_hex']); decoded_uri=unquote_to_bytes(raw_uri)
  if decoded_uri.isascii():assert decoded_uri.decode('ascii')==h.get('uri'),('raw URI/native transaction mismatch',e,h)
  ff=[f for f in files if f['fuid']==n['fuid']];assert len(ff)==1,(n,ff)
  f=ff[0];seen=int(e['observed_bytes']);declared=int(e['declared_bytes'])
  assert seen==f['seen_bytes']==h['response_body_len'] and f.get('missing_bytes')==0 and f.get('overflow_bytes')==0 and not f.get('timedout')
  framing=e.get('framing','content_length')
  if framing=='content_length':assert seen==declared==f.get('total_bytes')
  elif framing=='chunked':assert declared==0 and int(e['object_bytes'])==seen
  else:raise AssertionError(('unknown framing',framing))
 return {'notices':notices,'health':health,'terminal_records':int(terminal[0][1]),'companion_lifecycles':len(companion)}
