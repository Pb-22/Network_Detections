#!/usr/bin/env python3
"""Build synthetic HTTP tests from inert PE headers and documentation addresses."""
import argparse,gzip,hashlib,json,pathlib,struct,sys
sys.dont_write_bytecode=True
from wire import Capture,UA,PE
from models import pe_model

def generate(destination):
 destination=pathlib.Path(destination);destination.mkdir(parents=True,exist_ok=False)
 cases=[]
 def match(uri='/object.dll',sport=41000,depth=1,body=PE,fmt='PE32',port=80):
  return dict(uri=uri,sport=sport,port=port,depth=depth,bytes=len(body),format=fmt,user_agent=UA.decode(),authority='synthetic.invalid')
 def add(label,category,setup,matches=(),intended=None,description=''):
  cap=Capture();setup(cap);name='webdav-http-'+label+'.pcap';path=destination/name;cap.save(path)
  cases.append(dict(id=label,file=name,category=category,expected_notices=len(matches),intended_notices=len(matches) if intended is None else intended,expected_matches=list(matches),frames=len(cap.packets),sha256=hashlib.sha256(path.read_bytes()).hexdigest(),description=description,provenance='Synthetic TCP and HTTP with inert header models; no native client or vendor payload'))
 def one(label,category='positive',expected=True,req=None,resp=None,fmt='PE32',description=''):
  req=req or {};resp=resp or {};body=resp.get('body',PE)
  def build(c):
   f=c.flow();f.request(**req);f.response(**resp);f.close()
  matches=[match(req.get('uri','/object.dll'),body=body,fmt=fmt)] if expected else []
  add(label,category,build,matches,description=description)
 one('positive-pe32',description='Declared MiniRedir GET retrieves a complete inert PE32 object.')
 one('positive-pe64',resp={'body':pe_model('x64')},fmt='PE32+',description='AMD64 header variant.')
 one('positive-arm64',resp={'body':pe_model('arm64')},fmt='PE32+',description='ARM64 header variant.')
 one('positive-honest-cpl',req={'uri':'/applets.cpl'},description='A CPL name does not exclude matching outer PE bytes.')
 one('positive-no-extension',req={'uri':'/download'},description='The predicate uses bytes and client evidence, not a suffix.')
 one('positive-document-name',req={'uri':'/report.pdf'},description='The URI suffix does not replace structural checks.')
 one('positive-escaped-target',req={'uri':'/first%2520.dll'},description='Preserve the exact raw target separately from the native unescaped URI.')
 one('negative-ordinary-client','negative',False,req={'ua':b'ordinary-client/1'},description='The same PE object with an ordinary client declaration stays quiet.')
 one('negative-missing-agent','missing_evidence',False,req={'ua':None},description='The required client declaration is absent.')
 one('negative-invalid-agent','outside_client_profile',False,req={'ua':b'Microsoft-WebDAV-MiniRedir/garbage'},description='A matching prefix alone does not satisfy the numeric version syntax.')
 one('negative-duplicate-agent','ambiguous_metadata',False,req={'headers':[('User-Agent',UA)]},description='Two client declarations make this request ineligible.')
 one('negative-duplicate-host','ambiguous_metadata',False,req={'headers':[('Host',b'other.invalid')]},description='The request has two Host fields.')
 one('unsupported-range','unsupported_framing',False,req={'headers':[('Range',b'bytes=0-1023')]},resp={'status':206,'headers':[('Content-Range',b'bytes 0-1023/1024')]},description='Range retrieval stays outside the complete object profile.')
 one('negative-error-status','negative',False,resp={'status':404},description='PE bytes in a failed response do not qualify.')
 one('unsupported-duplicate-length','ambiguous_framing',False,resp={'headers':[('Content-Length',b'1024')]},description='The profile requires one Content-Length field.')
 one('unsupported-chunked','unsupported_framing',False,resp={'chunked':True},description='Chunked responses remain an explicit coverage limit.')
 one('unsupported-gzip','unsupported_framing',False,resp={'body':gzip.compress(PE,mtime=0),'headers':[('Content-Encoding',b'gzip')]},description='Decoded bytes do not prove successful gzip stream completion.')
 one('unsupported-multipart','unsupported_framing',False,resp={'headers':[('Content-Type',b'multipart/mixed; boundary=test')]},description='Multipart response bodies stay outside this profile.')
 one('negative-short-body','incomplete_visibility',False,resp={'declared':len(PE)+100},description='Delivered bytes fall short of the declaration.')
 one('negative-stream-gap','incomplete_visibility',False,resp={'chunk':256,'gap':True},description='A missing TCP body span prevents completion.')
 one('negative-mz-text','negative',False,resp={'body':b'MZ'+b'ordinary text'*100},description='An MZ prefix alone is insufficient.')
 bad=bytearray(PE);bad[128:132]=b'PX\0\0'
 one('negative-nt-signature','negative',False,resp={'body':bytes(bad)},description='The NT signature is invalid.')
 bad=bytearray(PE);struct.pack_into('<I',bad,152+224+16,2048)
 one('negative-section-past-end','negative',False,resp={'body':bytes(bad)},description='A raw section extent exceeds the complete object.')
 bad=bytearray(PE);struct.pack_into('<I',bad,60,65536)
 one('unsupported-header-bound','policy_limit',False,resp={'body':bytes(bad)},description='The required header lies beyond the prefix bound.')
 one('positive-fragmented','positive',True,req={'split':13},resp={'chunk':31},description='Request fields and body headers cross packet boundaries.')
 one('positive-interim-response',resp={'interim':True},description='The final response follows an informational response.')
 one('positive-long-overlay',resp={'body':pe_model(overlay=1024*1024)},description='A large inert overlay preserves bounded prefix collection.')
 def serial(c,items,pipeline=False):
  f=c.flow()
  if pipeline:
   for ua,body in items:f.request(ua=ua)
   for ua,body in items:f.response(body=body)
  else:
   for ua,body in items:f.request(ua=ua);f.response(body=body)
  f.close()
 add('negative-persistent-context-borrowing','negative',lambda c:serial(c,[(UA,b'normal document'),(b'ordinary',PE)]),description='A later ordinary PE cannot borrow a previous DAV request identity.')
 add('negative-pipeline-context-borrowing','negative',lambda c:serial(c,[(UA,b'normal document'),(b'ordinary',PE)],True),description='Pipelined requests keep their own declarations.')
 add('positive-two-pipelined-transfers','positive',lambda c:serial(c,[(UA,PE),(UA,PE)],True),[match(depth=1),match(depth=2)],description='Two qualified requests produce two findings on one connection.')
 def concurrent(c):
  a=c.flow(41000);b=c.flow(41001);a.request();b.request(ua=b'ordinary');b.response();a.response();a.close();b.close()
 add('positive-concurrent-clients','positive',concurrent,[match()],description='Only the qualified transaction matches across concurrent clients.')
 def pressure(c,escaped=False,raw_pool=False):
  fs=[c.flow(42000+i) for i in range(128)]
  for f in fs:
   uri=b'/pending%20.dll' if raw_pool else b'/ordinary'
   agent=UA if raw_pool else b'ordinary-client'
   f.packet(True,24,b'GET '+uri+b' HTTP/1.1\r\nHost: synthetic.invalid\r\nUser-Agent: '+agent+b'\r\nX-Pending: ');f.packet(False,16)
  t=c.flow(44000);t.request(uri='/selected%20.dll' if escaped else '/selected.dll');t.response();t.close()
  for f in fs:f.packet(True,24,b'finish\r\n\r\n');f.packet(False,16);f.response(body=b'normal document');f.close()
 add('positive-ordinary-header-pressure','positive',lambda c:pressure(c),[match('/selected.dll',44000)],description='Ordinary incomplete headers do not occupy full PE context slots.')
 add('positive-escaped-header-pressure','positive',lambda c:pressure(c,True),[match('/selected%20.dll',44000)],description='The selected escaped target retains its own raw bytes under ordinary pressure.')
 add('positive-raw-cache-pressure','positive',lambda c:pressure(c,False,True),[match('/selected.dll',44000)],description='A full raw target cache does not block a selected plain target.')
 def early(c,persistent=False):
  f=c.flow();f.request(uri='/early%20.dll',headers=[('Content-Length',b'4')]);f.response();f.packet(True,24,b'DATA');f.packet(False,16)
  if persistent:
   f.request(uri='/ordinary.dll',ua=b'ordinary');f.response();f.request(uri='/last%2520.dll');f.response()
  f.close()
 add('positive-response-before-request-body','positive',lambda c:early(c),[match('/early%20.dll')],description='Header completion admits the request before the later GET body ends.')
 add('known-miss-after-early-response','known_native_limit',lambda c:early(c,True),[match('/early%20.dll')],intended=2,description='The first transfer matches; native transaction bookkeeping loses the later intended retrieval after the late GET body.')
 (destination/'manifest.json').write_text(json.dumps({'schema_version':1,'provenance':'Synthetic models only; no native captures or vendor binaries','cases':cases},indent=2)+'\n')
 return cases

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=pathlib.Path,required=True,help='Fresh directory for constructed PCAPs and the manifest');args=p.parse_args();result=generate(args.output)
 print(json.dumps({'cases':len(result),'expected_notices':sum(c['expected_notices'] for c in result),'known_native_limit_cases':sum(c['category']=='known_native_limit' for c in result)}))
