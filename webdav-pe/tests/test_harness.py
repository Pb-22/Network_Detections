#!/usr/bin/env python3
"""Check fixture bytes, inert models and the public output boundary."""
import json,os,pathlib,socket,struct,subprocess,sys,tempfile,unittest
sys.dont_write_bytecode=True
from generate_fixtures import generate
from models import pe_model
ROOT=pathlib.Path(__file__).resolve().parents[1]

def folded(data):
 if len(data)%2:data+=b'\0'
 total=sum(int.from_bytes(data[i:i+2],'big') for i in range(0,len(data),2))
 while total>>16:total=(total&65535)+(total>>16)
 return total

def frames(path):
 raw=path.read_bytes();assert raw[:4]==b'\xd4\xc3\xb2\xa1';pos=24
 while pos<len(raw):
  _,_,n,original=struct.unpack_from('<IIII',raw,pos);pos+=16;assert n==original;packet=raw[pos:pos+n];assert len(packet)==n;pos+=n;yield packet
 assert pos==len(raw)

class PublicTests(unittest.TestCase):
 def test_reproduce_all_ready_files(self):
  with tempfile.TemporaryDirectory() as t:
   out=pathlib.Path(t)/'models';generate(out)
   names={p.name for p in (ROOT/'pcap').glob('*.pcap')}
   self.assertEqual(names,{p.name for p in out.glob('*.pcap')})
   for name in names:self.assertEqual((out/name).read_bytes(),(ROOT/'pcap'/name).read_bytes(),name)
   self.assertEqual((out/'manifest.json').read_bytes(),(ROOT/'pcap/manifest.json').read_bytes())
 def test_packet_checksums_and_lengths(self):
  manifest=json.loads((ROOT/'pcap/manifest.json').read_text())
  for case in manifest['cases']:
   count=0
   for packet in frames(ROOT/'pcap'/case['file']):
    count+=1;self.assertEqual(packet[12:14],b'\x08\x00');ip=packet[14:];ihl=(ip[0]&15)*4
    self.assertEqual(struct.unpack_from('!H',ip,2)[0],len(ip));self.assertEqual(folded(ip[:ihl]),65535)
    self.assertEqual(ip[9],6);tcp=ip[ihl:];pseudo=ip[12:20]+b'\0\x06'+struct.pack('!H',len(tcp))
    self.assertEqual(folded(pseudo+tcp),65535,case['id'])
    self.assertIn(socket.inet_ntoa(ip[12:16]),['192.0.2.10','198.51.100.20'])
   self.assertEqual(count,case['frames'])
 def test_header_models_have_no_program_body(self):
  for arch in ['x86','x64','arm64']:
   data=pe_model(arch);nt=struct.unpack_from('<I',data,60)[0];optional=nt+24;size=struct.unpack_from('<H',data,nt+20)[0]
   self.assertEqual(struct.unpack_from('<I',data,optional+16)[0],0)
   self.assertEqual(struct.unpack_from('<I',data,optional+size+36)[0],0)
   self.assertEqual(data[512:],bytes(512))
 def test_inside_checkout_output_is_rejected(self):
  r=subprocess.run([sys.executable,str(ROOT/'tests/run-tests.py'),'--output',str(ROOT/'forbidden-output')],capture_output=True,text=True)
  self.assertNotEqual(r.returncode,0);self.assertIn('outside the repository',r.stderr);self.assertFalse((ROOT/'forbidden-output').exists())
if __name__=='__main__':unittest.main(verbosity=2)
