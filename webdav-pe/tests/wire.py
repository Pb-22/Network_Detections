#!/usr/bin/env python3
"""Construct deterministic Ethernet, IPv4, TCP and HTTP test traffic."""
import gzip, hashlib, json, pathlib, socket, struct
from models import checksum, pe_model
UA=b'Microsoft-WebDAV-MiniRedir/10.0.26200'
PE=pe_model()
EPOCH=1700000000
class Capture:
 def __init__(self): self.packets=[]; self.tick=0
 def flow(self,sport=41000,port=80): return Flow(self,sport,port)
 def save(self,path):
  out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for tick,data in self.packets:
   out.extend(struct.pack('<IIII',EPOCH+tick//1000000,tick%1000000,len(data),len(data)));out.extend(data)
  path.write_bytes(out)
class Flow:
 def __init__(self,cap,sport,port):
  self.cap,self.sport,self.port=cap,sport,port;self.cseq,self.sseq=1000,9000
  self.packet(True,2);self.packet(False,18);self.packet(True,16)
 def packet(self,orig,flags,payload=b''):
  src,dst=('192.0.2.10','198.51.100.20') if orig else ('198.51.100.20','192.0.2.10')
  sport,dport=(self.sport,self.port) if orig else (self.port,self.sport)
  seq,ack=(self.cseq,self.sseq) if orig else (self.sseq,self.cseq)
  if flags==2: ack=0
  tcp=struct.pack('!HHIIBBHHH',sport,dport,seq,ack,0x50,flags,65535,0,0)
  pseudo=socket.inet_aton(src)+socket.inet_aton(dst)+struct.pack('!BBH',0,6,len(tcp)+len(payload))
  tcp=tcp[:16]+struct.pack('!H',checksum(pseudo+tcp+payload))+tcp[18:]+payload
  ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),len(self.cap.packets)%65536,0x4000,64,6,0,socket.inet_aton(src),socket.inet_aton(dst))
  ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
  self.cap.packets.append((self.cap.tick,bytes.fromhex('0200000000020200000000010800')+ip+tcp));self.cap.tick+=1000
  adv=len(payload)+bool(flags&2)+bool(flags&1)
  if orig:self.cseq+=adv
  else:self.sseq+=adv
 def request(self,uri='/object.dll',ua=UA,headers=(),split=0,host=b'synthetic.invalid'):
  req=f'GET {uri} HTTP/1.1\r\n'.encode()
  if host is not None:req+=b'Host: '+host+b'\r\n'
  if ua is not None:req+=b'User-Agent: '+ua+b'\r\n'
  for k,v in headers:req+=k.encode()+b': '+v+b'\r\n'
  req+=b'\r\n'
  if split:
   for i in range(0,len(req),split):self.packet(True,24,req[i:i+split]);self.packet(False,16)
  else:self.packet(True,24,req);self.packet(False,16)
 def response(self,body=PE,status=200,headers=(),declared=None,chunked=False,chunk=1024,gap=False,interim=False):
  if interim:self.packet(False,24,b'HTTP/1.1 100 Continue\r\n\r\n');self.packet(True,16)
  msg=f'HTTP/1.1 {status} Model\r\n'.encode()
  if chunked:msg+=b'Transfer-Encoding: chunked\r\n'
  else:msg+=b'Content-Length: '+str(len(body) if declared is None else declared).encode()+b'\r\n'
  for k,v in headers:msg+=k.encode()+b': '+v+b'\r\n'
  self.packet(False,24,msg+b'\r\n');self.packet(True,16)
  data=(f'{len(body):x}\r\n'.encode()+body+b'\r\n0\r\n\r\n') if chunked else body
  for i in range(0,len(data),chunk):
   if gap and i==chunk:self.sseq+=min(chunk,len(data)-i);continue
   self.packet(False,24,data[i:i+chunk]);self.packet(True,16)
 def close(self):
  self.packet(False,17);self.packet(True,16);self.packet(True,17);self.packet(False,16)
