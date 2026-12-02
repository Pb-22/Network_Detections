"""Reject altered copies of actual replay logs without changing the originals."""
import json,pathlib,shutil

def exercise(case,original,stdout,destination,validator):
 destination.mkdir()
 names=['uid','fuid','uri','agent','bytes','budget']
 for name in names:
  out=destination/name;out.mkdir()
  for file in ['notice.log','http.log','files.log']:shutil.copyfile(original/file,out/file)
  text=stdout;notes=[json.loads(s) for s in (out/'notice.log').read_text().splitlines()]
  if name=='uid':notes[0]['uid']='wrong-uid'
  elif name=='fuid':notes[0]['fuid']='wrong-fuid'
  elif name=='budget':
   old=next(line for line in text.splitlines() if line.startswith('HEALTH '));health=json.loads(old[7:]);health['active_contexts']=99;text=text.replace(old,'HEALTH '+json.dumps(health))
  else:
   data=dict(s.split('=',1) for s in notes[0]['sub'].split(';'))
   if name=='uri':data['uri_hex']=b'/wrong-object.dll'.hex()
   elif name=='agent':data['user_agent_hex']=b'ordinary-client'.hex()
   else:data['observed_bytes']=data['declared_bytes']='900'
   notes[0]['sub']=';'.join(k+'='+v for k,v in data.items())
  (out/'notice.log').write_text(''.join(json.dumps(n)+'\n' for n in notes))
  try:validator(case,out,text)
  except (AssertionError,KeyError,ValueError):continue
  raise AssertionError('Oracle accepted altered '+name+' evidence')
 return len(names)
