import importlib.util,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
MODULE=Path(__file__).with_name('build_suricata_feed.py')
spec=importlib.util.spec_from_file_location('feed_builder',MODULE);assert spec is not None and spec.loader is not None;builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
def rule(sid):return f'alert tcp any any -> any any (msg:"HUNTING: fixture"; content:"inert"; sid:{sid}; rev:1;)'
class FeedDisabledRules(unittest.TestCase):
 def render(self,source,count,enabled=None,disabled=None):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);src=root/'source.rules';policy=root/'policy.json';lic=root/'LICENSE';src.write_text(source);lic.write_text('fixture license\n');p={'sid_start':9955000,'sid_end':9959999,'rule_count':count,'status':'fixture'}
   if enabled is not None:p['enabled_rule_count']=enabled
   if disabled is not None:p['disabled_rule_count']=disabled
   policy.write_text(json.dumps(p))
   with patch.multiple(builder,SOURCE=src,POLICY=policy,LICENSE=lic):return builder.render()
 def test_preserves_disabled_member_and_status(self):
  source=rule(9955000)+'\n# '+rule(9955011)+'\n'
  try:output,_,rows=self.render(source,2,1,1)
  except SystemExit as e:self.fail('Disabled member was discarded: '+str(e))
  self.assertIn(('# '+rule(9955011)).encode(),output);self.assertEqual([(r['sid'],r['default_enabled']) for r in rows],[(9955000,True),(9955011,False)])
 def test_duplicate_active_and_disabled_sid_rejected(self):
  with self.assertRaises(SystemExit):self.render(rule(9955000)+'\n# '+rule(9955000)+'\n',1)
 def test_disabled_allocation_is_checked(self):
  with self.assertRaises(SystemExit):self.render(rule(9955000)+'\n# '+rule(1000212)+'\n',1)
 def test_enabled_count_is_enforced(self):
  with self.assertRaises(SystemExit):self.render(rule(9955000)+'\n',1,0,1)
 def test_ordinary_comments_remain_comments(self):
  output,_,rows=self.render('# Notes about defaults\n'+rule(9955000)+'\n',1,1,0);self.assertEqual(len(rows),1);self.assertIn(rule(9955000).encode(),output)
 def test_receipt_accepts_explicit_disabled_rex_controls(self):
  import hashlib,subprocess,sys
  # Isolated validator-unit records; actual engine receipts are produced separately.
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);(root/'tools').mkdir();(root/'feed/suricata').mkdir(parents=True);script=root/'tools/check_feed_acceptance.py';script.write_bytes(MODULE.with_name('check_feed_acceptance.py').read_bytes());feed=b'# validator unit fixture\n';(root/'feed/suricata/pb22.rules').write_bytes(feed);receipt=json.loads((builder.ROOT/'feed/validation-results.json').read_text());receipt['rule_sha256']=hashlib.sha256(feed).hexdigest();receipt['runs']=[r for r in receipt['runs'] if not r['name'].startswith('rex-default-')]
   for name in ['rex-default-positive','rex-default-extra-header','rex-default-benign']:receipt['runs'].append({'name':name,'ok':True,'diagnostics':'(none)','rules_enabled_count':6,'sid_counts':{}})
   (root/'feed/validation-results.json').write_text(json.dumps(receipt));result=subprocess.run([sys.executable,'-B',str(script)],capture_output=True,text=True);self.assertEqual(result.returncode,0,result.stderr)
if __name__=='__main__':unittest.main(verbosity=2)
