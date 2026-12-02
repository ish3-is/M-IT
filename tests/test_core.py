import unittest
from dualshield.core import *
class Fake:
    def __init__(self,*responses): self.responses=list(responses); self.calls=[]
    def request(self,*a,**kw): self.calls.append((a,kw)); return self.responses.pop(0)
class Tests(unittest.TestCase):
    def test_http_rejected(self):
        with self.assertRaises(ValueError): Client('http://example.invalid')
    def test_embedded_secret_rejected(self):
        with self.assertRaises(ValueError): Client('https://u:p@example.invalid')
    def test_wazuh(self):
        f=Fake({'hits':{'hits':[{'_index':'a','_id':'b','_source':{'timestamp':'2026-01-01','rule':{'level':10,'description':'test'},'agent':{'name':'host'}}}]}})
        self.assertEqual(wazuh(f,'u','p')[0].event_id,'a:b')
        self.assertEqual(f.calls[0][0][0],'/wazuh-alerts*/_search')
    def test_wazuh_partial(self):
        with self.assertRaises(ValueError): wazuh(Fake({'timed_out':True}),'u','p')
    def test_zabbix(self):
        f=Fake({'result':[{'eventid':'1','objectid':'2','severity':'4','clock':'1','name':'down'}]})
        self.assertEqual(zabbix(f,'token')[0].asset,'trigger:2')
        self.assertEqual(f.calls[0][0][1]['method'],'problem.get')
    def test_zabbix_error(self):
        with self.assertRaises(ValueError): zabbix(Fake({'error':{}}),'x')
    def test_glpi(self):
        f=Fake({'session_token':'x'},[{'id':1,'status':2,'content':'private'}],True)
        self.assertEqual(glpi(f,'a','u'),[{'id':1,'status':2}]); self.assertEqual(f.calls[-1][0][0],'/killSession')
    def test_dedup(self): self.assertEqual(len(dedup(sample()*2)),2)
    def test_escape(self):
        e=Event('x','1','h',1,'<script>alert(1)</script>','now','alert')
        self.assertNotIn('<script>',report([e],[],{},'demo'))
if __name__=='__main__': unittest.main()
