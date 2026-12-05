import copy
import json
import subprocess
import sys
import unittest
from hl_order_wire_check import Checker, validate_meta, validate_envelope

NOW = 1700000000000
CLOID = '0x' + '1'*32
ADDR = '0x' + '2'*40
META = {'perps':[{'name':'AAA','szDecimals':3},{'name':'BBB','szDecimals':1}], 'spot':[{'name':'SPOT1/USDC','szDecimals':2}]}


def order(**kw):
    return dict({'a':0,'b':True,'p':'1.23','s':'1','r':False,'t':{'limit':{'tif':'Alo'}}}, **kw)


def request(action, **kw):
    return dict({'id':'x','signer':'s','action':action,'nonce':NOW}, **kw)


def check(action, meta=META, **kw):
    data = {'now_ms':NOW,'signers':{'s':[]},'requests':[]}
    return Checker(meta,data).check(request(action, **kw))


def findings(result, check_id, severity='error'):
    return [f for f in result['findings'] if f['check'] == check_id and f['severity'] == severity]


def oa(o): return {'type':'order','orders':[o],'grouping':'na'}


def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'hl_order_wire_check', *args], capture_output=True, text=True, env={'PYTHONDONTWRITEBYTECODE':'1'})


class Tests(unittest.TestCase):
    def test_perp_price_grid_doc_examples(self):
        for decimals, values in [(0, [('1234.5',0),('1234.56',1),('0.001234',0),('0.0012345',1),('123456',0),('12345.6',1),('123.4567891',2)]), (1,[('0.01234',0),('0.012345',1)])]:
            meta = {'perps':[{'name':'AAA','szDecimals':decimals}], 'spot':[]}
            for price, count in values:
                with self.subTest(price=price, decimals=decimals): self.assertEqual(len(findings(check(oa(order(p=price)),meta), 'grid')), count)

    def test_spot_price_grid_doc_examples(self):
        for n in range(4):
            meta = {'perps':[], 'spot':[{'name':'SPOT1/USDC','szDecimals':n}]}
            self.assertEqual(bool(findings(check(oa(order(a=10000,p='0.0001234')),meta),'grid')), n >= 2)
        for sz in (7, 8):
            meta = {'perps': [], 'spot': [{'name': 'SPOT8/USDC', 'szDecimals': sz}]}
            validate_meta(meta)
            self.assertFalse(findings(check(oa(order(a=10000, p='12', s='0.' + '0' * (sz - 1) + '1')), meta), 'grid'))
        with self.assertRaises(ValueError):
            validate_meta({'perps': [{'name': 'AAA', 'szDecimals': 7}], 'spot': []})
        with self.assertRaises(ValueError):
            validate_meta({'perps': [], 'spot': [{'name': 'SPOT9/USDC', 'szDecimals': 9}]})

    def test_size_decimal_grid(self):
        for size, bad in [('1.001',False),('1.0001',True),('1234567',False)]: self.assertEqual(bool(findings(check(oa(order(s=size))),'grid')),bad)

    def test_wire_number_text_form(self):
        for value in ['100','1891.4','0.00000001','1'*35,'1.10','100.0','-0','0','0.0','1e-8','.5','5.','+1','01','100' + chr(10)]:
            result = check(oa(order(a=110000,p=value)))
            self.assertEqual(bool(findings(result,'grid')), value not in ['100','1891.4','0.00000001','1'*35], value)

    def test_trigger_px_checked_like_price(self):
        for value,bad in [('123456',False),('1.10',True),('0.0001',True)]:
            o=order(t={'trigger':{'isMarket':True,'triggerPx':value,'tpsl':'tp'}})
            self.assertEqual(bool(findings(check(oa(o)),'grid')),bad)

    def test_asset_number_resolution(self):
        for asset,severity in [(1,None),(2,'error'),(10000,None),(10001,'error'),(5000,'error'),(-1,'error'),(110000,'info'),(100000010,'info')]:
            result=check(oa(order(a=asset,p='1.00001')))
            asset_findings=[f for f in result['findings'] if f['field'].endswith('.a') and f['check']=='grid']
            self.assertEqual(asset_findings[0]['severity'] if asset_findings else None,severity)
        self.assertEqual(len(findings(check(oa(order(a=0,p='1.00001',s='1.0001'))),'grid')), 3)
        for asset in [110000, 100000010]:
            result = check(oa(order(a=asset,p='1.00001',s='1.0001')))
            self.assertFalse(findings(result, 'grid'))
            self.assertEqual(len(findings(result, 'grid', 'info')), 1)
        for action in [{'type':'cancel','cancels':[{'a':2,'o':1}]},{'type':'cancelByCloid','cancels':[{'asset':2,'cloid':CLOID}]}]: self.assertTrue(findings(check(action),'grid'))

    def test_shape_cloid_and_addresses(self):
        for c,bad in [(CLOID,False),('0x'+'1'*31,True),('1'*32,True),(CLOID+chr(10),True)]: self.assertEqual(bool(findings(check(oa(order(c=c))),'shape')),bad)
        for address,bad in [(ADDR,False),('0x'+'g'*40,True),(ADDR+'\n',True)]:
            action=oa(order()); action['builder']={'b':address,'f':0}
            self.assertEqual(bool(findings(check(action,vaultAddress=address),'shape')),bad)

    def test_shape_order_and_enums(self):
        for tif in ['Alo','Ioc','Gtc','GTC']:
            self.assertEqual(bool(findings(check(oa(order(t={'limit':{'tif':tif}}))),'shape')), tif=='GTC')
        for tpsl in ['tp','sl','bad']:
            self.assertEqual(bool(findings(check(oa(order(t={'trigger':{'isMarket':True,'triggerPx':'1','tpsl':tpsl}}))),'shape')),tpsl=='bad')
        for grouping in ['na','normalTpsl','positionTpsl','bad']:
            a=oa(order()); a['grouping']=grouping
            self.assertEqual(bool(findings(check(a),'shape')),grouping=='bad')
        for t in [{},{'limit':{},'trigger':{}}]: self.assertTrue(findings(check(oa(order(t=t))),'shape'))
        for a in [oa(order(a=True)), {'type':'order','orders':[],'grouping':'na'}, {'type':'unknown'}, {'type':'order','orders':[order()]}, dict(oa(order()),extra=1), oa(order(c=None)), dict(oa(order()),builder=None), {'type':'cancel','cancels':[{'a':0,'o':1}],'f':None}, {'type':'modify','oid':1,'order':order(),'a':None}, {'type':'scheduleCancel','time':None}]: self.assertTrue(findings(check(a),'shape'),a)
        for kw in [{'vaultAddress':None},{'expiresAfter':None}]: self.assertTrue(findings(check(oa(order()),**kw),'shape'))
        self.assertTrue(findings(check(dict(oa(order()),builder={'b':ADDR,'f':True})),'shape'))

    def test_shape_builder_rules(self):
        def result(builder): return findings(check(dict(oa(order()),builder=builder)),'shape')
        self.assertFalse(result({'b':ADDR,'f':0,'s':[]}))
        self.assertTrue(result({'b':ADDR,'f':-1}))
        self.assertTrue(result({'b':ADDR,'f':0,'s':[{'b':ADDR,'s':1}]*6}))
        for share,bad in [(100000,False),(100001,True),(0,True)]: self.assertEqual(bool(result({'b':ADDR,'f':0,'s':[{'b':ADDR,'s':share}]})),bad)
        self.assertTrue(result({'b':ADDR,'f':0,'s':None}))

    def test_shape_cancel_modify_batch_schedule(self):
        actions=[{'type':'cancel','cancels':[{'a':0,'o':1}]},{'type':'cancelByCloid','cancels':[{'asset':0,'cloid':CLOID}]},{'type':'modify','oid':1,'order':order()},{'type':'modify','oid':CLOID,'order':order()},{'type':'batchModify','modifies':[{'oid':1,'order':order()}]},{'type':'scheduleCancel'},{'type':'scheduleCancel','time':NOW+5000}]
        for a in actions: self.assertFalse(findings(check(a),'shape'),a)
        for a in [{'type':'cancel','cancels':[{'a':0,'o':-1}]},{'type':'cancel','cancels':[]},{'type':'modify','oid':-1,'order':order()},{'type':'batchModify','modifies':[]},{'type':'scheduleCancel','time':'1'}]: self.assertTrue(findings(check(a),'shape'))
        for kw in [{'expiresAfter':'1'},{'extra':1}]: self.assertTrue(findings(check(actions[0],**kw),'shape'))

    def test_flags_cancel_and_modify(self):
        for typ,item in [('cancel',{'a':0,'o':1}),('cancelByCloid',{'asset':0,'cloid':CLOID})]:
            for flag in [False,True,None]:
                a={'type':typ,'cancels':[item],'f':flag}; result=check(a)
                self.assertEqual(bool(findings(result,'flags')),flag is False)
                self.assertEqual(bool(findings(result,'shape')),flag is None)
        for typ in ['modify','batchModify']:
            for t,expected in [({'limit':{'tif':'Ioc'}},'error'),({'trigger':{'isMarket':True,'triggerPx':'1','tpsl':'tp'}},'error'),({'limit':{'tif':'Gtc'}},'info'),({'limit':{'tif':'Alo'}},None)]:
                replacement={'oid':1,'order':order(t=t)}
                a=dict({'type':typ},**(replacement if typ=='modify' else {'modifies':[replacement]}))
                fs=[f for f in check(a)['findings'] if f['check']=='flags']
                self.assertEqual(fs[0]['severity'] if fs else None,expected)
                self.assertFalse(findings(check(dict(a,a=True)),'flags'))
                self.assertEqual(len(findings(check(dict(a,a=False)),'flags')),1)
                self.assertFalse(findings(check(dict(a,a=None)),'flags'))
                self.assertTrue(findings(check(dict(a,a=None)),'shape'))

    def test_nonce_window_and_top_100(self):
        for n,bad in [(NOW-172800000,True),(NOW-172799999,False),(NOW+86400000,True),(NOW+86399999,False)]: self.assertEqual(bool(findings(check({'type':'scheduleCancel'},nonce=n),'nonce')),bad)
        data={'now_ms':NOW,'signers':{'s':list(range(NOW-200,NOW,2))},'requests':[]}
        for n,bad in [(NOW-51,False),(NOW-200,True),(NOW-201,True)]: self.assertEqual(bool(findings(Checker(META,data).check(request({'type':'scheduleCancel'},nonce=n)),'nonce')),bad)
        c = Checker(META, data)
        self.assertEqual(c.check(request({'type': 'scheduleCancel'}, nonce=NOW))['verdict'], 'ok')
        self.assertTrue(findings(c.check(request({'type': 'scheduleCancel'}, nonce=NOW - 199)), 'nonce'))
        data['signers']['s']=[NOW-100]; self.assertFalse(findings(Checker(META,data).check(request({'type':'scheduleCancel'},nonce=NOW-200)),'nonce'))

    def test_nonce_duplicate_in_file_and_per_file_isolation(self):
        data={'now_ms':NOW,'signers':{'s':[]},'requests':[]}; c=Checker(META,data); r=request({'type':'scheduleCancel'})
        self.assertFalse(findings(c.check(r),'nonce')); self.assertTrue(findings(c.check(r),'nonce')); self.assertFalse(findings(Checker(META,data).check(r),'nonce'))
        # Same signer and nonce across two separate CLI files must stay isolated.
        two=cli('--json','--meta','samples/meta.json','samples/valid.json','samples/valid.json')
        self.assertEqual(two.returncode,0); payload=json.loads(two.stdout)
        self.assertEqual(payload['summary'],{'files':2,'requests':10,'ok':10,'fail':0,'errors':0,'infos':0})
        self.assertEqual([f['file'] for f in payload['files']],['samples/valid.json','samples/valid.json'])

    def test_expiry_and_schedule_cancel(self):
        for expiry,severity in [(NOW-1,'error'),(NOW,'info'),(NOW+1,None)]:
            result=check({'type':'scheduleCancel'},expiresAfter=expiry); fs=[f for f in result['findings'] if f['check']=='nonce']
            self.assertEqual(fs[0]['severity'] if fs else None,severity)
            if severity=='info': self.assertEqual(result['verdict'],'ok')
        for t,bad in [(NOW+4999,True),(NOW+5000,False)]: self.assertEqual(bool(findings(check({'type':'scheduleCancel','time':t}),'nonce')),bad)
        self.assertFalse(findings(check({'type':'scheduleCancel'}),'nonce'))

    def test_cli_samples_text_and_json(self):
        args=['--meta','samples/meta.json']; r=cli(*args,'samples/valid.json')
        self.assertEqual(r.returncode,0); self.assertEqual(r.stdout,''.join('samples/valid.json:'+i+' verdict: ok\n' for i in ['req-order','req-cancel','req-cancel-cloid','req-modify','req-schedule']))
        r=cli(*args,'samples/bad.json'); self.assertEqual(r.returncode,1)
        for name in ['grid','shape','flags','nonce']: self.assertIn(name+' error:',r.stdout)
        r=cli('--json',*args,'samples/valid.json'); data=json.loads(r.stdout)
        self.assertEqual(set(data.keys()),{'files','summary'})
        self.assertEqual(data['summary'],{'files':1,'requests':5,'ok':5,'fail':0,'errors':0,'infos':0})
        self.assertEqual(data['files'][0]['file'],'samples/valid.json')
        self.assertEqual(set(data['files'][0].keys()),{'file','requests'})
        for req in data['files'][0]['requests']:
            self.assertEqual(set(req.keys()),{'id','verdict','findings'})
            self.assertEqual((req['verdict'],req['findings']),('ok',[]))
        r=cli('--json',*args,'samples/bad.json'); self.assertEqual(r.returncode,1); bad=json.loads(r.stdout)
        self.assertEqual(set(bad.keys()),{'files','summary'})
        self.assertEqual(bad['files'][0]['file'],'samples/bad.json')
        all_findings=[f for req in bad['files'][0]['requests'] for f in req['findings']]
        self.assertEqual(bad['summary']['files'],1)
        self.assertEqual(bad['summary']['requests'],len(bad['files'][0]['requests']))
        self.assertEqual(bad['summary']['errors'],sum(f['severity']=='error' for f in all_findings))
        self.assertEqual(bad['summary']['infos'],sum(f['severity']=='info' for f in all_findings))
        self.assertEqual(bad['summary']['fail'],sum(req['verdict']=='fail' for req in bad['files'][0]['requests']))
        self.assertEqual(bad['summary']['ok'],sum(req['verdict']=='ok' for req in bad['files'][0]['requests']))
        self.assertGreater(len(all_findings),0)
        for f in all_findings:
            self.assertEqual(set(f.keys()),{'check','severity','field','message'})
            self.assertIn(f['check'],{'shape','grid','flags','nonce'})
            self.assertIn(f['severity'],{'error','info'})
        r=cli('--json',*args,'tests/fixtures/info.json'); self.assertEqual(r.returncode,0)
        info=json.loads(r.stdout); self.assertEqual(info['summary']['infos'],1); self.assertEqual(info['files'][0]['requests'][0]['verdict'],'ok')
        self.assertEqual(set(info['files'][0]['requests'][0]['findings'][0].keys()),{'check','severity','field','message'})
        result=check({'type':'modify','oid':1,'order':order(t={'limit':{'tif':'Gtc'}})})
        self.assertEqual(result['verdict'],'ok'); self.assertTrue(findings(result,'flags','info'))

    def test_cli_missing_options_and_exit_2_errors(self):
        for args in [[],['samples/valid.json'],['--meta','samples/meta.json'],['--unknown','--meta','samples/meta.json','samples/valid.json'],['--met','samples/meta.json','samples/valid.json'],['--meta','samples/meta.json','missing.json'],*([['--meta','samples/meta.json',f'tests/fixtures/{f}'] for f in ['invalid.json','nonstandard-json.json','missing-now.json','unknown-signer.json']]),['--meta','tests/fixtures/bad-meta.json','samples/valid.json'],['--meta','samples/meta.json','samples/valid.json','tests/fixtures/invalid.json']]:
            r=cli(*args); self.assertEqual(r.returncode,2,args); self.assertTrue(r.stderr); self.assertEqual(r.stdout,'')
        with self.assertRaises(ValueError): validate_meta({'perps':[{'name':'AAA','szDecimals':True}],'spot':[]})
        with self.assertRaises(ValueError): validate_envelope({'now_ms':True,'signers':{},'requests':[]})


if __name__ == '__main__': unittest.main()
