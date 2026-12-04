import json
import pytest
from backend.services.firewall_configuration_diff import ConfigurationDiff
from backend.services.firewall_path_analysis import _summary


def save(root,generation,fw,aws):
 p=root/'generations'/generation;p.mkdir(parents=True)
 (p/'metadata.json').write_text(json.dumps({'status':'success','last_successful_refresh':generation}))
 (p/'seoul.json').write_text(json.dumps(fw))
 (p/'aws_network.json').write_text(json.dumps(aws))


def test_snapshot_diff_entities_fields_and_no_invented_impact(tmp_path):
 old={'rules':[{'Rule ID':'1','Name':'rule','Service':'TCP/443'}],'natRules':[{'Name':'nat','Destination':'10.0.0.1'}],'routes':[{'Name':'old'}],'interfaces':[{'Name':'PortA','Zone':'LAN'}],'aliases':[{'Name':'alias','IPAddress':'10.0.0.1'}]}
 new={'rules':[{'Rule ID':'1','Name':'rule','Service':'TCP/443, TCP/50000'}],'natRules':[{'Name':'nat','Destination':'10.0.0.2'}],'routes':[{'Name':'new'}],'interfaces':[{'Name':'PortA','Zone':'WAN'}],'aliases':[{'Name':'alias','IPAddress':'10.0.0.2'}]}
 save(tmp_path,'old',old,{'security_groups':[{'GroupId':'sg-test','Description':'before'}]});save(tmp_path,'new',new,{'security_groups':[{'GroupId':'sg-test','Description':'after'}]})
 diff=ConfigurationDiff(tmp_path).compare('old','new')
 assert {r['change'] for r in diff['changes']}=={'ADDED','REMOVED','MODIFIED'}
 assert {r['entity'] for r in diff['changes']}=={'Firewall Rule','NAT','Route','Interface','Interface Alias','AWS Security Group'}
 rule=next(r for r in diff['changes'] if r['entity']=='Firewall Rule')
 assert rule['fields']==[{'field':'Service','before':'TCP/443','after':'TCP/443, TCP/50000'}]
 assert rule['pathHints']=={'Service':'TCP/443, TCP/50000'}
 with pytest.raises(ValueError):ConfigurationDiff(tmp_path).compare('../bad','new')


def test_first_actual_failure_cause_does_not_invent_rule():
 steps=[{'status':'PASS','label':'Source','reason':'ok'},{'status':'UNKNOWN','label':'Route','reason':'Route 미수집'},{'status':'BLOCK','label':'AWS SG Inbound','reason':'허용 규칙 없음'}]
 value=_summary(steps,'source','destination','TCP',443,[])
 assert 'Route 미수집' in value['causeSummary'] and 'Rule #' not in value['causeSummary']
 assert 'Configuration' in _summary([{'status':'PASS','label':'Destination','reason':'ok'}],'s','d','TCP',443,[])['causeSummary']


def test_static_route_without_name_reports_gateway_field_modification(tmp_path):
 old={'routes':[{'destination':'192.0.2.0','netmask':'255.255.255.0','gateway':'198.51.100.1','interface':'PortA'}]}
 new={'routes':[{'destination':'192.0.2.0','netmask':'255.255.255.0','gateway':'198.51.100.2','interface':'PortA'}]}
 save(tmp_path,'a',old,{});save(tmp_path,'b',new,{})
 changes=ConfigurationDiff(tmp_path).compare('a','b')['changes']
 assert len(changes)==1 and changes[0]['change']=='MODIFIED'
 assert changes[0]['fields']==[{'field':'gateway','before':'198.51.100.1','after':'198.51.100.2'}]


def test_cause_uses_real_firewall_zone_service_and_known_order():
 steps=[{'status':'PASS','label':'Source','reason':'ok'},{'status':'BLOCK','label':'Cloud Firewall','firewall':'Cloud','ingressZone':'VPN','egressZone':'LAN','reason':'일치하는 Rule에 의해 차단','matchedRule':{'rule':'Drop policy','position':127}}]
 cause=_summary(steps,'s','d','TCP',443,[])['causeSummary']
 assert all(value in cause for value in ('Cloud','VPN → LAN','TCP/443','Drop policy','#127'))
 steps=[{'status':'PASS','label':'Cloud Firewall','reason':'ok'},{'status':'BLOCK','label':'AWS SG Inbound','reason':'허용 규칙 없음'}]
 cause=_summary(steps,'s','d','TCP',50000,[])['causeSummary']
 assert 'AWS SG Inbound' in cause and 'TCP/50000' in cause
