"""SG applicability, definitive address OR matches and indexed one-sided searches."""
import copy
import ipaddress
import logging
import time

import pytest

from backend.services.firewall_configuration import ConfigurationIndex
from backend.services.firewall_path_decisions import decide_policy
from backend.services.firewall_path_check import _query_address_match
from test_firewall_dynamic_packet import topology, service, nat, aws_data, policy
from test_firewall_path_analysis import rule


def publication(tmp_path, groups, allow=True, instance=True):
    snapshots=topology();snapshots['Hub']['natRules']=[nat('fixture publication','#uplink:10','10.42.0.25',inbound='uplink')]
    data=aws_data();eni=data['network_interfaces'][0]
    eni.update(PrivateIpAddress='10.42.0.25',PrivateIpAddresses=[{'PrivateIpAddress':'10.42.0.25'}],Groups=groups)
    if not instance:data['instances']=[]
    data['security_group_rules']=[{'GroupId':'sg-fixture','IsEgress':False,'IpProtocol':'6','FromPort':50000 if allow else 22,'ToPort':50000 if allow else 22,'CidrIpv4':'0.0.0.0/0'}]
    return service(tmp_path,snapshots,data)


@pytest.mark.parametrize('allow,status',[(True,'PASS'),(False,'BLOCK')])
@pytest.mark.parametrize('instance',[True,False])
def test_dnat_final_eni_sg_is_actually_evaluated(tmp_path,allow,status,instance):
    current=publication(tmp_path,[{'GroupId':'sg-fixture'}],allow,instance)
    result=current.check('9.9.9.9','10.43.0.12','TCP',50000)
    assert result['analysisPath'][0]['type']=='dnat'
    step=next(step for step in result['analysisPath'] if step['type']=='aws_sg')
    assert step['status']==status and step['awsSg']['endpoint']['privateIp']=='10.42.0.25'
    assert step['decisionEvidence']['groups'][0]['name']=='fixture'
    if allow:assert step['decisionEvidence']['allows'][0]['fromPort']==50000
    else:assert result['progress']['nodes'][-1]['status']=='NOT_REACHED'


@pytest.mark.parametrize('instance',[True,False])
def test_explicit_empty_sgs_have_no_security_step_in_backend_or_browser(tmp_path,instance):
    from test_firewall_path_layout_browser import path_browser
    result=publication(tmp_path,[],instance=instance).check('9.9.9.9','10.43.0.12','TCP',50000)
    assert result['summary']['status']=='PASS'
    assert not any(step['type']=='aws_sg' for step in result['analysisPath'])
    with path_browser(result) as page:
        path=page.get_by_role('region',name='구성 기준 Network Path')
        assert path.get_by_text('AWS SG Inbound',exact=True).count()==0
        assert path.get_by_text('AWS Network',exact=True).is_visible()


def test_missing_sg_payload_stays_unknown_not_an_implicit_allow(tmp_path):
    current=publication(tmp_path,[{'GroupId':'sg-fixture'}])
    current.configuration.topology.aws_data.pop('security_group_rules')
    result=current.check('9.9.9.9','10.43.0.12','TCP',50000)
    step=next(step for step in result['analysisPath'] if step['type']=='aws_sg')
    assert step['status']=='UNKNOWN' and result['summary']['status']=='UNKNOWN'


def address_row(side, literal='198.51.100.25', cached=False, group=False):
    row=rule('mixed members',source='Any',destination='Any')
    row.update({side+' Object':'mixed' if group else 'host\nunresolved',side+' Resolved':literal,
        '_'+side+' FQDNs':['*.example.test'],'_'+side+' Missing Objects':['unresolved'],
        '_Object Resolution Errors':[side+' FQDN DNS Resolve 실패']})
    data={'rules':[row],'objects':{'host':literal,'mixed':literal},'fqdnObjects':{'unresolved':['*.example.test']},
        'expandedObjectGroups':{'mixed':['host','unresolved']} if group else {},'resolvedFqdnAddresses':{}}
    if cached:data['resolvedFqdnAddresses']={'*.example.test':['203.0.113.5']};row.pop('_'+side+' Missing Objects')
    return ConfigurationIndex(data).ordered_rules[0]


@pytest.mark.parametrize('side',['Source','Destination'])
@pytest.mark.parametrize('group',[True,False])
def test_literal_or_group_member_definitive_match_beats_unrelated_fqdn(side,group):
    row=address_row(side,group=group)
    ip=ipaddress.ip_network('198.51.100.25')
    match=_query_address_match(ip,None,row,side,True)
    assert match['match']=='full' and not match['resolverFailed']
    _,status,_=decide_policy([row],ip,ip,'TCP',443,None,None)
    assert status=='PASS'


def test_unresolved_fqdn_is_unknown_only_when_other_members_cannot_match():
    row=address_row('Destination')
    row.pop('_Destination Missing Objects',None)  # Object exists; only its DNS evidence is unavailable.
    source=ipaddress.ip_network('192.0.2.5');destination=ipaddress.ip_network('203.0.113.50')
    _,status,_=decide_policy([row],source,destination,'TCP',443,None,None)
    assert status=='UNKNOWN'
    assert _query_address_match(None,'node.example.test',row,'Destination',True)['match']=='full'


def test_cached_fqdn_non_match_is_not_an_unresolved_error():
    row=address_row('Destination',cached=True)
    _,status,_=decide_policy([row],ipaddress.ip_network('192.0.2.5'),ipaddress.ip_network('203.0.113.50'),'TCP',443,None,None)
    assert status=='BLOCK'


def test_error_reason_does_not_quote_definitively_matched_side():
    row=address_row('Destination');row.update({'Source Object':'missing-source','Source Resolved':'','_Source Missing Objects':['missing-source']})
    row.pop('_Source Address Index',None)
    _,status,reason=decide_policy([row],ipaddress.ip_network('192.0.2.5'),ipaddress.ip_network('198.51.100.25'),'TCP',443,None,None)
    assert status=='UNKNOWN' and 'Destination FQDN' not in reason


def test_destination_cidr_deduplicates_before_path_and_reuses_memory(tmp_path,monkeypatch):
    from test_firewall_published_index import IndexedOnly
    snapshots=topology();hub=snapshots['Hub']
    hub['objects']={f'destination-{i}':'10.42.0.0/23' for i in range(24)}
    hub['objects']['source-network']='10.41.0.0/23'
    hub['rules']=[]
    for i in range(24):
        row=policy(f'allow-{i}',source='source-network',destination=f'destination-{i}',order=i+1)
        row.update({'Source Resolved':'10.41.0.0/23','Destination Resolved':'10.42.0.0/23','Service':'web','Service Resolved / Protocol / Port':'Protocol: TCP | Destination: 443'})
        hub['rules'].append(row)
    current=service(tmp_path,snapshots)
    for snapshot in snapshots.values():
        for key in ('rules','natRules','routes'):snapshot[key]=IndexedOnly(snapshot[key])
    monkeypatch.setattr(ipaddress.IPv4Network,'hosts',lambda *args:pytest.fail('enumerated CIDR hosts'))
    monkeypatch.setattr(ipaddress.IPv4Network,'__iter__',lambda *args:pytest.fail('enumerated CIDR addresses'))
    measurements=[]
    for destination in ('10.42.0.25','10.42.0.0/24','10.42.0.0/23'):
        result=current.check('',destination,'TCP',None)
        assert result['groups'] and result['metrics']['remaining']==0
        assert result['metrics']['rule_candidates_before_dedup']>=result['metrics']['rule_candidates_after_dedup']
        assert result['metrics']['service_intervals']<100
        measurements.append(result['metrics']['path_calculation_count'])
    assert max(measurements)<=max(1,min(measurements))*4
    repeated=current.check('','10.42.0.0/23','TCP',None)
    assert repeated['metrics']['cache_hit'] and repeated['metrics']['path_cache_hit_count']>0
    assert repeated['metrics']['path_calculation_count']==0


def test_work_limit_failure_logs_bounded_diagnostics(tmp_path,monkeypatch,caplog):
    from backend.services.firewall_operation import OperationProgress
    original=OperationProgress.__init__
    def bounded(self,*args,**kwargs):
        original(self,*args,**kwargs);self.max_work=3
    monkeypatch.setattr(OperationProgress,'__init__',bounded)
    with caplog.at_level(logging.WARNING,'smu.firewall.path'),pytest.raises(TimeoutError):
        service(tmp_path).check('','10.42.0.0/23','TCP',None)
    for key in ('cidr_object_candidates','group_candidates','rule_candidates_before_dedup','rule_candidates_after_dedup','nat_candidates','service_intervals','path_calculation_count','path_cache_hit_count','processed','remaining','elapsed_ms'):
        assert key in caplog.text


def test_literal_interface_alias_or_unresolved_member_is_definitive():
    row=rule('alias mixed',source='Any',destination='#inside\nunresolved')
    row['_Destination FQDNs']=['*.example.test']
    snapshot={'rules':[row],'interfaces':[{'Name':'inside','IP Address':'10.42.0.1','CIDR':'10.42.0.1/24','Zone':'LAN'}]}
    prepared=ConfigurationIndex(snapshot).ordered_rules[0]
    result=_query_address_match(ipaddress.ip_network('10.42.0.1'),None,prepared,'Destination',True)
    assert result['match']=='full' and not result['resolverFailed']


def test_literal_public_ip_continues_aws_private_interface_join(tmp_path):
    snapshots=topology();edge=snapshots['Edge']
    edge['rules'][0].update({'Destination Object':'literal-public\nunresolved','Destination Resolved':'8.8.4.4',
        '_Destination FQDNs':['*.example.test'],'_Object Resolution Errors':['Destination FQDN DNS Resolve 실패']})
    snapshots['Hub']['localServices']=[{'zone':'WAN','protocol':'TCP','port':9876,'service':'configured HTTPS'}]
    result=service(tmp_path,snapshots,aws_data()).check('10.41.0.25','8.8.4.4','TCP',9876)
    first=next(step for step in result['analysisPath'] if step['type']=='firewall')
    assert first['status']=='PASS'
    endpoint=result['endpoints']['destination']
    assert endpoint['aws']['private_ip']=='10.43.0.2' and endpoint['owner']['interface']=='uplink' and endpoint['owner']['zone']=='WAN'
    assert any(step['type']=='firewall_local' for step in result['analysisPath'])
    assert 'FQDN' not in result['summary']['primaryReason']


def test_unresolvable_input_fqdn_remains_unknown_without_live_dns(tmp_path,monkeypatch):
    import backend.services.firewall_path_check as module
    monkeypatch.setattr(module,'resolve_fqdn',lambda *args:pytest.fail('live DNS during analysis'))
    result=service(tmp_path).check('10.41.0.25','missing.example.test','TCP',443)
    assert result['summary']['status']=='UNKNOWN'


def test_unidentified_aws_owner_is_a_resolver_error_not_a_fabricated_sg(tmp_path):
    from backend.services.firewall_path_analysis import PathAnalysis
    from backend.services.firewall_packet import DynamicPathBuilder,PacketContext
    current=service(tmp_path);builder=DynamicPathBuilder(PathAnalysis(current))
    source=ipaddress.ip_network('10.41.0.25');destination=ipaddress.ip_network('10.42.0.25')
    context=PacketContext(source,destination,source,destination,'TCP',443,None)
    assert not builder.aws_control('Inbound',{'state':'UNKNOWN','reason':'Ambiguous fixture IP ownership'},source,context)
    assert builder.steps[0]['type']=='topology' and builder.steps[0]['status']=='UNKNOWN'
    assert not any(step['type']=='aws_sg' for step in builder.steps)
