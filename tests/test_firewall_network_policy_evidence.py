"""Policy-independent topology and readable evidence from synthetic configuration."""
import copy

import pytest

from test_firewall_dynamic_packet import topology,service,policy,nat,aws_data
from backend.services.firewall_network_view import network_signature


def port_rule(name,port,action='Accept',order=1):
    row=policy(name,action,source='10.41.0.0/24',destination='10.42.0.0/24',order=order)
    row.update({'Source Zone':'VPN','Destination Zone':'LAN','Service':f'SVC_{port}',
        'Service Resolved / Protocol / Port':f'Protocol: TCP | Destination: {port}'})
    return row


def configured(tmp_path):
    snapshots=topology();snapshots['Hub']['rules']=[port_rule('SSH allow',22),policy('rest drop','Drop',order=2)]
    snapshots['Hub']['rules'][1].update({'Source Zone':'VPN','Destination Zone':'LAN'})
    data=aws_data();eni=data['network_interfaces'][0]
    eni['PrivateIpAddress']='10.42.0.25';eni['PrivateIpAddresses']=[{'PrivateIpAddress':'10.42.0.25'}]
    data['security_group_rules']=[{'GroupId':'sg-fixture','IsEgress':False,'IpProtocol':'6','FromPort':3389,'ToPort':3389,'CidrIpv4':'10.41.0.0/24'}]
    return service(tmp_path,snapshots,data)


def test_same_addresses_keep_network_geometry_despite_different_policy_stops(tmp_path):
    current=configured(tmp_path)
    ssh=current.check('10.41.0.25','10.42.0.25','TCP',22)
    https=current.check('10.41.0.25','10.42.0.25','TCP',443)
    any_port=current.check('10.41.0.25','10.42.0.25','TCP',None)
    assert ssh['summary']['blockedAt']!=https['summary']['blockedAt']
    assert network_signature(ssh['networkPath'])==network_signature(https['networkPath'])==network_signature(any_port['networkPath'])
    assert any(hop.get('firewall')=='Hub' for hop in https['networkPath']['hops'])
    assert any(step['type']=='aws_sg' for step in ssh['analysisPath'])
    assert not any(step['type']=='aws_sg' for step in https['analysisPath'])
    assert any_port['analysisPath']==[] and any_port['policyDecisions']==[]
    assert any_port['summary']['matchedRule'] is None
    assert '표시 경로: TCP' not in any_port['pathContext']
    assert any_port['serviceVariants'] and not any_port['networkPathVariants']
    assert any_port['forwardPath']['status']=='SERVICE_VARIANTS'


def test_common_network_planner_never_evaluates_downstream_policy_after_a_block(tmp_path,monkeypatch):
    snapshots=topology();snapshots['Edge']['rules']=[policy('edge drop','Drop')]
    current=service(tmp_path,snapshots)
    from backend.services.firewall_path_analysis import PathAnalysis
    original=PathAnalysis.decide_policy;seen=[]
    def evaluated(self,rows,*args,**kwargs):
        seen.extend(row['Rule Name'] for row in rows)
        return original(self,rows,*args,**kwargs)
    monkeypatch.setattr(PathAnalysis,'decide_policy',evaluated)
    result=current.check('10.41.0.25','10.42.0.25','TCP',443)
    assert seen==['edge drop']
    assert result['analysisPath'][0]['status']=='BLOCK'
    assert result['networkPath']['complete']
    assert any(hop.get('firewall')=='Hub' for hop in result['networkPath']['hops'])


def test_service_dnat_is_an_explicit_network_branch(tmp_path):
    snapshots=topology();hub=snapshots['Hub']
    hub['services']={'published':'Protocol: TCP | Destination: 50000'}
    hub['natRules']=[nat('port publication','#uplink:10','10.42.0.25',inbound='uplink',service='published')]
    current=service(tmp_path,snapshots)
    result=current.check('9.9.9.9','10.43.0.12','TCP',None)
    assert result['networkPath'] is None and len(result['networkPathVariants'])==2
    assert all(value['cause']=='service_nat' for value in result['networkPathVariants'])
    assert all('서비스 조건' in value['reason'] for value in result['networkPathVariants'])
    ports=[case for case in result['serviceResults'] if case['fromPort']<=50000<=case['toPort']]
    assert ports[0]['networkPath']['resolvedDestination']=='10.42.0.25/32'
    other=next(case for case in result['serviceResults'] if case['fromPort']==1)
    assert not any(step['type'] in {'dnat','snat'} for step in other['analysisPath'])


def test_allow_drop_evidence_current_flow_objects_services_and_verified_order(tmp_path):
    current=configured(tmp_path)
    for port,rule,action in [(22,'SSH allow','Accept'),(443,'rest drop','Drop')]:
        result=current.check('10.41.0.25','10.42.0.25','TCP',port)
        step=next(step for step in result['analysisPath'] if step.get('firewall')=='Hub' and step['type']=='firewall')
        evidence=step['decisionEvidence']
        assert evidence['rule']['name']==rule and evidence['rule']['action']==action
        assert evidence['rule']['firstMatchVerified']
        assert evidence['flow']['port']==port
        assert evidence['conditions']['sourceZone']['query']=='VPN'
        assert evidence['conditions']['destinationZone']['query']=='LAN'
        assert evidence['interfaces']=={'ingress':'xfrm17','egress':'inside'}
        assert evidence['conditions']['source']['matchedMembers']
        assert evidence['conditions']['destination']['matchedMembers']
        assert evidence['conditions']['service']['matchedMembers']


def test_no_order_or_unresolved_rule_never_claims_first_match(tmp_path):
    snapshots=topology();row=policy('unordered drop','Drop');row.pop('_Rule Position')
    snapshots['Edge']['rules']=[row]
    result=service(tmp_path,snapshots).check('10.41.0.25','10.42.0.25','TCP',443)
    evidence=result['analysisPath'][0]['decisionEvidence']
    assert not evidence['rule']['firstMatchVerified']
    assert '확정하지' in evidence['conclusion']


def test_group_evidence_lists_only_actual_members_as_matches(tmp_path):
    snapshots=topology();hub=snapshots['Hub']
    row=port_rule('group allow',22);row.update({'Source Object':'OFFICES','Source Resolved':'10.41.0.0/24\n192.0.2.0/24','Service':'ADMIN','Service Resolved / Protocol / Port':'Protocol: TCP | Destination: 22\nProtocol: TCP | Destination: 443'})
    hub['rules']=[row];hub['objects']={'OFFICES':'10.41.0.0/24\n192.0.2.0/24','Local office':'10.41.0.0/24','Other office':'192.0.2.0/24'}
    hub['expandedObjectGroups']={'OFFICES':['Local office','Other office']}
    hub['expandedServiceGroups']={'ADMIN':['SSH','HTTPS']};hub['services']={'SSH':'Protocol: TCP | Destination: 22','HTTPS':'Protocol: TCP | Destination: 443'}
    current=service(tmp_path,snapshots)
    result=current.check('10.41.0.25','10.42.0.25','TCP',22)
    evidence=next(step for step in result['analysisPath'] if step.get('firewall')=='Hub' and step['type']=='firewall')['decisionEvidence']
    assert evidence['conditions']['source']['memberCount']==2
    assert [member['name'] for member in evidence['conditions']['source']['matchedMembers']]==['Local office']
    assert [member['name'] for member in evidence['conditions']['service']['matchedMembers']]==['SSH']
    any_port=current.check('10.41.0.25','10.42.0.25','TCP',None)
    group=next(group for group in any_port['serviceVariants'] if any(r['fromPort']<=22<=r['toPort'] for r in group['ranges']))
    step=next(step for step in group['result']['analysisPath'] if step.get('firewall')=='Hub' and step['type']=='firewall')
    assert {member['name'] for member in step['decisionEvidence']['conditions']['service']['matchedMembers']}=={'SSH','HTTPS'}


def test_actual_nat_and_sg_have_readable_evidence(tmp_path):
    snapshots=topology();snapshots['Hub']['natRules']=[nat('publication','#uplink:10','10.42.0.25',inbound='uplink')]
    current=service(tmp_path,snapshots)
    result=current.check('9.9.9.9','10.43.0.12','TCP',443)
    evidence=next(step for step in result['analysisPath'] if step['type']=='dnat')['decisionEvidence']
    assert evidence['conditions']['destination']['matchType']=='interface_alias'
    assert evidence['conditions']['destination']['matchedMembers'][0]['resolved']==['10.43.0.12']
    assert evidence['translation']['translated']=='10.42.0.25/32'
    current=configured(tmp_path)
    denied=current.check('10.41.0.25','10.42.0.25','TCP',22)
    sg=next(step for step in denied['analysisPath'] if step['type']=='aws_sg')['decisionEvidence']
    assert sg['groups'][0]['name']=='fixture' and not sg['allows']
    assert 'Allow Rule이 없습니다' in sg['conclusion']


@pytest.mark.parametrize('port',[22,443,None])
def test_browser_keeps_common_network_and_has_no_representative_any_policy(tmp_path,port):
    from test_firewall_path_layout_browser import path_browser
    result=configured(tmp_path).check('10.41.0.25','10.42.0.25','TCP',port)
    with path_browser(result) as page:
        path=page.get_by_role('region',name='구성 기준 Network Path')
        assert path.is_visible()
        assert path.get_by_text('Hub Firewall',exact=True).is_visible()
        assert path.get_by_text('AWS Network' if port is None or port==443 else 'AWS SG Inbound',exact=True).is_visible()
        assert '표시 경로: TCP' not in page.locator('body').inner_text()
        if port is None:
            assert page.locator('.path-vertical').count()==0
            assert page.locator('.path-service-results').is_visible()
            assert page.locator('.path-summary').get_by_text('Matched Rule:',exact=False).count()==0
            page.locator('.path-service-results .path-card-toggle').nth(1).click()
            assert path.get_by_text('Hub Firewall',exact=True).is_visible()
        else:
            card=page.locator('.path-vertical-step article').filter(has=page.get_by_role('heading',name='Hub Firewall',exact=True))
            card.get_by_text('판정 근거 보기',exact=True).click()
            panel=card.locator('.path-detail')
            assert panel.locator('.path-detail-header').is_visible()
            assert panel.locator('.path-detail-flow').get_by_text(f'TCP/{port}',exact=True).is_visible()
            assert panel.locator('.path-match-matrix > section').count()==3
            assert '최초로 일치한' in panel.locator('footer').inner_text()
        assert page.locator('table,pre').count()==0
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')


def test_browser_groups_stay_compact_until_expanded(tmp_path):
    from test_firewall_path_layout_browser import path_browser
    snapshots=topology();hub=snapshots['Hub'];row=port_rule('office group',22)
    row.update({'Source Object':'OFFICES','Source Resolved':'10.41.0.0/24\n192.0.2.0/24'})
    hub['rules']=[row];hub['expandedObjectGroups']={'OFFICES':['Local office','Other office']}
    hub['objects']={'OFFICES':'10.41.0.0/24\n192.0.2.0/24','Local office':'10.41.0.0/24','Other office':'192.0.2.0/24'}
    result=service(tmp_path,snapshots).check('10.41.0.25','10.42.0.25','TCP',22)
    with path_browser(result,390) as page:
        card=page.locator('.path-vertical-step article').filter(has=page.get_by_role('heading',name='Hub Firewall',exact=True))
        card.get_by_text('판정 근거 보기',exact=True).click()
        assert card.get_by_text('Local office',exact=True).first.is_visible()
        assert not card.get_by_text('Other office',exact=True).is_visible()
        card.get_by_text('다른 Member +1',exact=True).click()
        assert card.get_by_text('Other office',exact=True).is_visible()
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')


def test_configuration_route_survives_unavailable_firewall_policy(tmp_path):
    snapshots=topology();snapshots['Hub']['configurationErrors']={'FirewallRule':'unavailable'}
    result=service(tmp_path,snapshots).check('10.41.0.25','10.42.0.25','TCP',443)
    assert result['summary']['status']=='UNKNOWN'
    assert result['networkPath']['complete']
    assert any(hop.get('firewall')=='Hub' for hop in result['networkPath']['hops'])


def test_evidence_never_extracts_ip_from_unresolved_object_name(tmp_path):
    from backend.services.firewall_decision_evidence import address_condition
    from backend.services.firewall_path_analysis import PathAnalysis
    analysis=PathAnalysis(service(tmp_path))
    value=address_condition(analysis,'Hub','unresolved_10.42.0.25','10.42.0.25/32')
    assert not value['matched'] and not value['matchedMembers']
