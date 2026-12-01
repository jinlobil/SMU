"""Readable, cache-only explanations of already evaluated policy decisions."""
import ipaddress
import re

from backend.services.firewall_path_check import service_match_details
from backend.services.firewall_path_decisions import normalized_service_lines
from backend.services.firewall_rule_export import is_wildcard_value


def service_text(protocol,port,number=None):
    return f'IP/{number}' if protocol=='IP' and number is not None else f'{protocol}/{port if port is not None else "ANY"}'


def readable_service(text):
    values=[]
    for line in text.splitlines():
        proto=re.search(r'Protocol:\s*([^|]+)',line,re.I)
        if not proto:continue
        port=re.search(r'Destination:\s*([^|]+)',line,re.I)
        number=re.search(r'Protocol Number:\s*([^|]+)',line,re.I)
        label=proto.group(1).strip()+'/'+(port.group(1).strip() if port else number.group(1).strip() if number else 'ANY')
        if label not in values:values.append(label)
    return values or (['ANY'] if is_wildcard_value(text) else [])


def address_condition(analysis,firewall,names,query):
    index=analysis.indexes[firewall];snapshot=analysis.snapshots[firewall]
    cache=getattr(analysis,'_evidence_members',None)
    if cache is None:analysis._evidence_members=cache={}
    key=(firewall,names)
    if key not in cache:
        records=[];group=False;alias=False
        for name in names.splitlines():
            members=snapshot.get('expandedObjectGroups',{}).get(name)
            if members is not None:group=True
            for member in members if members is not None else [name]:
                reference=index.interface_refs.get(member)
                if reference:
                    alias=True;resolved=reference.get('IP Address','')
                else:
                    resolved=snapshot.get('objects',{}).get(member,'')
                    if not resolved:
                        try:resolved=str(ipaddress.ip_network(member,strict=False))
                        except ValueError:resolved='ANY' if is_wildcard_value(member) else ''
                resolved+='\n'+'\n'.join(ip for pattern in snapshot.get('fqdnObjects',{}).get(member,[]) for ip in snapshot.get('resolvedFqdnAddresses',{}).get(pattern,[]))
                records.append({'name':member,'resolved':[part.strip() for part in resolved.splitlines() if part.strip()],
                    'any':is_wildcard_value(member) or is_wildcard_value(resolved)})
        cache[key]=(records,group,alias)
    records,group,alias=cache[key]
    try:network=ipaddress.ip_network(query,strict=False)
    except (ValueError,TypeError):network=None
    matched=[]
    for record in records:
        values=[]
        for value in record['resolved']:
            try:
                scope=ipaddress.ip_network(value,strict=False)
                if network is not None and scope.version==network.version and network.subnet_of(scope):values.append(value)
            except ValueError:
                # Resolve address ranges/annotated values, never infer an IP from an Object name.
                from backend.services.firewall_path_check import _networks
                if network is not None and any(network.version==scope.version and network.subnet_of(scope) for scope in _networks(value)):values.append(value)
        if record['any']:values=['ANY']
        if values:matched.append({'name':record['name'],'resolved':values})
    kind='interface_alias' if alias else 'group_member' if group else 'any' if any(r['any'] for r in records) else 'host' if network is not None and any(value in {str(network),str(network.network_address)} for r in matched for value in r['resolved']) else 'network'
    return {'objects':names.splitlines(),'matchType':kind,'query':query,'matched':bool(matched),'matchedMembers':matched,
        'memberCount':len(records),'members':records,'isGroup':group}


def service_condition(analysis,firewall,names,resolved,protocol,port,number=None):
    snapshot=analysis.snapshots[firewall];records=[];group=False
    for name in names.splitlines():
        members=snapshot.get('expandedServiceGroups',{}).get(name)
        if members is not None:group=True
        for member in members if members is not None else [name]:
            text=snapshot.get('services',{}).get(member,resolved if members is None else '')
            records.append({'name':member,'values':readable_service(text),'matched':any(service_match_details(protocol,port,member,line,False,number)['serviceMatch'] for line in normalized_service_lines(text,protocol) or [''])})
    if not records:records=[{'name':names or 'ANY','values':readable_service(resolved) or ['ANY'],'matched':not names and not resolved}]
    return {'objects':names.splitlines(),'query':service_text(protocol,port,number),'isGroup':group,'memberCount':len(records),
        'matchedMembers':[r for r in records if r['matched']],'members':records}


def firewall_evidence(analysis,firewall,flow,matched,verified,ingress='',egress=''):
    result={'kind':'firewall','flow':flow,'interfaces':{'ingress':ingress,'egress':egress},'conditions':{},'rule':None}
    if not matched:
        result['conclusion']='현재 조건에 일치하는 적용 정책을 확정하지 못했습니다. 기본 Drop과 정보 부족을 구분해 판정을 확인하세요.'
        return result
    query=flow.get('publishedDestination') if matched.get('destinationMatchBasis')=='published_interface_reference' else flow['destination']
    result['rule']={'name':matched['rule'],'action':matched.get('action'),'priority':matched.get('position'),
        'orderSource':matched.get('positionSource'),'firstMatchVerified':verified}
    result['conditions']={
        'source':address_condition(analysis,firewall,matched.get('sourceObject','') or ('ANY' if matched.get('source_wildcard') else ''),flow['source']),
        'destination':address_condition(analysis,firewall,matched.get('destinationObject','') or ('ANY' if matched.get('destination_wildcard') else ''),query or flow['destination']),
        'service':service_condition(analysis,firewall,matched.get('service','') or ('ANY' if matched.get('anyService') else ''),matched.get('serviceResolved',''),flow['protocol'],flow['port'],flow.get('protocolNumber')),
        'sourceZone':{'value':matched.get('sourceZone'),'query':flow.get('sourceZone'),'matched':matched.get('source_zone_match')},
        'destinationZone':{'value':matched.get('destinationZone'),'query':flow.get('destinationZone'),'matched':matched.get('destination_zone_match')}}
    result['conclusion']='설정 순서와 현재 Flow 조건을 평가한 결과 최초로 일치한 정책입니다.' if verified else '현재 Flow와 정책 조건의 일치 결과입니다. 최초 적용 순서는 확정하지 않습니다.'
    return result


def for_firewall(analysis,context,policy):
    matched=policy.get('matchedRule')
    verified=bool(matched and policy.get('orderReliable') and policy.get('state') in {'allow','deny'} and matched.get('position') is not None and matched.get('positionSource') in {'numeric_position','position_after_chain'})
    return firewall_evidence(analysis,context.firewall,{'source':str(context.source),'destination':str(context.destination),
        'publishedDestination':str(context.hop_destination) if context.hop_destination is not None else None,
        'protocol':context.protocol,'port':context.port,'protocolNumber':context.protocol_number,
        'sourceZone':context.ingress_zone,'destinationZone':context.egress_zone},matched,verified,
        (context.ingress or {}).get('Name',''),(context.egress or {}).get('Name',''))


def for_nat(analysis,context,row,phase,original,translated,original_port=None,translated_port=None):
    conditions={}
    for key,label,query in [('Original Source','source',str(context.source) if phase=='DNAT' else original),('Original Destination','destination',str(context.hop_destination))]:
        if row.get(key):conditions[label]=address_condition(analysis,context.firewall,row[key],query)
    names=row.get('Original Service','')
    conditions['service']=service_condition(analysis,context.firewall,names,'\n'.join(analysis.snapshots[context.firewall].get('services',{}).get(name,'') for name in names.splitlines()),context.protocol,original_port if original_port is not None else context.port,context.protocol_number)
    return {'kind':'nat','name':row['Rule Name'],'phase':phase,'conditions':conditions,
        'flow':{'source':str(context.source) if phase=='DNAT' else original,'destination':str(context.hop_destination),'protocol':context.protocol,'port':original_port if original_port is not None else context.port},
        'translation':{'original':original,'translated':translated,'object':row.get('Translated Destination' if phase=='DNAT' else 'Translated Source'),'translatedPort':translated_port},
        'conclusion':'현재 Flow의 주소·Service·Interface 조건과 일치하여 '+phase+'가 적용됐습니다.'}


def for_sg(value,peer,context):
    return {'kind':'aws_sg','direction':value['direction'],'groups':value.get('groups',[]),
        'flow':{'source':str(context.source),'destination':str(context.destination),'peer':str(peer),'protocol':context.protocol,'port':context.port},
        'allows':[{'group':row.get('groupName'),'protocol':row.get('protocol'),'fromPort':row.get('fromPort'),'toPort':row.get('toPort'),
            'address':row.get('cidr') if row.get('cidr') not in {'','-',None} else row.get('target'),'addressMatched':row.get('addressMatch')=='MATCH','description':row.get('description','')} for row in value.get('matches',[]) if row.get('match')=='MATCH'],
        'conclusion':('현재 Flow와 일치하는 '+value['direction']+' Allow Rule입니다.' if value['state']=='PASS' else '일치하는 '+value['direction']+' Allow Rule이 없습니다.' if value['state']=='FAIL' else value['reason'])}
