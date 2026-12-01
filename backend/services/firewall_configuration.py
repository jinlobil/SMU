"""Persistent, generation-consistent firewall configuration and prebuilt search indexes."""
from __future__ import annotations
import copy
import bisect
import ipaddress
import json
import os
import shutil
import re
import socket
import ssl
import urllib.error
import logging
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from backend.services.firewall_rule_export import _nodes, _values, _first, _object_maps, _fqdn_object_patterns, is_wildcard_value
from backend.services.firewall_path_check import _networks

log=logging.getLogger('smu.firewall.configuration')
TABLES=('rules','natRules','routes','interfaces','aliases','zones','gateways')
SCHEMA_VERSION=1


SAFE_REASONS=frozenset({
    'incomplete_snapshot','invalid_snapshot_tables','invalid_snapshot_objects','invalid_rule_name','duplicate_rule_name',
    'invalid_snapshot_metadata','invalid_snapshot_field','invalid_object_values','invalid_fqdn_values','index_version_mismatch',
    'invalid_aws_topology','configuration_missing','empty_snapshot','unconfirmed_empty_rules','partial_response','partial_response_count','invalid_response_root','authentication_failed','partial_refresh_rejected',
})


def failure_diagnostic(exc,firewall,entity,stage,response=None):
    """Allowlisted metadata only: never return/log URL, body, credential or exception message."""
    from backend.services.firewall import parse_status
    http_status=int(exc.code) if isinstance(exc,urllib.error.HTTPError) else None
    api_code=None
    if response:
        code=parse_status(response).get('code','')
        if re.fullmatch(r'[0-9]{3,8}',code):api_code=code
    underlying=exc.reason if isinstance(exc,urllib.error.URLError) else exc
    if http_status:reason='http_authentication_or_access_denied' if http_status in {401,403} else 'http_request_failed'
    elif api_code and api_code!='200':reason='unsupported_entity' if api_code=='529' else 'firewall_api_error'
    elif isinstance(underlying,(TimeoutError,socket.timeout)):reason='timeout'
    elif isinstance(underlying,ssl.SSLCertVerificationError):reason='tls_certificate_verification_failed'
    elif isinstance(underlying,ssl.SSLError):reason='tls_error'
    elif isinstance(exc,urllib.error.URLError):reason='connection_failed'
    elif isinstance(exc,PermissionError):reason='permission_denied'
    elif isinstance(exc,OSError) and exc.errno==28:reason='disk_full'
    elif type(exc) is ValueError and str(exc) in SAFE_REASONS:reason=str(exc)
    else:
        import xml.etree.ElementTree as ET
        reason='invalid_xml' if isinstance(exc,ET.ParseError) else 'operation_failed'
    return {'firewall':firewall,'entity':entity,'stage':stage,'exception_type':type(exc).__name__,
            'http_status':http_status,'api_code':api_code,'reason':reason}


def log_failure(diagnostic):
    log.warning('Firewall refresh failed firewall=%s entity=%s stage=%s exception_type=%s http_status=%s api_code=%s reason=%s',
        *(diagnostic.get(key) for key in ('firewall','entity','stage','exception_type','http_status','api_code','reason')))


def validate_response(raw,entity):
    import xml.etree.ElementTree as ET
    root=ET.fromstring(raw)
    if root.tag.rsplit('}',1)[-1].casefold()!='response':raise ValueError('invalid_response_root')
    for login in root.iter('Login'):
        if any((node.text or '').strip().casefold() in {'authentication failure','authentication failed','login failed'} for node in login.iter()):raise ValueError('authentication_failed')
    nodes=_nodes(raw,entity)
    if entity in {'Interface','Alias','Zone'}:
        from backend.services.firewall_network_export import _entity_records
        nodes=_entity_records(raw,entity)
    scopes=[root]+[node for node in root if node.tag.rsplit('}',1)[-1].casefold() in {'pagination','page','result'}]
    for scope in scopes:
        fields={key.casefold():str(value) for key,value in scope.attrib.items()}
        fields.update({node.tag.rsplit('}',1)[-1].casefold():(node.text or '').strip() for node in scope if not list(node)})
        if any(fields.get(key,'').casefold() in {'true','1','yes'} for key in ('hasmore','more','hasnext')):raise ValueError('partial_response')
        if any(fields.get(key) for key in ('nexttoken','nextpage','continuationtoken')):raise ValueError('partial_response')
        for key in ('totalrecords','totalcount','total'):
            if fields.get(key,'').isdigit() and int(fields[key])!=len(nodes):raise ValueError('partial_response_count')
    return raw


def literal_address(value):
    try:ipaddress.ip_network(value,strict=False);return True
    except (ValueError,TypeError):return False


def normalize_objects(payloads, snapshot):
    """Reuse export field parsers; expand group membership once at refresh time."""
    objects,services=_object_maps(payloads)
    fqdns=_fqdn_object_patterns(payloads)
    object_groups={}
    for entity in ('IPHostGroup','FQDNHostGroup'):
        for node in _nodes(payloads.get(entity,'<Response/>'),entity):
            name=_first(node,'Name')
            object_groups[name]=[value for value in _values(node,{'IPHost','FQDNHost','Host','Member','HostName','IPHostGroup','FQDNHostGroup','Group'}) ]
    service_groups={_first(node,'Name'):[value for value in _values(node,{'Service','Services','Member','ServiceName','ServiceGroup'})]
                    for node in _nodes(payloads.get('ServiceGroup','<Response/>'),'ServiceGroup')}
    cycles=[]
    def expand(leaves,groups):
        memo={}
        def visit(name,trail=()):
            if name in memo:return memo[name]
            if name in trail:
                cycles.append('group_cycle');return []
            if name not in groups:return [name]
            values=[]
            for child in groups[name]:values.extend(visit(child,trail+(name,)))
            memo[name]=list(dict.fromkeys(values));return memo[name]
        resolved=dict(leaves)
        memberships={}
        for name in groups:
            members=visit(name);memberships[name]=members
            resolved[name]='\n'.join(leaves[member] if member in leaves else member for member in members if member in leaves or literal_address(member) or is_wildcard_value(member))
        return resolved,memberships
    objects,expanded=expand(objects,object_groups)
    services,expanded_services=expand(services,service_groups)
    for name,members in expanded.items():fqdns[name]=list(dict.fromkeys(pattern for member in members for pattern in fqdns.get(member,[])))
    for row in snapshot['rules']:
        for side in ('Source','Destination'):
            names=row.get(side+' Object','').splitlines()
            row[side+' Resolved']='\n'.join(objects[name] if name in objects else name for name in names if name in objects or literal_address(name) or is_wildcard_value(name))
            missing=[name for name in names if name not in objects and not literal_address(name) and not is_wildcard_value(name)]
            missing += [member for name in names for member in expanded.get(name,[]) if member not in objects and not literal_address(member) and not is_wildcard_value(member)]
            if missing:row['_'+side+' Missing Objects']=list(dict.fromkeys(missing))
            if names and all(name in object_groups and not object_groups[name] for name in names):row['_'+side+' EmptyGroup']=True
            row['_'+side+' FQDNs']=list(dict.fromkeys(pattern for name in names for pattern in fqdns.get(name,[])))
        names=row.get('Service','').splitlines()
        row['Service Resolved / Protocol / Port']='\n'.join(services[name] if name in services else name for name in names if name in services or is_wildcard_value(name))
        missing=[name for name in names if not is_wildcard_value(name) and (name not in services or 'Protocol:' not in services[name] and not is_wildcard_value(services[name]))]
        missing += [member for name in names for member in expanded_services.get(name,[]) if member not in services and not is_wildcard_value(member)]
        if missing:row['_Missing Services']=list(dict.fromkeys(missing))
    from backend.services.fqdn import resolve_fqdn
    dns={}
    for row in snapshot['rules']:
        for side in ('Source','Destination'):
            addresses=[]
            for pattern in row.get('_'+side+' FQDNs',[]):
                if '*' in pattern:continue
                if pattern not in dns:dns[pattern]=resolve_fqdn(pattern)
                addresses+=dns[pattern]
            if addresses:row[side+' Resolved']+='\n'+'\n'.join(addresses)
            elif row.get('_'+side+' FQDNs'):row.setdefault('_Object Resolution Errors',[]).append(side+' FQDN DNS Resolve 실패 또는 wildcard FQDN의 구체적 주소 데이터 없음')
    snapshot['resolvedFqdnAddresses']=dns
    snapshot.update(objects=objects,services=services,fqdnObjects=fqdns,objectGroups=object_groups,
                    expandedObjectGroups=expanded,serviceGroups=service_groups,expandedServiceGroups=expanded_services,
                    normalizationWarnings=list(dict.fromkeys(cycles)))
    return snapshot


class PrefixIndex:
    def __init__(self):
        self.prefixes=defaultdict(lambda:defaultdict(set));self.any=set();self.sorted={};self.cache={};self.networks=defaultdict(set)
    def freeze(self):
        self.sorted={key:sorted(values) for key,values in self.prefixes.items()}
    def add(self,text,identifier,wildcard=False):
        self.cache.clear();self.sorted.clear()
        if wildcard or any(is_wildcard_value(value) for value in text.splitlines()):self.any.add(identifier)
        for network in _networks(text):
            self.prefixes[(network.version,network.prefixlen)][int(network.network_address)].add(identifier)
            self.networks[identifier].add(network)
    def relation(self,query,identifier):
        if query is None:return 'NO_MATCH'
        if identifier in self.any:return 'CONTAINED_BY'
        networks=self.networks.get(identifier,())
        if len(networks)==1 and query in networks:return 'EXACT'
        same=[net for net in networks if net.version==query.version]
        if same and len(same)==len(networks) and all(net.subnet_of(query) for net in same):return 'CONTAINS'
        if any(query.subnet_of(net) for net in same):return 'CONTAINED_BY'
        if any(query.overlaps(net) for net in same):return 'OVERLAP'
        return 'NO_MATCH'
    def contains(self,network):
        if self.any:return True
        if network is None:return False
        bits=network.max_prefixlen
        for (version,prefix),values in self.prefixes.items():
            if version==network.version and prefix<=network.prefixlen:
                mask=((1<<bits)-1)^((1<<(bits-prefix))-1) if prefix else 0
                if int(network.network_address)&mask in values:return True
        return False
    def find(self,network):
        if network in self.cache:return set(self.cache[network])
        result=set(self.any)
        if network is None:return result
        bits=network.max_prefixlen
        for (version,prefix),values in self.prefixes.items():
            if version!=network.version:continue
            if prefix<=network.prefixlen:
                mask=((1<<bits)-1)^((1<<(bits-prefix))-1) if prefix else 0
                result.update(values.get(int(network.network_address)&mask,()))
            else:
                low,high=int(network.network_address),int(network.broadcast_address)
                keys=self.sorted.get((version,prefix))
                if keys is None:keys=sorted(values);self.sorted[(version,prefix)]=keys
                for address in keys[bisect.bisect_left(keys,low):bisect.bisect_right(keys,high)]:result.update(values[address])
        if len(self.cache)<8192:self.cache[network]=frozenset(result)
        return result


class ConfigurationIndex:
    def __init__(self,snapshot,progress=None):
        self.snapshot_id=snapshot.get('metadata',{}).get('snapshot_id')
        from backend.services.firewall_rule_export import _restore_rule_order
        self.ordered_rules=copy.deepcopy(snapshot.get('rules',[]));_restore_rule_order(self.ordered_rules)
        self.unresolved={side:set() for side in ('Source','Destination')}
        self.cuts=[]
        self.sides={side:PrefixIndex() for side in ('Source','Destination')}
        self.fqdns={side:defaultdict(set) for side in self.sides}
        self.objects=defaultdict(set);self.services=defaultdict(set);self.nat={field:PrefixIndex() for field in ('Original Source','Original Destination','Translated Source','Translated Destination')}
        if progress:progress('BUILDING_OBJECT_INDEX','Object Index 생성')
        self.hostObjects=PrefixIndex()
        self.object_networks={}
        for name,text in snapshot.get('objects',{}).items():
            self.hostObjects.add(text,name);self.object_networks[name]=tuple(_networks(text))
        self.objectParents=defaultdict(set)
        for parent,members in {**snapshot.get('objectGroups',{}),**snapshot.get('expandedObjectGroups',{})}.items():
            for member in members:self.objectParents[member].add(parent)
        self.serviceParents=defaultdict(set)
        for parent,members in snapshot.get('expandedServiceGroups',{}).items():
            for member in members:self.serviceParents[member].add(parent)
        self.natUnresolved={field:set() for field in self.nat}
        self.routes=PrefixIndex();self.interfaces={row['Name']:row for row in snapshot.get('interfaces',[]) if row.get('Name')}
        self.aliases={row['Name']:{**row,'Zone':row.get('Zone') or self.interfaces.get(row.get('Parent Interface'),{}).get('Zone','')} for row in snapshot.get('aliases',[]) if row.get('Name')}
        self.gateways={row['Name']:row for row in snapshot.get('gateways',[]) if row.get('Name')}
        self.interface_by_address=defaultdict(list);self.interface_rules=defaultdict(set);self.interface_nat=defaultdict(set)
        self.interface_refs={}
        for ref,row in {**self.interfaces,**self.aliases}.items():
            self.interface_refs[ref]=row;self.interface_refs['#'+ref]=row
            if row.get('Hardware'):self.interface_refs[row['Hardware']]=row
            if row.get('IP Address'):self.interface_by_address[row['IP Address']].append(row)
        if progress:progress('BUILDING_RULE_INDEX','Rule Index 생성')
        for i,row in enumerate(self.ordered_rules):
            for side in self.sides:
                refs=[]
                for value in row.get(side+' Object','').splitlines():
                    refs.extend([value,*snapshot.get('expandedObjectGroups',{}).get(value,[])])
                references=[self.interface_refs[v] for v in refs if v in self.interface_refs and self.interface_refs[v].get('IP Address')]
                if references:
                    row[side+' Resolved']='\n'.join([row.get(side+' Resolved',''),*[v['IP Address'] for v in references]])
                    row['_'+side+' Interface Networks']=[v['IP Address']+'/32' if ':' not in v['IP Address'] else v['IP Address']+'/128' for v in references]
                    missing=row.get('_'+side+' Missing Objects',[])
                    row['_'+side+' Missing Objects']=[v for v in missing if v not in self.interface_refs]
                    for ref in references:self.interface_rules[ref['Name']].add(i)
            for side in self.sides:
                self.sides[side].add(row.get(side+' Object','')+'\n'+row.get(side+' Resolved',''),i,row.get(side.lower()+'_wildcard',False))
                patterns=list(dict.fromkeys([*row.get('_'+side+' FQDNs',[]),*[pattern for name in row.get(side+' Object','').splitlines() for pattern in snapshot.get('fqdnObjects',{}).get(name,[])]]))
                row['_'+side+' FQDNs']=patterns
                row['_'+side+' Unresolved FQDNs']=tuple(pattern for pattern in patterns if not snapshot.get('resolvedFqdnAddresses',{}).get(pattern))
                cached=[ip for pattern in patterns for ip in snapshot.get('resolvedFqdnAddresses',{}).get(pattern,[])]
                if cached:row[side+' Resolved']='\n'.join([row.get(side+' Resolved',''),*cached])
                text=row.get(side+' Resolved','')
                predicate=PrefixIndex();predicate.add(text,0,row.get(side.lower()+'_wildcard',False) or any(is_wildcard_value(value) for value in row.get(side+' Object','').splitlines()));predicate.freeze()
                row['_'+side+' Address Index']=predicate
                row['_'+side+' Networks']=tuple(_networks(text))
                if row.get('_'+side+' Missing Objects') or row.get(side+' Object') and not _networks(text) and i not in self.sides[side].any and not row.get('_'+side+' EmptyGroup'):self.unresolved[side].add(i)
                self.cuts+=_networks(text)
                for name in row.get(side+' Object','').splitlines():self.objects[name].add((side,i))
                for fqdn in row.get('_'+side+' FQDNs',[]):self.fqdns[side][fqdn].add(i)
            for name in row.get('Service','').splitlines():self.services[name].add(i)
        def nat_address(value):
            reference=self.aliases.get(value.lstrip('#'),self.interfaces.get(value.lstrip('#'),{}))
            if value.startswith('#') and reference.get('IP Address'):return reference['IP Address']
            return snapshot.get('objects',{}).get(value) or reference.get('IP Address') or value
        if progress:progress('BUILDING_NAT_INDEX','NAT Index 생성')
        self.nat_rows=copy.deepcopy(snapshot.get('natRules',[]))
        self.nat_phases={'DNAT':set(),'SNAT':set()}
        for i,row in enumerate(self.nat_rows):
            row['_Service Resolved']='\n'.join(snapshot.get('services',{}).get(value,'') for value in row.get('Original Service','').splitlines())
            if not row.get('Original Service'):row['_service_wildcard']=True
            for phase,field in [('DNAT','Translated Destination'),('SNAT','Translated Source')]:
                if row.get(field,'').casefold() not in {'','original'}:self.nat_phases[phase].add(i)
            for value in row.get('Original Destination','').splitlines():
                if value in self.interface_refs:self.interface_nat[self.interface_refs[value]['Name']].add(i)
            for field,index in self.nat.items():
                values=row.get(field,'').splitlines()
                text='\n'.join(nat_address(value) for value in values)
                index.add(text,i,wildcard=not values and field.startswith('Original '))
                if text and (not _networks(text) or any(value not in snapshot.get('objects',{}) and value not in self.interface_refs and not literal_address(value) and not is_wildcard_value(value) and value.casefold() not in {'original','masq'} for value in values)) and i not in index.any and text.casefold() not in {'original','masq'}:self.natUnresolved[field].add(i)
        from backend.services.firewall_search_index import ServiceIndex
        if progress:progress('BUILDING_SERVICE_INDEX','Service Index 생성')
        self.service_index=ServiceIndex(self.ordered_rules)
        self.nat_service_index=ServiceIndex(self.nat_rows,'Original Service','_Service Resolved','_service_wildcard')
        ordered=[{**row,'_Rule Position':row.get('Position',''),'_Rule After':row.get('After Rule','')} for row in self.nat_rows]
        from backend.services.firewall_path_check import _position
        numeric=[_position(row['_Rule Position']) for row in ordered]
        self.nat_order_reliable=all(v is not None for v in numeric) and len(set(numeric))==len(numeric)
        if self.nat_order_reliable:
            self.nat_order={i:v for i,v in enumerate(numeric)}
        else:
            self.nat_order_reliable=_restore_rule_order(ordered)
            self.nat_order={i:row.get('_Rule Order',i) for i,row in enumerate(ordered)}
        for row in snapshot.get('interfaces',[])+snapshot.get('aliases',[]):
            try:self.cuts.append(ipaddress.ip_interface(row.get('CIDR') or row['IP Address']+'/'+row['Netmask']).network)
            except (ValueError,KeyError,TypeError):pass
        for row in snapshot.get('natRules',[]):
            for field in ('Original Source','Original Destination'):
                self.cuts += [net for value in row.get(field,'').splitlines() for net in _networks(snapshot.get('objects',{}).get(value,value))]
        self.cuts=list(set(self.cuts))
        for i,row in enumerate(snapshot.get('routes',[])):
            text=row.get('destination','')
            if '/' not in text:text+='/'+(row.get('netmask') or '32')
            self.routes.add(text,i)
            self.cuts+=_networks(text)
        self.cuts=tuple(set(self.cuts))
        from backend.services.firewall_path_decisions import interface_network
        if progress:progress('BUILDING_ROUTE_INDEX','Route Index 생성')
        self.connected_routes=PrefixIndex();self.connected_records={};self.route_records={};self.default_routes=[]
        for i,row in enumerate(self.interfaces.values()):
            cidr=interface_network(row)
            if cidr is not None and row.get('Status','').casefold() not in {'disable','disabled','off'}:
                self.connected_routes.add(str(cidr),i)
                self.connected_records[i]={'network':str(cidr),'interface':row['Name'],'zone':row.get('Zone',''),'gateway':'','routeType':'Connected','source':'connected_interface','_cidr':cidr,'_distance':0}
            gateway=self.gateways.get(row.get('Gateway Name'),{})
            address=row.get('Gateway IP') or gateway.get('Gateway IP')
            if row.get('Zone')=='WAN' and address and gateway.get('Type','').casefold() not in {'disable','disabled','backup'}:
                try:
                    version=ipaddress.ip_address(address).version
                    default=ipaddress.ip_network('0.0.0.0/0' if version==4 else '::/0')
                    self.default_routes.append({'network':str(default),'interface':row['Name'],'zone':'WAN','gateway':address,'routeType':'Default','source':'interface_gateway','_cidr':default,'_distance':255})
                except ValueError:pass
        for i,row in enumerate(snapshot.get('routes',[])):
            try:
                text=row.get('destination','')
                cidr=ipaddress.ip_network(text if '/' in text else text+'/'+(row.get('netmask') or '32'),strict=False)
                try:distance=int(row.get('administrative_distance') or row.get('distance') or 1)
                except (ValueError,TypeError):distance=1
                reference=self.interface_refs.get(row.get('interface'),{})
                zone=reference.get('Zone') or ('VPN' if row.get('interface','').casefold().startswith('xfrm') else '')
                self.route_records[i]={**row,'network':str(cidr),'zone':zone,'routeType':'Default' if cidr.prefixlen==0 else 'Static','source':'static','_cidr':cidr,'_distance':distance}
            except ValueError:pass
        for prefix_index in [*self.sides.values(),*self.nat.values(),self.routes,self.hostObjects,self.connected_routes]:prefix_index.freeze()
        self.route_cuts=tuple(net for row in snapshot.get('routes',[]) for net in _networks(row.get('destination','')+'/'+(row.get('netmask') or '32') if '/' not in row.get('destination','') else row['destination']))
    def rules(self,side,network=None,fqdn=None):
        from backend.services.fqdn import fqdn_matches
        result=self.sides[side].find(network) | self.unresolved[side]
        if fqdn:
            for pattern,ids in self.fqdns[side].items():
                if fqdn_matches(fqdn,pattern):result.update(ids)
        return result


def validate(snapshot, *, build_index=True):
    if not isinstance(snapshot,dict) or snapshot.get('configurationErrors'):raise ValueError('incomplete_snapshot')
    if not any(snapshot.get(table) for table in TABLES):raise ValueError('empty_snapshot')
    if any(not isinstance(snapshot.get(table),list) or any(not isinstance(row,dict) for row in snapshot[table]) for table in TABLES):raise ValueError('invalid_snapshot_tables')
    if any(not isinstance(snapshot.get(key),dict) for key in ('objects','services','fqdnObjects')):raise ValueError('invalid_snapshot_objects')
    if any(not row.get('Rule Name') for row in snapshot['rules']+snapshot['natRules']):raise ValueError('invalid_rule_name')
    for key in ('rules','natRules'):
        names=[row['Rule Name'] for row in snapshot[key]]
        if len(names)!=len(set(names)):raise ValueError('duplicate_rule_name')
    for table,fields in {
        'rules':('Rule Name','Status','Action','Source Object','Source Resolved','Destination Object','Destination Resolved','Service','Service Resolved / Protocol / Port'),
        'natRules':('Rule Name','Status','Original Source','Original Destination','Original Service','Translated Source','Translated Destination','Translated Service','Inbound Interface','Outbound Interface'),
        'routes':('destination','netmask','interface','gateway'),
        'interfaces':('Name','Zone','IP Address','CIDR'), 'aliases':('Name','Parent Interface','IP Address','CIDR'),
        'zones':('Name',),'gateways':('Name','Gateway IP')}.items():
        if any(not isinstance(row.get(field,''),str) for row in snapshot[table] for field in fields):raise ValueError('invalid_snapshot_field')
    if any(not isinstance(value,str) for field in ('objects','services') for value in snapshot[field].values()):raise ValueError('invalid_object_values')
    if any(not isinstance(value,list) or any(not isinstance(item,str) for item in value) for value in snapshot['fqdnObjects'].values()):raise ValueError('invalid_fqdn_values')
    metadata=snapshot.get('metadata',{})
    if not isinstance(metadata,dict):raise ValueError('invalid_snapshot_metadata')
    if metadata.get('schema_version')!=SCHEMA_VERSION or not metadata.get('snapshot_id') or not metadata.get('refreshed_at'):raise ValueError('invalid_snapshot_metadata')
    if not build_index:return None
    index=ConfigurationIndex(snapshot)
    if index.snapshot_id!=metadata['snapshot_id']:raise ValueError('index_version_mismatch')
    return index


class FirewallConfigurationStore:
    def __init__(self,root,firewalls,collector):
        self.root=Path(root);self.directory=self.root/'cache/firewall_config'
        self.firewalls,self.collector=firewalls,collector
        self.lock=threading.RLock();self.refresh_lock=threading.Lock()
        self.snapshots={};self.indexes={};self.topology=None;self.aws_data={};self.metadata={}
        self.active_directory=self.directory;self._pointer_invalid=False
        try:
            pointer=json.loads((self.directory/'current.json').read_text(encoding='utf-8'))
            identifier=pointer['snapshot_id']
            if not re.fullmatch(r'[a-f0-9]{32}',identifier):raise ValueError('invalid_generation')
            self.active_directory=self.directory/'generations'/identifier
            self.metadata=json.loads((self.active_directory/'metadata.json').read_text(encoding='utf-8'))
            if self.metadata.get('snapshot_id')!=identifier or self.metadata.get('status')!='success':raise ValueError('invalid_generation')
        except FileNotFoundError:
            if (self.directory/'current.json').exists():self._pointer_invalid=True
        except (OSError,ValueError,KeyError,TypeError):self._pointer_invalid=True
        self.status={'running':False,'firewalls':{}}
        self.load()
        self.load_topology()
    def path(self,name):return self.active_directory/(name.casefold()+'.json')
    def load(self):
        if self._pointer_invalid:return
        try:
            status=json.loads((self.directory/'status.json').read_text(encoding='utf-8'))
            if isinstance(status,dict) and isinstance(status.get('firewalls'),dict):self.status={'running':False,'firewalls':{name:value for name,value in status['firewalls'].items() if isinstance(name,str) and isinstance(value,dict)}}
        except (OSError,ValueError,TypeError):pass
        for config in self.firewalls.configurations():
            name=config['name']
            try:
                payload=json.loads(self.path(name).read_text(encoding='utf-8'));index=validate(payload)
                if payload['metadata']['firewall']!=name:continue
                self.snapshots[name]=payload;self.indexes[name]=index
                previous=self.status['firewalls'].get(name,{})
                self.status['firewalls'][name]={**previous,'refresh_status':previous.get('refresh_status','loaded'),'last_successful_refresh':payload['metadata']['refreshed_at']}
            except (OSError,ValueError,KeyError,TypeError):continue
        if self.metadata and self.metadata.get('snapshot_ids')!={name:row['metadata']['snapshot_id'] for name,row in self.snapshots.items()}:
            self.snapshots={};self.indexes={};self.metadata={};self._pointer_invalid=True
    def load_topology(self):
        from backend.services.firewall_topology import TopologyIndex
        if self._pointer_invalid:
            self.snapshots={};self.indexes={};self.metadata={};self.aws_data={}
            self.topology=TopologyIndex({}, {}, {})
            return
        try:
            manifest=json.loads((self.active_directory/'topology.json').read_text(encoding='utf-8'))
            versions={name:row.get('metadata',{}).get('snapshot_id') for name,row in self.snapshots.items()}
            if manifest.get('snapshot_ids') != versions:raise ValueError('topology_version_mismatch')
            self.aws_data=manifest['aws']
        except FileNotFoundError:
            if self.active_directory!=self.directory:
                self.snapshots={};self.indexes={};self.metadata={};self.aws_data={}
                self.topology=TopologyIndex({}, {}, {})
                return
            # One-time migration from the pre-topology cache, not a per-query reload.
            try:self.aws_data=json.loads((self.root/'cache/aws.json').read_text(encoding='utf-8'))
            except (OSError,ValueError):self.aws_data={}
        except (OSError,ValueError,KeyError,TypeError):
            self.aws_data={}
            if self.active_directory!=self.directory:self.snapshots={};self.indexes={};self.metadata={}
            log.warning('Firewall topology generation unavailable reason=topology_version_mismatch')
        if not isinstance(self.aws_data,dict):self.aws_data={}
        self.topology=TopologyIndex(self.snapshots,self.indexes,self.aws_data)

    def collect_aws_topology(self):
        # Explicit refresh only. Never invokes SSM or unrelated inventory collectors.
        from backend.services.aws_assets import AwsCollector, load_aws_credentials, AwsConfigurationError
        try:load_aws_credentials(self.root/'env/aws_env.txt')
        except AwsConfigurationError:
            try:
                data=json.loads((self.root/'cache/aws.json').read_text(encoding='utf-8'))
                return data if isinstance(data,dict) else self.aws_data
            except (OSError,ValueError):return self.aws_data
        return AwsCollector(self.root).collect_network()

    def get(self,name):
        with self.lock:return self.snapshots.get(name)
    def index(self,name):
        with self.lock:return self.indexes.get(name)
    def info(self):
        with self.lock:
            value=copy.deepcopy(self.status)
            stamps={name:row.get('checkedAt') for name,row in self.snapshots.items() if row.get('checkedAt')}
            value['metadata']=copy.deepcopy(self.metadata)
            value['configuration']={'refreshedAt':self.metadata.get('last_successful_refresh') or (min(stamps.values()) if stamps else None),'firewalls':stamps}
            return value
    def refresh(self,_leased=False):
        if not _leased and not self.refresh_lock.acquire(blocking=False):return self.info()
        with self.lock:self.status['running']=True
        from backend.services.refresh import RefreshService
        from backend.services.firewall_operation import OperationProgress
        progress=OperationProgress('configuration_refresh',self._progress,timeout=600)
        self._refresh_operation=progress
        previous_status=copy.deepcopy(self.status['firewalls'])
        identifier=uuid.uuid4().hex
        staging=self.directory/'tmp'/identifier
        target=self.directory/'generations'/identifier
        pending_snapshots={};pending_indexes={};batch_failed=False;batch_stage='STARTING'
        try:
            progress('STARTING','Configuration 최신화 시작')
            batch_stage='configuration_load'
            configurations=self.firewalls.configurations()
            for position,config in enumerate(configurations):
                name=config['name'];attempt=datetime.now(timezone.utc).isoformat();snapshot=None
                stage='api_collection'
                try:
                    progress('FETCH_'+name.upper(),'Firewall Configuration 수집',position,len(configurations),firewall=name)
                    if not config.get('configured'):raise ValueError('configuration_missing')
                    snapshot=copy.deepcopy(self.collector(config,True))
                    collected_at=datetime.now(timezone.utc).isoformat()
                    snapshot['metadata']={'schema_version':SCHEMA_VERSION,'snapshot_id':uuid.uuid4().hex,'firewall':name,'refreshed_at':collected_at,'source':'sophos_configuration_api'}
                    snapshot['checkedAt']=collected_at
                    progress('VALIDATING','Configuration 검증',firewall=name)
                    stage='snapshot_validation';validate(snapshot,build_index=False)
                    previous=self.get(name)
                    if previous and previous['rules'] and not snapshot['rules'] and not snapshot.get('confirmedEmptyRules',False):raise ValueError('unconfirmed_empty_rules')
                    stage='snapshot_save';progress('SAVING_SNAPSHOT','임시 Snapshot 저장',firewall=name)
                    RefreshService(self.root).save_json_atomic(staging/(name.casefold()+'.json'),snapshot)
                    stage='index_build';index=ConfigurationIndex(snapshot,progress=progress)
                    if index.snapshot_id!=snapshot['metadata']['snapshot_id']:raise ValueError('index_version_mismatch')
                    pending_snapshots[name]=snapshot;pending_indexes[name]=index
                    with self.lock:self.status['firewalls'][name]={'last_refresh_attempt':attempt,'last_successful_refresh':collected_at,'refresh_status':'success','error':None,'error_code':None,'error_entities':[],'diagnostics':[]}
                except Exception as exc:
                    batch_failed=True
                    details=list(snapshot.get('collectionDiagnostics',[])) if isinstance(snapshot,dict) else []
                    diagnostic=failure_diagnostic(exc,name,'Snapshot',stage)
                    if diagnostic['reason']=='configuration_missing':diagnostic['missing_fields']=[field for field in ('host','port','username','password') if not config.get(field)]
                    if not details:details.append(diagnostic);log_failure(diagnostic)
                    with self.lock:self.status['firewalls'][name]={**previous_status.get(name,{}),'last_refresh_attempt':attempt,'refresh_status':'failed','error':type(exc).__name__,'error_code':diagnostic['reason'],'error_entities':sorted({item['entity'] for item in details}),'diagnostics':details}
            if batch_failed:raise ValueError('partial_refresh_rejected')
            batch_stage='aws_topology_collection';progress('FETCH_AWS','AWS Network 정보 수집')
            aws_data=self.collect_aws_topology()
            from backend.services.firewall_topology import TopologyIndex
            batch_stage='topology_build';progress('BUILDING_TOPOLOGY_INDEX','Topology Index 생성')
            topology=TopologyIndex(pending_snapshots,pending_indexes,aws_data)
            if topology.aws_errors:raise ValueError('invalid_aws_topology')
            collected_at=datetime.now(timezone.utc).isoformat()
            metadata={'snapshot_id':identifier,'last_successful_refresh':collected_at,'status':'success','firewalls':{name:'success' for name in pending_snapshots},'snapshot_ids':topology.snapshot_ids}
            batch_stage='snapshot_save';progress('SAVING_SNAPSHOT','완성된 Snapshot 세대 저장')
            save=RefreshService(self.root).save_json_atomic
            save(staging/'topology.json',{'snapshot_ids':topology.snapshot_ids,'aws':aws_data})
            save(staging/'aws_network.json',aws_data)
            save(staging/'metadata.json',metadata)
            save(staging/'index.json',{'snapshot_id':identifier,'snapshot_ids':topology.snapshot_ids,'schema_version':SCHEMA_VERSION})
            progress('VALIDATING','저장된 세대 검증')
            # Validate staged persistence before moving the single authoritative pointer.
            for name,snapshot in pending_snapshots.items():
                persisted=json.loads((staging/(name.casefold()+'.json')).read_text(encoding='utf-8'))
                validate(persisted,build_index=False)
                if persisted['metadata']['snapshot_id']!=topology.snapshot_ids[name]:raise ValueError('index_version_mismatch')
            target.parent.mkdir(parents=True,exist_ok=True)
            os.replace(staging,target)
            batch_stage='generation_publish';progress('SWAPPING_MEMORY_INDEX','Snapshot / Memory Index 활성화')
            with self.lock:
                save(self.directory/'current.json',{'snapshot_id':identifier})
                self.active_directory=target;self.metadata=metadata;self._pointer_invalid=False
                self.snapshots=pending_snapshots;self.indexes=pending_indexes;self.aws_data=aws_data;self.topology=topology
            progress.published('Configuration 최신화 완료')
        except Exception as exc:
            diagnostic=failure_diagnostic(exc,'Configuration','Snapshot',batch_stage)
            log_failure(diagnostic)
            with self.lock:
                from backend.services.firewall import FIREWALL_DEFINITIONS
                for name in set(FIREWALL_DEFINITIONS)|set(previous_status)|set(self.status['firewalls']):
                    if self.status['firewalls'].get(name,{}).get('refresh_status')=='failed':continue
                    self.status['firewalls'][name]={**previous_status.get(name,{}),'refresh_status':'failed','error':type(exc).__name__,'error_code':diagnostic['reason'],'diagnostics':[dict(diagnostic,firewall=name)],'error_entities':['Snapshot']}
            progress.fail('Configuration 최신화 실패 · 이전 정상 Snapshot 유지')
        finally:
            if staging.exists():shutil.rmtree(staging,ignore_errors=True)
            with self.lock:self.status['running']=False;self._refresh_operation=None
            try:RefreshService(self.root).save_json_atomic(self.directory/'status.json',self.info())
            except Exception as exc:log_failure(failure_diagnostic(exc,'Local','Status','status_save'))
            finally:self.refresh_lock.release()
        return self.info()

    def _progress(self,value):
        with self.lock:self.status['progress']=value

    def report_collection(self,firewall,entity,current,total):
        operation=getattr(self,'_refresh_operation',None)
        if operation:operation.check()
        with self.lock:
            value=self.status.get('progress',{})
            if value.get('status')!='running':return
            value.update(stage='NORMALIZING' if entity=='Normalize' else 'FETCH_'+firewall.upper(),message='Configuration 정규화' if entity=='Normalize' else 'Firewall Configuration 수집',firewall=firewall,entity=entity,current=current,total=total,updated_at=datetime.now(timezone.utc).isoformat())
    def start_refresh(self):
        # Mark running before launching, so duplicate clicks share one refresh.
        with self.lock:
            if self.status['running'] or not self.refresh_lock.acquire(blocking=False):return self.info()
            self.status['running']=True
            self.status['progress']={'status':'running','operation':'configuration_refresh','stage':'STARTING',
                'message':'Configuration 최신화 준비','current':0,'total':0,'updated_at':datetime.now(timezone.utc).isoformat()}
            threading.Thread(target=lambda:self.refresh(_leased=True),daemon=True,name='smu-firewall-config-refresh').start()
        return self.info()
