"""Configuration-based path/reachability analysis. Never sends probe traffic."""
import copy
import ipaddress
import time
from datetime import datetime, timezone
from itertools import product

from backend.services.firewall_network_mapping import NETWORK_MAPPINGS, resolve_input_network
from backend.services.firewall_rule_export import _restore_rule_order, is_wildcard_value
from backend.services.firewall_path_decisions import decide_policy, interface_network, service_slices, progress, normalized_service_lines


def _unique(values): return list(dict.fromkeys(values))


def _summary(steps, source, destination, protocol, port, warnings, partial=False, protocol_number=None):
    reached = [step for step in steps if step['status'] != 'NOT_REACHED']
    block = next((step for step in reached if step['status'] == 'BLOCK'), None)
    unknown = next((step for step in reached if step['status'] == 'UNKNOWN'), None)
    status = 'BLOCK' if block else 'UNKNOWN' if unknown or not reached else 'WARNING' if warnings or any(step['status']=='WARNING' for step in reached) else 'PASS'
    reason = block['reason'] if block else unknown['reason'] if unknown else 'Configuration 기준 허용' if status=='PASS' else 'Configuration 기준 분석 완료 · 조건별 결과/경로 차이가 있습니다'
    first_failure = next((step for step in reached if step['status'] in ('BLOCK','UNKNOWN')),None)
    cause = 'Configuration 기준으로 Destination까지 허용 경로가 확인되었습니다.' if status == 'PASS' else reason
    if first_failure:
        zones = ' → '.join(str(first_failure[key]) for key in ('ingressZone','egressZone') if first_failure.get(key))
        rule = first_failure.get('matchedRule') or {}
        rule_name = rule.get('rule') if isinstance(rule,dict) else None
        order = f"정책 순서 #{rule['position']}" if isinstance(rule,dict) and rule.get('position') is not None else None
        service = f'{protocol}/{protocol_number if protocol == "IP" and protocol_number is not None else port if port is not None else "ANY"}'
        details = ' · '.join(str(value) for value in (first_failure.get('firewall') or first_failure.get('label'), zones, service, rule_name, order) if value)
        cause = details + ': ' + str(first_failure.get('reason','판정 불가'))
    matched = (block or {}).get('matchedRule') or {}
    return {'status':status,'source':source,'destination':destination,
        'service': f'IP / Protocol No. {protocol_number if protocol_number is not None else "ANY"}' if protocol=='IP' else f'{protocol} / {port if port is not None else "ANY"}',
        'primaryReason':reason,'causeSummary':cause,'blockedAt':((block.get('firewall') or block['label']) if block else None),
        'matchedRule':matched.get('rule'),'action':(block or {}).get('action'),
        'ingressZone':(block or {}).get('ingressZone'),'egressZone':(block or {}).get('egressZone'),
        'warnings':_unique(warnings),'confidence':'UNKNOWN' if unknown and not block else 'INFERRED' if warnings else 'CONFIRMED'}


class PathAnalysis:
    def __init__(self, service, refresh=False, operation=None):
        self.service, self.refresh = service, refresh
        from backend.services.firewall_operation import OperationProgress
        self.operation=operation or OperationProgress("path_analysis")
        from backend.services.firewall_configuration import ConfigurationIndex
        # Pin Firewall snapshots, indexes and AWS topology under the same generation lock.
        with service.configuration.lock:
            self.snapshots = service.analysis_snapshots()
            self.configuration_metadata=copy.deepcopy(service.configuration.metadata)
            self.indexes = {name: service.configuration.indexes[name] if service.configuration.snapshots.get(name) is snapshot and name in service.configuration.indexes else ConfigurationIndex(snapshot) for name, snapshot in self.snapshots.items()}
            self.topology = service.configuration.topology
            if self.topology is None or set(self.topology.snapshots) != set(self.snapshots) or any(self.topology.snapshots.get(name) is not row for name, row in self.snapshots.items()):
                from backend.services.firewall_topology import TopologyIndex
                self.topology = TopologyIndex(self.snapshots, self.indexes, service.configuration.aws_data)
        self.metrics = dict.fromkeys(('normalize_ms','policy_lookup_ms','nat_match_ms','route_match_ms','path_decision_ms'), 0.0)
        self.configs = {name: {'name':name,'configured':True} for name in self.snapshots}
        self.metrics.update(dict.fromkeys(('endpoint_lookup_ms','object_index_lookup_ms','group_lookup_ms','service_index_lookup_ms','nat_index_lookup_ms','policy_validation_ms','dynamic_path_ms','parse_input_ms','cidr_index_lookup_ms'),0.0))
        self.metrics.update(candidate_rule_count=0,candidate_nat_count=0,total_rule_count=sum(len(i.ordered_rules) for i in self.indexes.values()))
        self._candidate_rules=set();self._candidate_nats=set()
        self.dns = {}
        self.aws_data = self.topology.aws_data
        self._service_slices = {}
        self._path_cache={};self._policy_cache={};self._network_paths={};self._service_interval_keys=set()
        self.metrics.update(cidr_object_candidates=0,group_candidates=0,rule_candidates_before_dedup=0,rule_candidates_after_dedup=0,nat_candidates=0,service_intervals=0,service_interval_contexts=0,path_calculation_count=0,path_cache_hit_count=0,processed=0,remaining=0)

    def snapshot(self, name):
        return self.snapshots.get(name)

    def endpoint(self, value, side):
        from backend.services.firewall_path_check import _query_endpoint
        started=time.perf_counter()
        self.operation('RESOLVING_ENDPOINT','Endpoint 확인')
        key = value.strip()
        if key not in self.dns:
            from backend.services.fqdn import normalize_fqdn
            try:normalized=normalize_fqdn(key)
            except ValueError:normalized=key
            cached=next((snapshot.get('resolvedFqdnAddresses',{})[normalized] for snapshot in self.snapshots.values() if normalized in snapshot.get('resolvedFqdnAddresses',{})),None)
            self.dns[key]=_query_endpoint(key,side,(cached or []))
        self.metrics['endpoint_lookup_ms']+=(time.perf_counter()-started)*1000
        return self.dns[key]

    def analyze(self,source,destination,protocol,port,protocol_number,_partition=True):
        self.operation.check()
        key=(str(source),str(destination),protocol,port,protocol_number,_partition)
        if key in self._path_cache:
            self.metrics['path_cache_hit_count']+=1
            return self._path_cache[key]
        result=self._analyze(source,destination,protocol,port,protocol_number,_partition)
        if len(self._path_cache)>=2048:self._path_cache.pop(next(iter(self._path_cache)))
        self._path_cache[key]=result
        return result

    def _analyze(self, source, destination, protocol, port, protocol_number, _partition=True):
        from backend.services.firewall_path_check import normalize_service
        source, destination = str(source or '').strip(), str(destination or '').strip()
        if not source and not destination: raise ValueError('Source 또는 Destination을 입력하세요')
        parse_started=time.perf_counter()
        self.operation('PARSING_INPUT','입력 주소 / 서비스 확인')
        protocol, port, number = normalize_service(protocol, port, protocol_number)
        self.metrics['parse_input_ms']+=(time.perf_counter()-parse_started)*1000
        if not source or not destination:
            return self.reachability(source, destination, protocol, port, number)
        started=time.perf_counter()
        src, dst = self.endpoint(source, 'Source'), self.endpoint(destination, 'Destination')
        self.metrics['normalize_ms']+=(time.perf_counter()-started)*1000
        if not src[1] and not dst[1] and src[0].version != dst[0].version:
            raise ValueError('Source/Destination은 같은 IP address family를 사용해야 합니다')
        base = self.base(source, destination, protocol, port, number, src, dst)
        if not src[1] and not dst[1]:
            if _partition and (src[0].num_addresses>1 or dst[0].num_addresses>1):
                scoped=self.network_analysis(base,src[0],dst[0],protocol,port,number)
                if scoped is not None:return scoped
            if protocol=='IP' and number in {1,6,17,58}:
                effective={1:'ICMP',6:'TCP',17:'UDP',58:'ICMPV6'}[number]
                result=self.service_analysis(base,src[0],dst[0],effective,None) if effective in {'TCP','UDP'} else self.enhance(base,src[0],dst[0],effective,None,None)
                result['summary']['service']=f'IP / Protocol No. {number}'
                return result
            if protocol == 'ANY' or protocol in {'TCP','UDP'} and port is None or protocol == 'IP' and number is None:
                return self.service_analysis(base, src[0], dst[0], protocol, number)
            return self.enhance(base, src[0], dst[0], protocol, port, number)
        sources = src[2] if src[1] else [str(src[0])]
        destinations = dst[2] if dst[1] else [str(dst[0])]
        variants = []
        for i, (s, d) in enumerate(product(sources, destinations)):
            if i >= 256: break
            a, b = ipaddress.ip_network(s), ipaddress.ip_network(d)
            if a.version != b.version:
                pair=self.base(s,d,protocol,port,number)
                pair.update(summary={'status':'UNKNOWN','primaryReason':'IP address family mismatch'},analysisPath=[],progress=progress([],s,d),details={})
                variants.append({'source':s,'destination':d,'summary':pair['summary'],'analysisPath':[],'progress':pair['progress'],'_result':pair});continue
            pair = self.base(s, d, protocol, port, number)
            pair = self.service_analysis(pair, a, b, protocol, number, src[1], dst[1]) if protocol=='ANY' or protocol in {'TCP','UDP'} and port is None or protocol=='IP' and number is None else self.enhance(pair, a, b, protocol, port, number, src[1], dst[1])
            variants.append({'source':s, 'destination':d, 'summary':pair['summary'], 'analysisPath':pair['analysisPath'], 'details':pair['details'], 'progress':pair['progress'], 'networkPath':pair.get('networkPath'),'networkPathVariants':pair.get('networkPathVariants',[]),'serviceVariants':pair.get('serviceVariants',[]), 'returnPath':pair.get('returnPath'), 'serviceResults':pair.get('serviceResults',[]), '_result':pair})
        total = len(sources) * len(destinations)
        signatures = {(item['summary']['status'], tuple((step.get('type'), step.get('firewall'), step.get('ingressZone'), step.get('egressZone'), step.get('status'), (step.get('matchedRule') or {}).get('rule'), step.get('rule'), (step.get('route') or {}).get('network')) for step in item['analysisPath'])) for item in variants}
        if variants:
            inputs=(base['source'],base['destination'])
            base.update(variants[0]['_result'])
            base['source'],base['destination']=inputs
            for variant in variants:variant.pop('_result',None)
            summary = copy.deepcopy(variants[0]['summary']); summary['source'], summary['destination'] = source, destination
            if len(signatures) > 1 or len(variants) != total:
                summary.update(status='WARNING', primaryReason='MIXED RESULT · Resolve IP별 경로/판정 결과가 다릅니다', blockedAt=None, matchedRule=None, action=None, confidence='CONFIRMED')
                summary['causeSummary']=summary['primaryReason']
                summary['warnings'] = _unique(summary.get('warnings', []) + ['Resolve IP별 결과를 선택하여 해당 경로를 볼 수 있습니다'])
            base.update(summary=summary, analysisPath=variants[0]['analysisPath'], pathSteps=variants[0]['analysisPath'], pathContext=variants[0]['source']+' → '+variants[0]['destination'], details={'ipResults':variants})
        else:
            base.update(summary={'status':'UNKNOWN','source':source,'destination':destination,'service':f'{protocol} / {port or "ANY"}',
                'primaryReason':'FQDN Resolve 실패 · 주소 기반 경로 확인 불가','blockedAt':None,'warnings':['DNS가 유효한 주소를 반환하지 않았습니다'],'confidence':'UNKNOWN'}, analysisPath=[], details={'ipResults':[]})
        base['progress'] = variants[0].get('progress', {}) if variants else progress([], source, destination)
        base.update(mode='PATH', resolvedResults=variants, resolvedPairCount=total, analyzedPairCount=len(variants))
        return base

    def _networks(self, value, snapshot):
        from backend.services.firewall_path_check import _networks
        index=next((index for name,index in self.indexes.items() if self.snapshots[name] is snapshot),None)
        if index and value in index.object_networks and index.object_networks[value]:return list(index.object_networks[value])
        try:
            return [ipaddress.ip_network(value, strict=False)]
        except (ValueError, TypeError):
            # SFOS #Interface references are authoritative even if an export's
            # unresolved Object table contains an empty placeholder for the name.
            rows=snapshot.get('interfaces', []) + snapshot.get('aliases', [])
            if isinstance(value,str) and value.startswith('#'):
                for row in rows:
                    if value[1:] in {row.get('Name'),row.get('Hardware')}:
                        try:return [ipaddress.ip_network(row['IP Address'])]
                        except (ValueError,KeyError):return []
                return []
            resolved=_networks(snapshot.get('objects',{}).get(value,''))
            if resolved:return resolved
            if value in snapshot.get('fqdnObjects', {}):
                return [ipaddress.ip_network(address) for pattern in snapshot['fqdnObjects'][value] for address in snapshot.get('resolvedFqdnAddresses',{}).get(pattern,[])]
            for row in rows:
                if value in {row.get('Name'),row.get('Hardware')}:
                    try:return [ipaddress.ip_network(row['IP Address'])]
                    except (ValueError,KeyError):pass
            for mapping in NETWORK_MAPPINGS:
                if value in (mapping.site,*mapping.aliases):return [mapping.network]
        return []

    def base(self, source, destination, protocol, port, number, src=None, dst=None):
        src = src or self.endpoint(source, 'Source')
        dst = dst or self.endpoint(destination, 'Destination')
        return {'source': src[3], 'destination': dst[3], 'protocol': protocol, 'port': port,
            'protocolNumber': number, 'path': [], 'partialPath': False, 'firewalls': [], 'steps': [], 'pathSteps': [],
            'awsSecurityGroups': {}, 'policySummary': {'state':'UNKNOWN','label':'경로 확인 불가'},
            'checkedAt': datetime.now(timezone.utc).isoformat()}

    def _route(self, snapshot, query):
        name = next((name for name, value in self.snapshots.items() if value is snapshot), None)
        started = time.perf_counter()
        try:
            return self.topology.routes.select(name, query) if name else None
        finally:
            self.metrics['route_match_ms'] += (time.perf_counter() - started) * 1000

    def _interface(self, snapshot, route):
        name = next((name for name, value in self.snapshots.items() if value is snapshot), None)
        return self.topology.routes.interface(name, (route or {}).get('interface'))

    def _nat(self,snapshot,source,destination,protocol,port,phase,interface=None,matched_rule=None,ingress=None,egress=None,number=None):
        from backend.services.firewall_path_check import service_match_details, _position
        self.operation('NAT_LOOKUP','NAT 후보 검증')
        started=time.perf_counter();candidates=[];uncertain=[]
        if phase=='DNAT':ingress=ingress or interface
        else:egress=egress or interface
        index=next((self.indexes[name] for name,value in self.snapshots.items() if value is snapshot),None)
        lookup=time.perf_counter()
        ids=(index.nat['Original Source'].find(source)|index.natUnresolved['Original Source'])&(index.nat['Original Destination'].find(destination)|index.natUnresolved['Original Destination']) if index else set()
        if index:
            ids &= index.nat_phases[phase]
            ids &= index.nat_service_index.find(protocol,port,number)
        self.metrics['nat_index_lookup_ms']+=(time.perf_counter()-lookup)*1000
        self._candidate_nats.update((id(snapshot),i) for i in ids)
        self.metrics['candidate_nat_count']=len(self._candidate_nats)
        for i in sorted(ids):
            row=index.nat_rows[i]
            if row.get('Status','').casefold() not in {'enable','enabled'}:continue
            field='Translated Destination' if phase=='DNAT' else 'Translated Source'
            if row.get(field,'').casefold() in {'','original'}:continue
            missing=[];reject=False
            for key,query in [('Original Source',source),('Original Destination',destination)]:
                values=row.get(key,'').splitlines()
                if not values or any(is_wildcard_value(value) for value in values):continue
                networks=[net for value in values for net in self._networks(value,snapshot)]
                if not networks:missing.append(key+' Object missing');continue
                if query is None or not any(query.version==net.version and query.subnet_of(net) for net in networks):reject=True
            services=row.get('Original Service','').splitlines()
            if services and not any(is_wildcard_value(value) for value in services):
                resolved='\n'.join(snapshot.get('services',{}).get(value,'') for value in services)
                if not resolved:missing.append('Original Service Object missing')
                elif not any(service_match_details(protocol,port,'\n'.join(services),line,False,number)['serviceMatch'] for line in normalized_service_lines(resolved,protocol)):reject=True
            candidate_egress=egress
            if phase=='DNAT' and not candidate_egress:
                target=self._translated(row.get('Translated Destination',''),snapshot)
                route=self._route(snapshot,target) if target is not None else None
                candidate_egress=self._interface(snapshot,route) or ({'Name':route['interface'],'Hardware':route['interface']} if route and not route.get('ambiguous') and route.get('interface') else None)
            for key,actual in [('Inbound Interface',ingress),('Outbound Interface',candidate_egress)]:
                selectors=row.get(key,'').splitlines()
                if not selectors or any(is_wildcard_value(value) for value in selectors):continue
                if not actual:missing.append(key+' unavailable');continue
                names={actual.get('Name'),actual.get('Hardware'),actual.get('Parent Interface')}
                if not any(value.lstrip('#') in names for value in selectors):reject=True
            linked=row.get('Linked Firewall Rule','').splitlines()
            if phase=='SNAT' and linked and (not matched_rule or matched_rule.get('rule') not in linked):reject=True
            if reject:continue
            item={'row':row,'warnings':missing}
            (uncertain if missing else candidates).append(item)
        all_candidates=candidates+uncertain
        if len(all_candidates)>1:
            if not index.nat_order_reliable:
                self.metrics['nat_match_ms']+=(time.perf_counter()-started)*1000
                return None,['API에 NAT Position/After 순서가 없어 적용 NAT를 선택할 수 없습니다'],all_candidates
            by_name={row['Rule Name']:i for i,row in ((i,index.nat_rows[i]) for i in ids)}
            all_candidates.sort(key=lambda item:index.nat_order[by_name[item['row']['Rule Name']]])
        self.metrics['nat_match_ms']+=(time.perf_counter()-started)*1000
        if not all_candidates:return None,[],[]
        first=all_candidates[0]
        return (None,first['warnings'],all_candidates) if first['warnings'] else (first,[],all_candidates)

    def _translated(self, value, snapshot):
        networks = self._networks(value, snapshot)
        return networks[0] if len(networks)==1 and networks[0].num_addresses==1 else None

    def network_analysis(self, base, source, destination, protocol, port, number):
        self.operation('CIDR_INDEX_LOOKUP','CIDR Prefix Index 조회')
        from backend.services.firewall_path_check import _networks
        sources={source};destinations={destination};cuts=set();rule_domains={};nat_domains={}
        for _ in range(4):
            old=(len(sources),len(destinations))
            for name,index in self.indexes.items():
                ids=(set().union(*(index.nat['Original Source'].find(q) for q in sources))|index.natUnresolved['Original Source']) & (set().union(*(index.nat['Original Destination'].find(q) for q in destinations))|index.natUnresolved['Original Destination']) & index.nat_service_index.find(protocol,port,number)
                nat_domains.setdefault(name,set()).update(ids)
                expandable=set().union(*(index.nat['Original Source'].find(q) for q in sources)) & set().union(*(index.nat['Original Destination'].find(q) for q in destinations))
                for i in ids & expandable:
                    row=index.nat_rows[i]
                    sources.update(self._networks(row.get('Translated Source',''),self.snapshots[name]))
                    destinations.update(self._networks(row.get('Translated Destination',''),self.snapshots[name]))
            if old==(len(sources),len(destinations)):break
        for name,index in self.indexes.items():
            relevant=(set().union(*(index.rules('Source',q) for q in sources)) &
                set().union(*(index.rules('Destination',q) for q in destinations)) & index.service_index.find(protocol,port,number))
            rule_domains[name]=relevant
            cuts.update(net for i in relevant for net in index.ordered_rules[i]['_Source Networks'])
            cuts.update(net for i in relevant for net in index.ordered_rules[i]['_Destination Networks'])
            cuts.update(index.route_cuts);cuts.update(row['_cidr'] for row in index.connected_records.values())
        cuts.update(ipaddress.ip_network(value) for value in self.topology.aws_addresses)
        cuts.update(ipaddress.ip_network(value) for value in self.topology.addresses)
        # Index boundaries describe predicates, not individual addresses. Aggregate equivalent
        # intervals before the Cartesian product and keep their exact coverage in the result.
        for name,index in self.indexes.items():
            for i in nat_domains.get(name,()):
                for field in ('Original Source','Original Destination'):
                    cuts.update(net for text in index.nat_rows[i].get(field,'').splitlines() for net in self._networks(text,self.snapshots[name]))
        source_sg,source_cuts=self.topology.sg_scope(destinations,False)
        destination_sg,destination_cuts=self.topology.sg_scope(sources,True)
        cuts.update(source_cuts);cuts.update(destination_cuts)
        cuts.update(mapping.network for mapping in NETWORK_MAPPINGS)
        def partition(query,sg_index):
            low,high=int(query.network_address),int(query.broadcast_address)+1
            points={low,high}
            for cut in cuts:
                if cut.version==query.version:
                    a,b=int(cut.network_address),int(cut.broadcast_address)+1
                    if low<a<high:points.add(a)
                    if low<b<high:points.add(b)
            address=ipaddress.IPv4Address if query.version==4 else ipaddress.IPv6Address
            bounds=sorted(points);classes={}
            for a,b in zip(bounds,bounds[1:]):
                self.operation.check()
                scope=ipaddress.ip_network(address(a))
                fingerprint=self._address_class(scope,sg_index,rule_domains,nat_domains)
                value=classes.setdefault(fingerprint,[scope,[]])
                value[1].extend(str(net) for net in ipaddress.summarize_address_range(address(a),address(b-1)))
            return list(classes.values())
        started=time.perf_counter()
        sources,destinations=partition(source,source_sg),partition(destination,destination_sg)
        self.metrics['cidr_index_lookup_ms']+=(time.perf_counter()-started)*1000
        if len(sources)==len(destinations)==1:return None
        cases=[]
        for index,((src,src_coverage),(dst,dst_coverage)) in enumerate(product(sources,destinations)):
            if index>=256:break
            self.operation('DYNAMIC_PATH_ANALYSIS','CIDR 조건별 Path 검증',index,min(len(sources)*len(destinations),256))
            result=self.analyze(str(src),str(dst),protocol,port,number,_partition=False)
            cases.append({'source':str(src),'destination':str(dst),'sourceNetworks':src_coverage,'destinationNetworks':dst_coverage,
                'target':'; '.join(src_coverage)+' → '+'; '.join(dst_coverage),
                'summary':result['summary'],'analysisPath':result['analysisPath'],'progress':result['progress'],
                'networkPath':result.get('networkPath'),'networkPathVariants':result.get('networkPathVariants',[]),'serviceVariants':result.get('serviceVariants',[]),'returnPath':result.get('returnPath'),'serviceResults':result.get('serviceResults',[]),'_result':result})
        representative=next((case for case in cases if case['summary']['status']=='BLOCK'),cases[0])
        original=(base['source'],base['destination'])
        base.update(representative['_result'])
        base['source'],base['destination']=original
        base['summary']=copy.deepcopy(representative['summary'])
        states={case['summary']['status'] for case in cases}
        total=len(sources)*len(destinations)
        if len(states)>1 or len(cases)!=total:
            base['summary'].update(status='WARNING',primaryReason='Network 분석 한도 256개를 초과하여 일부 범위는 미분석입니다' if len(cases)!=total else 'Network 범위별 결과 상이 · 주소 구간별 판정 결과를 제공합니다',blockedAt=None,matchedRule=None,action=None)
            base['summary']['causeSummary']=base['summary']['primaryReason']
        base['summary'].update(source=original[0]['input'],destination=original[1]['input'])
        base['pathContext']='표시 경로: '+representative['target']
        for case in cases:case.pop('_result',None)
        signatures={tuple((step['type'],step.get('firewall'),step['status'],(step.get('matchedRule') or {}).get('rule'),(step.get('route') or {}).get('network'),step.get('rule')) for step in case['analysisPath']) for case in cases}
        uniform=len(signatures)==1 and len(cases)==total
        if uniform:
            base['pathContext']='전체 주소 범위에서 동일한 경로/판정'
            base['progress']=copy.deepcopy(base['progress'])
            base['progress']['nodes'][0]['reason']=original[0]['input']
            if not any(step['type']=='dnat' for step in base['analysisPath']):base['progress']['nodes'][-1]['reason']=original[1]['input']
        base.update(networkResults=[] if uniform else cases,networkCoverage={'total':total,'analyzed':len(cases),'uniform':uniform})
        return base

    def _address_class(self,scope,sg_index=None,rule_domains=None,nat_domains=None,side=None):
        fingerprint=[]
        for name,index in self.indexes.items():
            route=self.topology.routes.select(name,scope)
            fingerprint.append((name,tuple(tuple(sorted(index.rules(field,scope)&rule_domains[name])) for field in ((side,) if side else ('Source','Destination'))),
                tuple(tuple(sorted(index.nat[field].find(scope)&nat_domains.get(name,set()))) for field in ('Original Source','Original Destination','Translated Source','Translated Destination') if side is None or side in field),
                (route or {}).get('network'),(route or {}).get('interface'),(route or {}).get('gateway'),(route or {}).get('ambiguous')))
        endpoint=self.topology.resolve(scope);owner=endpoint.owner or {};aws=endpoint.aws or {}
        fingerprint.append((endpoint.kind,owner.get('firewall'),owner.get('interface'),aws.get('eniId'),
            str(scope) if aws else None,tuple(sorted(sg_index.find(scope))) if sg_index else (),scope.is_global))
        return tuple(fingerprint)

    def policy_candidates(self,snapshot,source,destination,source_fqdn=None,destination_fqdn=None,protocol=None,port=None,number=None,published_destination=None):
        self.operation('POLICY_CANDIDATE_LOOKUP','관련 정책 후보 조회')
        started=time.perf_counter()
        index=next((self.indexes[name] for name,value in self.snapshots.items() if value is snapshot),None)
        if not index:return []
        self.operation('OBJECT_INDEX_LOOKUP','주소 / 그룹 Reverse Index 조회')
        source_ids=index.rules('Source',source,source_fqdn)
        destination_ids=index.rules('Destination',destination,destination_fqdn)
        if published_destination is not None:
            refs=index.interface_by_address.get(str(published_destination.network_address),[])
            destination_ids |= set().union(*(index.interface_rules[row['Name']] for row in refs)) if refs else set()
        ids=source_ids & destination_ids
        self.metrics['object_index_lookup_ms']+=(time.perf_counter()-started)*1000
        self.operation('SERVICE_LOOKUP','서비스 Index 조회')
        service_started=time.perf_counter()
        if protocol is not None:ids &= index.service_index.find(protocol,port,number)
        self.metrics['service_index_lookup_ms']+=(time.perf_counter()-service_started)*1000
        self._candidate_rules.update((id(snapshot),i) for i in ids)
        self.metrics['candidate_rule_count']=len(self._candidate_rules)
        self.metrics['policy_lookup_ms']+=(time.perf_counter()-started)*1000
        return [index.ordered_rules[i] for i in sorted(ids)]

    def decide_policy(self,rows,source,destination,protocol,port,source_zone,destination_zone,number=None,source_fqdn=None,destination_fqdn=None,published_destination=None):
        from backend.services.firewall_path_check import _query_address_match,service_match_details
        from backend.services.firewall_path_decisions import decide_policy,normalized_service_lines
        self.operation('POLICY_VALIDATION','관련 정책 검증',0,len(rows))
        predicates=[]
        for row in rows:
            source_match=_query_address_match(source,source_fqdn,row,'Source',True)
            destination_match=_query_address_match(destination,destination_fqdn,row,'Destination',True)
            resolved='\n'.join(normalized_service_lines(row.get('Service Resolved / Protocol / Port',''),protocol))
            service=service_match_details(protocol,port,row.get('Service',''),resolved,row.get('service_wildcard') is True,number)
            predicates.append((id(row),source_match['match'],source_match['resolverFailed'],destination_match['match'],destination_match['resolverFailed'],
                service['protocolMatch'],service['portMatch'],service['protocolNumberMatch'],service['anyService']))
        key=(tuple(predicates),protocol,number,source_zone,destination_zone,source_fqdn,destination_fqdn,str(published_destination))
        if key not in self._policy_cache:
            self._policy_cache[key]=decide_policy(rows,source,destination,protocol,port,source_zone,destination_zone,number,source_fqdn,destination_fqdn,published_destination)
            if len(self._policy_cache)>4096:self._policy_cache.pop(next(iter(self._policy_cache)))
        value=self._policy_cache[key]
        self.operation('POLICY_VALIDATION','정책 검증 완료',len(rows),len(rows))
        return value  # Read-only decisions; packet builders copy only the surrounding result.

    def scoped_service_slices(self,source,destination,protocol,number,fqdn_mode=False):
        """Collect bounds from address candidates and reachable NAT translations only."""
        sources={source};destinations={destination};policy_ids={};nat_ids={}
        for _ in range(4):
            old=(len(sources),len(destinations))
            for name,index in self.indexes.items():
                src=set().union(*(index.nat['Original Source'].find(q) for q in sources))|index.natUnresolved['Original Source']
                dst=set().union(*(index.nat['Original Destination'].find(q) for q in destinations))|index.natUnresolved['Original Destination']
                ids=src&dst;nat_ids.setdefault(name,set()).update(ids)
                expandable=set().union(*(index.nat['Original Source'].find(q) for q in sources)) & set().union(*(index.nat['Original Destination'].find(q) for q in destinations))
                for i in ids & expandable:
                    row=index.nat_rows[i]
                    for field,target in [('Translated Source',sources),('Translated Destination',destinations)]:
                        if row.get(field,'').casefold()=='masq':continue
                        target.update(self._networks(row.get(field,''),self.snapshots[name]))
            if old==(len(sources),len(destinations)):break
        subsets=[]
        for name,index in self.indexes.items():
            ids=set().union(*(index.rules('Source',q) for q in sources)) & set().union(*(index.rules('Destination',q) for q in destinations))
            from backend.services.firewall_path_check import zone_match
            source_zones={(self.topology.routes.select(name,q) or {}).get('zone') for q in sources}
            destination_zones={(self.topology.routes.select(name,q) or {}).get('zone') for q in destinations}
            ids={i for i in ids if any(zone_match(zone,index.ordered_rules[i].get('Source Zone','')) for zone in source_zones)
                and any(zone_match(zone,index.ordered_rules[i].get('Destination Zone','')) for zone in destination_zones)}
            # An enabled, ordered, fully matching Any-service rule terminates policy search.
            # Lower-priority service bounds cannot change this firewall's decision.
            from backend.services.firewall_path_check import _query_address_match,_position
            terminal=[]
            for i in ids:
                row=index.ordered_rules[i]
                position=_position(str(row.get('_Rule Order',''))) or _position(row.get('_Rule Position',''))
                if position is None or row.get('Status','').casefold() not in {'enable','enabled','활성'}:continue
                if row.get('Action','').casefold() not in {'allow','accept','drop','deny','reject'}:continue
                if not (row.get('service_wildcard') or any(is_wildcard_value(v) for v in (row.get('Service','')+'\n'+row.get('Service Resolved / Protocol / Port','')).splitlines())):continue
                if not all(_query_address_match(q,None,row,'Source',True)['match']=='full' for q in sources):continue
                if not all(_query_address_match(q,None,row,'Destination',True)['match']=='full' for q in destinations):continue
                if not all(zone_match(zone,row.get('Source Zone','')) for zone in source_zones):continue
                if not all(zone_match(zone,row.get('Destination Zone','')) for zone in destination_zones):continue
                terminal.append(position)
            if terminal:
                cutoff=min(terminal)
                ids={i for i in ids if (_position(str(index.ordered_rules[i].get('_Rule Order',''))) or _position(index.ordered_rules[i].get('_Rule Position','')) or -1)<=cutoff}
            policy_ids[name]=ids
            rows=[index.ordered_rules[i] for i in sorted(ids)]
            for i in nat_ids.get(name,()):
                row=index.nat_rows[i]
                rows.append({'Service':row.get('Original Service',''),'Service Resolved / Protocol / Port':row.get('_Service Resolved','')})
            rows += [{'Service':svc.get('service','local'),'Service Resolved / Protocol / Port':'Protocol: '+svc.get('protocol','')+' | Destination: '+str(svc['port'])} for svc in self.snapshots[name].get('localServices',[]) if isinstance(svc.get('port'),int)]
            subsets.append({'rules':rows})
        groups={g for q in sources|destinations for g in (self.topology.resolve(q).aws or {}).get('groupIds',[])}
        sg_rows=[row for g in groups for direction in (False,True) for row in self.topology.sg_rules.get((g,direction),[])]
        key=(protocol,number,tuple((n,tuple(sorted(ids))) for n,ids in policy_ids.items()),tuple((n,tuple(sorted(ids))) for n,ids in nat_ids.items()),tuple(sorted(groups)),tuple(sorted(map(str,sources))),tuple(sorted(map(str,destinations))),fqdn_mode)
        with self.topology.cache_lock:
            cached=self.topology.partition_cache.get(key)
        if cached is not None:return cached
        self.operation('SERVICE_LOOKUP','서비스 범위 후보 조회')
        slices=service_slices(protocol,None,number,subsets,{'security_group_rules':sg_rows})
        slices=self._deduplicate_service_slices(slices,policy_ids,nat_ids,sg_rows,sources,destinations,fqdn_mode)
        with self.topology.cache_lock:
            self.topology.partition_cache[key]=slices
            if len(self.topology.partition_cache)>256:self.topology.partition_cache.popitem(last=False)
        return slices

    def _deduplicate_service_slices(self,slices,policy_ids,nat_ids,sg_rows,sources=(),destinations=(),fqdn_mode=False):
        """Merge adjacent ranges before path validation, only if every service predicate agrees."""
        from backend.services.firewall_path_check import _query_address_match,zone_match,_position
        plans={}
        for name,ids in policy_ids.items():
            index=self.indexes[name]
            fallback=fqdn_mode or any(index.ordered_rules[i].get('_Source Interface Networks') or index.ordered_rules[i].get('_Destination Interface Networks') for i in ids)
            if fallback:plans[name]=None;continue
            variants=[]
            for source,destination in product(sources,destinations):
                source_zone=(self.topology.routes.select(name,source) or {}).get('zone')
                destination_zone=(self.topology.routes.select(name,destination) or {}).get('zone')
                records=[]
                for i in ids:
                    row=index.ordered_rules[i]
                    if row.get('Status','').casefold() not in {'enable','enabled','활성'}:continue
                    if not zone_match(source_zone,row.get('Source Zone','')) or not zone_match(destination_zone,row.get('Destination Zone','')):continue
                    a=_query_address_match(source,None,row,'Source',True);b=_query_address_match(destination,None,row,'Destination',True)
                    failed_a=a['resolverFailed'] or bool(row.get('_Source Missing Objects')) and a['match']!='full'
                    failed_b=b['resolverFailed'] or bool(row.get('_Destination Missing Objects')) and b['match']!='full'
                    if a['match']=='none' and not failed_a or b['match']=='none' and not failed_b:continue
                    position=_position(str(row.get('_Rule Order',''))) or _position(row.get('_Rule Position',''))
                    records.append((i,position,a['match']=='full' and b['match']=='full',failed_a or failed_b,
                        bool(row.get('_Missing Services')) or bool(row.get('Service')) and not row.get('Service Resolved / Protocol / Port') and not row.get('service_wildcard'),
                        a['match']=='partial' or b['match']=='partial'))
                variants.append(records)
            plans[name]=variants
        cache_key=(tuple(slices),tuple((name,None if records is None else frozenset(tuple(sorted(variant)) for variant in records),tuple(sorted(policy_ids.get(name,set()))),tuple(sorted(nat_ids.get(name,set())))) for name,records in sorted(plans.items())),tuple(id(row) for row in sg_rows))
        with self.topology.cache_lock:cached=self.topology.service_class_cache.get(cache_key)
        if cached is not None:return cached
        result=[];last=None
        for protocol,start,end,number in slices:
            self.operation.check()
            key=[protocol,number];merge_key=[protocol,number]
            for name,index in self.indexes.items():
                matched=index.service_index.find(protocol,start,number)&policy_ids.get(name,set())
                # Unknown service syntax stays conservative: preserve the entire matching set.
                compiled=plans.get(name) is not None and protocol in {'TCP','UDP'}
                if plans.get(name) is None or protocol not in {'TCP','UDP'} :
                    policy_signature=tuple(sorted(matched))
                else:
                    from backend.services.firewall_path_check import service_match_details
                    for i in matched & (index.service_index.unknown|index.service_index.protocols.get('IP',set())):
                        row=index.ordered_rules[i]
                        lines=[line for line in normalized_service_lines(row.get('Service Resolved / Protocol / Port',''),protocol) if 'Protocol:' not in line or line.split('Protocol:',1)[1].split('|',1)[0].strip().upper()==protocol]
                        if not service_match_details(protocol,start,row.get('Service',''),'\n'.join(lines),row.get('service_wildcard',False),number)['serviceMatch']:matched.discard(i)
                    variants=[]
                    for records in plans[name]:
                        active=[row for row in records if row[0] in matched and row[2]]
                        positions=[row[1] for row in active]
                        reliable=len(active)<2 or all(value is not None for value in positions) and len(set(positions))==len(positions)
                        first=min(active,key=lambda row:row[1]) if active and reliable and all(value is not None for value in positions) else active[0] if len(active)==1 else None
                        cutoff=first[1] if first else None
                        unresolved=tuple(row[0] for row in records if (row[0] in matched or row[4]) and (row[3] or row[4] and row[0] not in matched) and (cutoff is None or row[1] is None or row[1]<=cutoff))
                        partial=tuple(row[0] for row in records if row[0] in matched and row[5]) if not active else ()
                        variants.append((first[0] if first else None,unresolved,bool(partial),() if reliable else tuple(row[0] for row in active)))
                    policy_signature=tuple(variants)
                nat_signature=tuple(sorted(index.nat_service_index.find(protocol,start,number)&nat_ids.get(name,set())))
                key.append((name,policy_signature,nat_signature))
                merge_key.append((name,tuple((value[0],bool(value[1]),value[2],value[3]) for value in policy_signature) if compiled else policy_signature,nat_signature))
                local_signature=tuple(i for i,row in enumerate(self.snapshots[name].get('localServices',[])) if row.get('protocol')==protocol and row.get('port')==start)
                key.append(local_signature);merge_key.append(local_signature)
            for i,row in enumerate(sg_rows):
                actual=str(row.get('IpProtocol','-1'))
                matches=actual=='-1' or actual.casefold()==protocol.casefold() or actual==str({'TCP':6,'UDP':17,'ICMP':1,'ICMPV6':58}.get(protocol,number))
                if matches and protocol in {'TCP','UDP'} and start is not None:
                    matches=int(row.get('FromPort',0) or 0)<=start<=int(row.get('ToPort',65535) or 65535)
                if matches:key.append(('sg',i));merge_key.append(('sg',i))
            signature=tuple(key);coalesce_signature=tuple(merge_key)
            if result and coalesce_signature==last and start is not None and result[-1][2] is not None and result[-1][2]+1==start:
                result[-1]=(protocol,result[-1][1],end,number,result[-1][4])
            else:result.append((protocol,start,end,number,signature))
            last=coalesce_signature
        with self.topology.cache_lock:
            self.topology.service_class_cache[cache_key]=result
            if len(self.topology.service_class_cache)>512:self.topology.service_class_cache.popitem(last=False)
        return result

    def service_analysis(self, base, source, destination, protocol, number, source_fqdn=None, destination_fqdn=None):
        original_endpoints=(base['source'],base['destination'])
        original_service=(base['protocol'],base['port'],base.get('protocolNumber'))
        key=(str(source),str(destination),protocol,number)
        if key not in self._service_slices:self._service_slices[key]=self.scoped_service_slices(source,destination,protocol,number,bool(source_fqdn or destination_fqdn))
        slices=self._service_slices[key]
        self.metrics['service_interval_contexts']+=len(slices)
        self._service_interval_keys.update((current,start,end,coverage) for current,start,end,coverage,_ in slices)
        self.metrics['service_intervals']=len(self._service_interval_keys)
        cases=[];evaluated={}
        for slice_index,(current,start,end,coverage,decision_key) in enumerate(slices[:1024]):
            self.operation('DYNAMIC_PATH_ANALYSIS','서비스별 Path 검증',slice_index,min(len(slices),1024))
            numbers=list(coverage) if isinstance(coverage,tuple) else [coverage]
            num=numbers[0]
            if decision_key in evaluated:
                original=evaluated[decision_key]
                pair={**original,'port':start,'summary':{**original['summary'],'service':f'{current} / {start}'}}
                path=[];packet_port=start
                for step in original['analysisPath']:
                    incoming_port=packet_port
                    if step['type']=='dnat' and step.get('translation'):
                        translation={**step['translation'],'originalPort':packet_port}
                        if step.get('nat',{}).get('Translated Service','').casefold() in {'','original'}:translation['translatedPort']=packet_port
                        packet_port=translation.get('translatedPort',packet_port)
                        step={**step,'translation':translation}
                    evidence=step.get('decisionEvidence')
                    if evidence and evidence['kind']=='firewall':
                        from backend.services.firewall_decision_evidence import firewall_evidence
                        flow={**evidence['flow'],'port':packet_port,'protocol':current,'protocolNumber':num}
                        evidence=firewall_evidence(self,step['firewall'],flow,step.get('matchedRule'),bool((evidence.get('rule') or {}).get('firstMatchVerified')),evidence['interfaces']['ingress'],evidence['interfaces']['egress'])
                        step={**step,'decisionEvidence':evidence}
                    elif evidence:
                        flow_port=incoming_port if evidence['kind']=='nat' else packet_port
                        evidence={**evidence,'flow':{**evidence.get('flow',{}),'port':flow_port,'protocol':current}}
                        if evidence['kind']=='nat':
                            from backend.services.firewall_decision_evidence import service_condition
                            row=step.get('nat',{});names=row.get('Original Service','')
                            resolved='\n'.join(self.snapshots[step['firewall']].get('services',{}).get(name,'') for name in names.splitlines())
                            evidence['conditions']={**evidence['conditions'],'service':service_condition(self,step['firewall'],names,resolved,current,flow_port,num)}
                        step={**step,'decisionEvidence':evidence}
                    path.append(step)
                pair['analysisPath']=path;pair['pathSteps']=path
                self.metrics['service_path_reused']=self.metrics.get('service_path_reused',0)+1
            else:
                pair=self.base(str(source),str(destination),current,start,num)
                pair=self.enhance(pair,source,destination,current,start,num,source_fqdn,destination_fqdn)
                evaluated[decision_key]=pair
            from backend.services.firewall_network_view import network_signature
            signature=(network_signature(self.network_path(source,destination,current,start,num)),pair['summary']['status'],tuple((step['type'],step.get('firewall'),step['status'],(step.get('matchedRule') or {}).get('rule'),step.get('rule')) for step in pair['analysisPath']))
            if cases and cases[-1]['protocol']==current and cases[-1]['protocolNumber']==num and cases[-1]['_signature']==signature and start is not None and cases[-1]['toPort']==start-1:
                cases[-1]['toPort']=end
                from backend.services.firewall_network_view import _merge_evidence,scope_label
                label=scope_label(current,[{'fromPort':cases[-1]['fromPort'],'toPort':end}])
                cases[-1]['analysisPath']=[_merge_evidence([old,new],label) for old,new in zip(cases[-1]['analysisPath'],pair['analysisPath'])]
            else:
                cases.append({'protocol':current,'fromPort':start,'toPort':end,'protocolNumber':num,'protocolNumbers':numbers if current=='IP' else [],'summary':pair['summary'],
                    'analysisPath':pair['analysisPath'],'networkPath':self.network_path(source,destination,current,start,num),'progress':pair['progress'],'returnPath':pair.get('returnPath'),'_signature':signature,'_result':pair})
        # Group IP protocol numbers with identical outcomes without losing coverage.
        merged=[]
        for case in cases:
            signature=case.pop('_signature')
            if case['protocol']=='IP' and merged and merged[-1]['protocol']=='IP' and merged[-1].get('_signature')==signature:
                merged[-1]['protocolNumbers'].extend(case['protocolNumbers'])
            else:
                case['_signature']=signature
                if case['protocol']=='IP':case.setdefault('protocolNumbers',[case['protocolNumber']])
                merged.append(case)
        for case in merged:case.pop('_signature',None)
        representative=next((case for case in merged if case['summary']['status']=='BLOCK'),merged[0])
        base.update(representative['_result'])
        base['source'],base['destination']=original_endpoints
        base['protocol'],base['port'],base['protocolNumber']=original_service
        usages={(case['_result'].get('endpoints',{}).get('destination') or {}).get('usage') for case in merged}
        for case in merged:case.pop('_result',None)
        base.update(summary=copy.deepcopy(representative['summary']),analysisPath=representative['analysisPath'],progress=representative['progress'],serviceResults=merged,mode='PATH')
        states={case['summary']['status'] for case in merged}
        base['summary']['service']=f'{protocol} / ANY'
        path_signatures={tuple((step['type'],step.get('firewall'),step['status'],(step.get('matchedRule') or {}).get('rule'),step.get('rule')) for step in case['analysisPath']) for case in merged}
        if len(states)>1 or len(path_signatures)>1 or len(slices)>1024:
            base['summary'].update(status='WARNING',primaryReason='서비스 분석 한도 1024개를 초과하여 일부 범위는 미분석입니다' if len(slices)>1024 else '서비스별 결과 상이 · 서비스 범위별 판정 결과를 제공합니다',blockedAt=None,matchedRule=None,action=None,ingressZone=None,egressZone=None,confidence='CONFIRMED')
            base['summary']['causeSummary']=base['summary']['primaryReason']
        elif states=={'BLOCK'}:
            base['summary']['primaryReason']='전체 요청 서비스 범위가 차단됩니다 · '+representative['summary']['primaryReason']
            base['summary']['causeSummary']=base['summary']['primaryReason']
        from backend.services.firewall_network_view import aggregate_network_paths,service_views
        paths=aggregate_network_paths(merged)
        base['networkPath']=paths[0]['networkPath'] if len(paths)==1 else None
        base['networkPathVariants']=paths if len(paths)>1 else []
        base['serviceVariants']=service_views(merged)
        base['analysisPath']=[];base['pathSteps']=[];base['policyDecisions']=[]
        base['path']=[];base['steps']=[];base['firewalls']=[];base['awsSecurityGroups']={}
        base['forwardPath']={'status':'SERVICE_VARIANTS','hopCount':None}
        base['policySummary']={'state':'SERVICE_VARIANTS','label':'서비스별 판정 참조'}
        base['endpoints']={'source':self.topology.resolve(source).public(),'destination':{**self.topology.resolve(destination).public(),'usage':next(iter(usages)) if len(usages)==1 else 'SERVICE_DEPENDENT'}}
        base['details']={}
        base['returnPath']={'required':False,'status':'NOT_REACHED','reason':'서비스별 실제 평가에서 확인합니다','hops':[]}
        base['summary'].update(blockedAt=None,matchedRule=None,action=None,ingressZone=None,egressZone=None)
        base['pathContext']='공통 Network Path · 서비스별 정책 판정과 별도' if len(paths)==1 else '서비스 조건으로 경로/변환이 변경됨'
        base['progress']=progress([],base['source']['input'],base['destination']['input'])
        base.setdefault('details',{})['serviceCoverage']={'partitionCount':len(slices),'analyzedCount':min(len(slices),1024)}
        base['summary']['source']=base['source']['input'];base['summary']['destination']=base['destination']['input']
        return base

    def network_path(self,source,destination,protocol,port,number):
        from backend.services.firewall_packet import DynamicPathBuilder
        from backend.services.firewall_path_check import service_match_details
        services=[]
        for name,index in self.indexes.items():
            masks=index.nat_service_index.find(protocol,port,number)
            unknown=[]
            for i in index.nat_service_index.unknown:
                row=index.nat_rows[i]
                unknown.append((i,tuple(service_match_details(protocol,port,row.get('Original Service',''),line,False,number)['serviceMatch'] for line in normalized_service_lines(row.get('_Service Resolved',''),protocol) or [''])))
            services.append((name,tuple(sorted(masks)),tuple(unknown)))
        key=(str(source),str(destination),protocol,number,tuple(services))
        if key not in self._network_paths:
            self.metrics['network_path_calculation_count']=self.metrics.get('network_path_calculation_count',0)+1
            base=self.base(str(source),str(destination),protocol,port,number)
            value=DynamicPathBuilder(self,network_only=True).build(base,source,destination,protocol,port,number)
            if len(self._network_paths)>=1024:self._network_paths.pop(next(iter(self._network_paths)))
            self._network_paths[key]=value
            return value
        self.metrics['network_path_cache_hit_count']=self.metrics.get('network_path_cache_hit_count',0)+1
        return self._network_paths[key]

    def enhance(self, base, source, destination, protocol, port, number, source_fqdn=None, destination_fqdn=None):
        self.operation('DYNAMIC_PATH_ANALYSIS','Dynamic Path 검증')
        from backend.services.firewall_packet import DynamicPathBuilder
        started = time.perf_counter()
        try:
            self.metrics['path_calculation_count']+=1
            plan=self.network_path(source,destination,protocol,port,number)
            result=DynamicPathBuilder(self).build(base, source, destination, protocol, port, number, source_fqdn, destination_fqdn)
            result['networkPath']=plan
            result['policyDecisions']=result['analysisPath']
            return result
        finally:
            elapsed=(time.perf_counter()-started)*1000
            self.metrics['path_decision_ms']+=elapsed;self.metrics['dynamic_path_ms']+=elapsed

    def reachability(self, source, destination, protocol, port, number):
        from backend.services.firewall_path_check import _networks, _query_address_match, service_match_details, zone_match
        mode='SOURCE_REACHABILITY' if source else 'DESTINATION_EXPOSURE'
        self.operation('CIDR_INDEX_LOOKUP','Source / Destination Prefix Index 조회')
        lookup_started=time.perf_counter()
        value=source or destination; endpoint=self.endpoint(value,'Source' if source else 'Destination')
        known, fqdn, addresses, site=endpoint
        units={}; publications=[];related_policies={};unresolved_search=[];discovery_queries=set();candidate_domains={};nat_domains={}
        for name, config in self.configs.items():
            if not config.get('configured'):continue
            snapshot=self.snapshot(name) or {}
            side='Source' if source else 'Destination';other='Destination' if source else 'Source'
            queries=[known] if known is not None else [ipaddress.ip_network(item) for item in addresses] or [None]
            index=self.indexes[name]
            nat_ids=set()
            fields=('Original Source','Translated Source') if source else ('Original Destination','Translated Destination')
            for field in fields:
                for query in queries:nat_ids.update(index.nat[field].find(query))
            for nat_id in nat_ids:
                nat=snapshot.get('natRules',[])[nat_id]
                if nat.get('Status','').casefold() not in {'enable','enabled'}:continue
                related_field='Original Source' if source else 'Translated Destination'
                queries += [net for item in nat.get(related_field,'').splitlines() for net in self._networks(item,snapshot)]
            discovery_queries.update(q for q in queries if q is not None)
            ids=set()
            self.operation('OBJECT_INDEX_LOOKUP','주소 / 그룹 Reverse Index 조회')
            lookup=time.perf_counter()
            for query in queries:
                found=index.rules(side,query,fqdn)
                members=set(index.hostObjects.find(query));parents=set();pending=list(members)
                while pending:
                    for parent in index.objectParents.get(pending.pop(),()):
                        if parent not in parents:parents.add(parent);pending.append(parent)
                self.metrics['group_candidates']+=len(parents)
                reverse=[i for member in members|parents for member_side,i in index.objects.get(member,()) if member_side==side]
                ids.update(found);ids.update(reverse)
                self.metrics['rule_candidates_before_dedup']+=len(found)+len(reverse)
                self.metrics['cidr_object_candidates']+=len(index.hostObjects.find(query))
            self.metrics['object_index_lookup_ms']+=(time.perf_counter()-lookup)*1000
            lookup=time.perf_counter()
            ids &= index.service_index.find(protocol,port,number)
            self.metrics['service_index_lookup_ms']+=(time.perf_counter()-lookup)*1000
            candidate_domains[name]=set(ids);nat_domains[name]=nat_ids
            self._candidate_rules.update((id(snapshot),i) for i in ids)
            self.metrics['candidate_rule_count']=len(self._candidate_rules)
            self.metrics['rule_candidates_after_dedup']=len(self._candidate_rules)
            for row_id in sorted(ids):
                row=index.ordered_rules[row_id]
                matches = [_query_address_match(query,fqdn,row,side,True) for query in queries]
                match = {'match':'full' if all(item['match']=='full' for item in matches) else 'partial' if any(item['match']!='none' for item in matches) else 'none'}
                if row.get('Status','').casefold() not in {'enable','enabled','활성'}:continue
                if match['match']=='none':
                    if any(item.get('resolverFailed') for item in matches) or row.get('_'+side+' Missing Objects'):
                        unresolved_search.append(name+' '+side+' Object 주소 데이터가 Snapshot에 없습니다')
                    continue
                resolved_service=row.get('Service Resolved / Protocol / Port','')
                if not any(service_match_details(protocol,port,row.get('Service',''),line,row.get('service_wildcard') is True,number)['serviceMatch'] for line in normalized_service_lines(resolved_service,protocol) or ['']) and not row.get('_Missing Services'):continue
                policy_ref={'id':name+':'+str(row_id),'firewall':name,'rule':row.get('Rule Name',''),'action':row.get('Action',''),
                    'source':row.get('Source Object',''),'destination':row.get('Destination Object',''),'service':row.get('Service',''),
                    'status':row.get('Status',''),'snapshotId':index.snapshot_id,'addressRelations':sorted({index.sides[side].relation(query,row_id) for query in queries if query is not None})}
                related_policies[policy_ref['id']]=policy_ref
                names=row.get(other+' Object','').splitlines() or ['ANY'] if row.get(other.lower()+'_wildcard') else row.get(other+' Object','').splitlines()
                for object_name in names:
                    wildcard=is_wildcard_value(object_name) or row.get(other.lower()+'_wildcard') is True
                    networks=self._networks(object_name,snapshot) or _networks(row.get(other+' Resolved','')) if len(names)==1 else self._networks(object_name,snapshot)
                    patterns=snapshot.get('fqdnObjects',{}).get(object_name,[]) or row.get('_'+other+' FQDNs',[])
                    key=(object_name,tuple(map(str,networks)),tuple(patterns),row.get(other+' Zone',''))
                    unit=units.setdefault(key,{'label':('Internet' if row.get(other+' Zone','').casefold()=='wan' else 'ANY / 모든 네트워크') if wildcard else object_name,'object':object_name,
                        'networks':list(map(str,networks)),'fqdns':patterns,'zone':row.get(other+' Zone',''),'site':'','wildcard':wildcard,'partialKnown':False,'firewalls':[],'relatedPolicies':[]})
                    if policy_ref not in unit['relatedPolicies']:unit['relatedPolicies'].append(policy_ref)
                    unit['partialKnown'] = unit['partialKnown'] or match['match']=='partial'
                    unit['site'] = '; '.join(_unique(resolve_input_network(str(net)).get('site','') for net in networks if resolve_input_network(str(net)).get('site') != '미확인'))
                    if name not in unit['firewalls']:unit['firewalls'].append(name)
            if not source:
                publication_ids=set().union(*(index.nat['Translated Destination'].find(query) for query in queries))
                publication_ids &= index.nat_service_index.find(protocol,port,number)
                for nat_id in publication_ids:
                    nat=index.nat_rows[nat_id]
                    if nat.get('Status','').casefold() not in {'enable','enabled'}:continue
                    translated=self._translated(nat.get('Translated Destination',''),snapshot)
                    if translated is not None and known is not None and translated.version==known.version and translated.overlaps(known):
                        publications.append({'firewall':name,'natId':nat_id,'rule':nat['Rule Name'],'publishedVia':nat.get('Original Destination',''),
                                             'originalService':nat.get('Original Service',''),'target':str(translated),'status':nat.get('Status','')})
        self.metrics['cidr_index_lookup_ms']+=(time.perf_counter()-lookup_started)*1000
        groups=[]
        def mini_path(cases,state):
            value=copy.deepcopy(cases[0].get('progress',{})) if cases else {'nodes':[],'links':[]}
            if state=='WARNING':
                value['mixed']=True
                for node in value.get('nodes',[]):
                    if node.get('type')!='source':node['status']='WARNING'
                for link in value.get('links',[]):link.update(active=True,status='WARNING')
            return value
        # Partition the wildcard domain at collected route/object boundaries.
        # Every CIDR is checked as a whole; no individual IP is enumerated.
        wildcard_cache={}
        def wildcard_targets(unit):
            cache_key=(tuple(sorted(unit['firewalls'])),unit['zone'])
            if cache_key in wildcard_cache:return wildcard_cache[cache_key]
            if 'classes' in wildcard_cache:
                value=[(target,coverage) for target,coverage,zones in wildcard_cache['classes'] if not any(zones.get(name) for name in unit['firewalls']) or any(zone_match(zones.get(name),unit['zone']) for name in unit['firewalls'] if zones.get(name))]
                wildcard_cache[cache_key]=value;return value
            version=known.version if known is not None else 4
            cuts=set();known_ids={}
            side='Source' if source else 'Destination';other='Destination' if source else 'Source'
            for name,index in self.indexes.items():
                ids=set().union(*(index.rules(side,q,fqdn) for q in (discovery_queries or {None}))) & index.service_index.find(protocol,port,number)
                known_ids[name]=ids
                for i in ids:cuts.update(index.ordered_rules[i]['_'+other+' Networks'])
                cuts.update(index.route_cuts)
                for field in index.nat:
                    if source and 'Source' in field:continue
                    # Prefix keys, not NAT record scans; isolate translation/publication boundaries.
                    for (v,prefix),addresses in index.nat[field].prefixes.items():
                        if v==version:cuts.update(ipaddress.ip_network((address,prefix)) for address in addresses)
            cuts.update(ipaddress.ip_network(value) for value in self.topology.aws_addresses)
            cuts.update(ipaddress.ip_network(value) for value in self.topology.addresses)
            cuts.update(mapping.network for mapping in NETWORK_MAPPINGS)
            wildcard_sg,sg_cuts=self.topology.sg_scope(discovery_queries,bool(source))
            cuts.update(sg_cuts)
            from backend.services.firewall_configuration import PrefixIndex
            peer_sg=PrefixIndex()
            for key,rows in self.topology.sg_rules.items():
                if source:continue
                if key[1] != (not bool(source)):continue
                for i,row in enumerate(rows):
                    text=row.get('CidrIpv4') or row.get('CidrIpv6')
                    if text:
                        peer_sg.add(text,(key,i));cuts.update(_networks(text))
            peer_sg.freeze()
            wildcard_cache['peer_sg']=peer_sg
            for index in self.indexes.values():cuts.update(row['_cidr'] for row in index.connected_records.values())
            address_type=ipaddress.IPv4Address if version==4 else ipaddress.IPv6Address
            cuts.update(getattr(address_type._constants,'_private_networks',()))
            shared=getattr(address_type._constants,'_public_network',None)
            if shared is not None:cuts.add(shared)
            bits=32 if version==4 else 128
            points={0,1<<bits}
            for cut in cuts:
                if cut.version==version:points.update((int(cut.network_address),int(cut.broadcast_address)+1))
            wildcard_cache['cuts']=cuts
            boundaries=sorted(points)
            address=ipaddress.IPv4Address if version==4 else ipaddress.IPv6Address
            grouped={}
            for low,high in zip(boundaries,boundaries[1:]):
                scope=ipaddress.ip_network(address(low))
                zones={};fingerprint=[]
                for name,index in self.indexes.items():
                    snapshot=self.snapshots[name];route=self._route(snapshot,scope)
                    if route and route.get('zone'):zones[name]=route['zone']
                    rows=index.rules(other,scope)&known_ids[name]
                    field='Original Destination' if source else 'Original Source'
                    fixed='Original Source' if source else 'Original Destination'
                    fixed_ids=set().union(*(index.nat[fixed].find(q) for q in (discovery_queries or {None})))|index.natUnresolved[fixed]
                    nat_candidates=tuple(sorted((index.nat[field].find(scope)|index.natUnresolved[field]) & fixed_ids & index.nat_service_index.find(protocol,port,number)))
                    fingerprint.append((name,tuple(sorted(rows)),(route or {}).get('network'),(route or {}).get('interface'),(route or {}).get('gateway'),nat_candidates))
                endpoint=self.topology.resolve(scope)
                owner=endpoint.owner or {};aws=endpoint.aws or {}
                fingerprint.append((endpoint.kind,owner.get('firewall'),owner.get('interface'),aws.get('eniId'),str(scope) if aws else None,tuple(sorted(wildcard_sg.find(scope)))))
                group=grouped.setdefault(tuple(fingerprint),[str(scope),[],zones])
                group[1].extend(str(net) for net in ipaddress.summarize_address_range(address(low),address(high-1)))
            wildcard_cache['classes']=list(grouped.values())
            value=[(target,coverage) for target,coverage,zones in wildcard_cache['classes'] if not any(zones.get(name) for name in unit['firewalls']) or any(zone_match(zones.get(name),unit['zone']) for name in unit['firewalls'] if zones.get(name))]
            wildcard_cache[cache_key]=value
            return value
        # Prepare the entire opposite domain once, then intersect Object prefixes by index.
        if units and not source:
            wildcard_targets(next(iter(units.values())))
            from backend.services.firewall_configuration import PrefixIndex
            opposite=PrefixIndex()
            for i,(_,coverage,_) in enumerate(wildcard_cache['classes']):
                for text in coverage:opposite.add(text,i)
            opposite.freeze()
        else:opposite=None
        def scoped_targets(unit):
            if unit['wildcard']:return wildcard_targets(unit)
            if source:return [(target,[target]) for target in (unit['networks'] or [item for item in unit['fqdns'] if '*' not in item])]
            grouped={}
            for text in unit['networks']:
                query=ipaddress.ip_network(text)
                for i in opposite.find(query):
                    for text in wildcard_cache['classes'][i][1]:
                        net=ipaddress.ip_network(text)
                        if net.version!=query.version or not net.overlaps(query):continue
                        cut=net if net.subnet_of(query) else query
                        group=grouped.setdefault(i,[str(ipaddress.ip_network(cut.network_address)),[]])
                        group[1].append(str(cut))
            return list(grouped.values()) or [(target,[target]) for target in unit['fqdns'] if '*' not in target]
        known_scopes=[(value,[value])]
        if units and not source and known is not None and known.num_addresses>1:
            low,high=int(known.network_address),int(known.broadcast_address)+1
            points={low,high}
            cuts=wildcard_cache['cuts'] | {net for name,index in self.indexes.items() for i in candidate_domains.get(name,()) for net in index.ordered_rules[i]['_'+side+' Networks']}
            for cut in cuts:
                if cut.version!=known.version:continue
                a,b=int(cut.network_address),int(cut.broadcast_address)+1
                if low<a<high:points.add(a)
                if low<b<high:points.add(b)
            address=ipaddress.IPv4Address if known.version==4 else ipaddress.IPv6Address
            bounds=sorted(points);classes={}
            for a,b in zip(bounds,bounds[1:]):
                self.operation.check();scope=ipaddress.ip_network(address(a))
                fingerprint=self._address_class(scope,wildcard_cache['peer_sg'],candidate_domains,nat_domains,side)
                group=classes.setdefault(fingerprint,[str(scope),[]])
                group[1].extend(str(net) for net in ipaddress.summarize_address_range(address(a),address(b-1)))
            known_scopes=list(classes.values())
        self.metrics['known_scope_count']=len(known_scopes)
        self.metrics['opposite_scope_count']=len(wildcard_cache.get('classes',[]))
        self.metrics['nat_candidates']=len({(name,i) for name,ids in nat_domains.items() for i in ids})
        self.metrics['remaining']=min(len(units),500)
        pair_results={}
        def analyze_pair(src,dst):
            self.operation.check()
            partition=bool(source) and (not unit['wildcard'] or known is not None and known.num_addresses>1)
            key=(src,dst,protocol,port,number,partition)
            if key in pair_results:
                self.metrics['path_cache_hit_count']+=1
                return pair_results[key]
            result=self.analyze(src,dst,protocol,port,number,_partition=partition)
            # Every value is also referenced by the output; no duplicate result copies.
            pair_results[key]=result
            return result
        for unit_index,unit in enumerate(list(units.values())[:500]):
            self.operation.set_scope(unit_index,min(len(units),500))
            self.operation('DYNAMIC_PATH_ANALYSIS','후보 주소 범위별 Path 검증',unit_index,min(len(units),500))
            scopes=scoped_targets(unit)
            targets=[target for target,coverage in scopes]
            cases=[]
            for target,coverage in scopes:
                variants=[]
                for fixed,fixed_coverage in known_scopes:
                    try:
                        result=analyze_pair(fixed if source else target,target if source else fixed)
                        variants.append({'target':'; '.join(fixed_coverage),'source':fixed if source else target,'destination':target if source else fixed,
                            'sourceNetworks':fixed_coverage if source else coverage,'destinationNetworks':coverage if source else fixed_coverage,
                            'summary':result['summary'],'analysisPath':result['analysisPath'],'progress':result.get('progress',{}),'returnPath':result.get('returnPath'),
                            'networkPath':result.get('networkPath'),'networkPathVariants':result.get('networkPathVariants',[]),'serviceVariants':result.get('serviceVariants',[]),
                            'serviceResults':result.get('serviceResults',[]),'networkResults':result.get('networkResults',[]),'resolvedResults':result.get('resolvedResults',[]),'pathContext':result.get('pathContext'),'details':result.get('details',{})})
                    except ValueError:variants.append({'target':target,'summary':{'status':'UNKNOWN','primaryReason':'Object에 유효한 주소/FQDN이 없습니다'},'analysisPath':[]})
                if not variants:continue
                chosen=next((case for case in variants if case['summary']['status']=='BLOCK'),variants[0])
                states={case['summary']['status'] for case in variants}
                combined={**chosen,'target':target,'coveredNetworks':coverage,'source':value if source else target,'destination':target if source else value}
                if len(variants)>1:
                    combined['networkResults']=variants
                    combined['summary']={**chosen['summary'],'source':value if source else target,'destination':target if source else value}
                    if len(states)>1:combined['summary'].update(status='WARNING',primaryReason='입력 Network 범위별 정책 결과가 다릅니다',blockedAt=None,matchedRule=None,action=None)
                    if len(states)>1:combined['summary']['causeSummary']=combined['summary']['primaryReason']
                cases.append(combined)
            states={case['summary']['status'] for case in cases}
            state=next(iter(states)) if len(states)==1 else 'WARNING' if states else 'UNKNOWN'
            reason='정책 Object/Zone 범위를 실제 Path Engine으로 분석했습니다' if cases else 'API 결과에 Object 주소/FQDN이 없어 분석할 수 없습니다'
            if unit['wildcard']:reason='전체 주소 범위를 같은 정책/경로 조건별로 묶어 분석했습니다'
            if cases and len(states)>1:reason='범위별 결과 상이 · 각 Network의 허용/차단 결과를 제공합니다'
            if unit['partialKnown'] and state=='WARNING':reason='입력 Network/Resolve 범위별 허용/차단 결과가 다릅니다'
            groups.append({**unit,'status':state,'reason':reason,'results':cases,'policyCount':len(unit['relatedPolicies']),'miniPath':mini_path(cases,state)})
            if not source:
                for publication in publications:
                    snapshot=self.snapshots[publication['firewall']]
                    published=[str(net) for item in publication['publishedVia'].splitlines() for net in self._networks(item,snapshot)]
                    for address in published:
                        exposure_cases=[]
                        pub_index=self.indexes[publication['firewall']]
                        for target in targets:
                            target_net=ipaddress.ip_network(target,strict=False) if '/' in target or target.replace('.','').isdigit() else None
                            if target_net is not None and publication['natId'] not in (pub_index.nat['Original Source'].find(target_net)|pub_index.natUnresolved['Original Source']):continue
                            result=analyze_pair(target,address)
                            exposure_cases.append({'target':target,'source':target,'destination':address,'summary':result['summary'],
                                'analysisPath':result['analysisPath'],'progress':result.get('progress',{}),'serviceResults':result.get('serviceResults',[])})
                        states={case['summary']['status'] for case in exposure_cases}
                        groups.append({**unit,'label':unit['label']+' → Published '+address,'publication':publication,
                            'status':next(iter(states)) if len(states)==1 else 'WARNING' if states else 'UNKNOWN',
                            'reason':'DNAT 공개 주소를 통한 실제 경로 분석','results':exposure_cases,'policyCount':len(unit['relatedPolicies']),'miniPath':mini_path(exposure_cases,next(iter(states)) if len(states)==1 else 'WARNING')})
            self.metrics['processed']=unit_index+1;self.metrics['remaining']=min(len(units),500)-unit_index-1
        self.operation.set_scope(min(len(units),500),min(len(units),500))
        self.operation('GROUPING_RESULTS','검증 결과 그룹화',len(groups),len(groups))
        warnings=[]
        if len(units)>500:warnings.append('500개 그룹 분석 한도 · 나머지 범위 미확인')
        failures=[f'{name} {entity}: {message}' for name,snapshot in self.snapshots.items() for entity,message in snapshot.get('configurationErrors',{}).items()]
        warnings.extend(failures)
        summary={'status':('UNKNOWN' if not self.snapshots or failures or unresolved_search else 'BLOCK') if not groups else 'WARNING' if warnings or len({group['status'] for group in groups}) > 1 or any(group['status'] in {'WARNING','UNKNOWN'} for group in groups) else 'BLOCK' if all(group['status']=='BLOCK' for group in groups) else 'PASS',
            'source':source,'destination':destination,'service':f'{protocol} / {port if port is not None else "ANY"}',
            'primaryReason':'정책 Object/Network/Zone별 접근 범위 분석 완료' if groups else '입력에 대응하는 정책 Object/접근 범위가 수집된 API 결과에 없습니다', 'blockedAt':None,'warnings':_unique(warnings),'confidence':'INFERRED'}
        if not groups and self.snapshots and not failures and not unresolved_search:summary['primaryReason']='수집된 방화벽 정책에 입력/서비스와 일치하는 항목이 없습니다 · 기본 Drop 기준'
        if not groups and unresolved_search:summary['primaryReason']=unresolved_search[0]
        if not groups and failures:summary['primaryReason']='접근 범위 분석에 필요한 API 조회 실패: '+failures[0]
        return {'mode':mode,'analysisMode':'SOURCE_ONLY' if source else 'DESTINATION_ONLY','relatedPolicies':list(related_policies.values()),'policyCount':len(related_policies),'summary':summary,'groups':groups,'analysisPath':[], 'details':{'publishedServices':publications,
            'configurationErrors':failures},'progress':{'nodes':[],'links':[]},'source':site if source else None,'destination':site if destination else None,
            'protocol':protocol,'port':port,'protocolNumber':number,'checkedAt':datetime.now(timezone.utc).isoformat()}
