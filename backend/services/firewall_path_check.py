from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.services.fqdn import fqdn_matches, normalize_fqdn, resolve_fqdn
from backend.services.firewall_routes import parse_unicast_routes
from backend.services.firewall import FirewallClient, FirewallService, parse_status
from backend.services.aws_security_group_path import AwsSecurityGroupPathService, firewall_step, policy_summary
from backend.services.firewall_network_mapping import IP_TOKEN, MASKED_NETWORK, determine_firewall_path, expected_zones_for_path, resolve_input_network
from backend.services.firewall_rule_export import ENTITIES, _nodes, is_wildcard_value, parse_firewall_rules


PORT_RANGE = re.compile(r"(?<!\d)(\d{1,5})(?:\s*[:-]\s*(\d{1,5}))?(?!\d)")


def _networks(text: str) -> list[ipaddress.IPv4Network]:
    remaining, values = text, []
    for match in MASKED_NETWORK.finditer(text):
        try: values.append(ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False))
        except ValueError: pass
        remaining = remaining.replace(match.group(0), " ")
    for token in IP_TOKEN.findall(remaining):
        try: values.append(ipaddress.ip_network(token, strict=False))
        except ValueError: pass
    for start, end in re.findall(r"((?:\d{1,3}\.){3}\d{1,3})\s*-\s*((?:\d{1,3}\.){3}\d{1,3})", text):
        try: values.extend(ipaddress.summarize_address_range(ipaddress.ip_address(start), ipaddress.ip_address(end)))
        except ValueError: pass
    return list(dict.fromkeys(values))


def address_match_details(requested: ipaddress.IPv4Network, objects: str, resolved: str, semantic_wildcard: bool = False) -> dict[str, Any]:
    values = [value.strip() for value in f"{objects}\n{resolved}".splitlines() if value.strip()]
    wildcard = semantic_wildcard or any(is_wildcard_value(value) for value in values)
    if wildcard:
        return {"match": "full", "wildcard": True, "resolverFailed": False}
    partial = False
    networks = _networks(resolved)
    for network in networks:
        if requested.version != network.version: continue
        if requested.subnet_of(network):
            return {"match": "full", "wildcard": False, "resolverFailed": False}
        if requested.overlaps(network): partial = True
    return {"match": "partial" if partial else "none", "wildcard": False, "resolverFailed": bool(objects.strip()) and not networks}


def address_match(requested: ipaddress.IPv4Network, objects: str, resolved: str, semantic_wildcard: bool = False) -> str:
    return address_match_details(requested, objects, resolved, semantic_wildcard)["match"]


@lru_cache(maxsize=4096)
def zone_match(expected: str | None, rule_zones: str) -> bool:
    if not expected:
        return True
    zones = [value.strip() for value in re.split(r"[\n,;]", rule_zones) if value.strip()]
    return any(is_wildcard_value(value) or value.casefold() == expected.casefold() for value in zones)


@lru_cache(maxsize=16384)
def service_match_details(protocol: str, port: int | None, service_names: str, resolved: str,
                          semantic_wildcard: bool = False, protocol_number: int | None = None) -> dict[str, Any]:
    any_service = semantic_wildcard or any(is_wildcard_value(value) for value in f"{service_names}\n{resolved}".splitlines())
    if any_service:
        return {"protocolMatch": True, "portMatch": True, "protocolNumberMatch": True, "serviceMatch": True,
                "anyService": True, "serviceProtocols": ["ANY"], "servicePorts": ["ANY"], "serviceProtocolNumbers": ["ANY"]}
    protocol = protocol.upper()
    protocols: list[str] = []
    ports: list[str] = []
    protocol_numbers: list[str] = []
    protocol_match = protocol == "ANY"
    port_match = port is None
    protocol_number_match = protocol_number is None
    for line in resolved.splitlines():
        match = re.search(r"Protocol:\s*([^|]+)", line, re.I)
        if not match:
            continue
        service_protocol = match.group(1).strip().upper()
        if service_protocol not in protocols:
            protocols.append(service_protocol)
        line_protocol_match = protocol == "ANY" or service_protocol == protocol
        if line_protocol_match:
            protocol_match = True
        number = re.search(r"Protocol Number:\s*([^|]+)", line, re.I)
        if number:
            number_text = number.group(1).strip()
            if number_text and number_text not in protocol_numbers:
                protocol_numbers.append(number_text)
            if protocol == "IP" and protocol_number is not None:
                protocol_number_match = protocol_number_match or any(
                    int(value) == protocol_number for value in re.findall(r"\d+", number_text)
                )
        destination = re.search(r"Destination:\s*([^|]+)", line, re.I)
        if not destination:
            if line_protocol_match and port is None:
                port_match = True
            continue
        port_text = destination.group(1).strip()
        if port_text and port_text not in ports:
            ports.append(port_text)
        for start, end in PORT_RANGE.findall(destination.group(1)):
            if line_protocol_match and (port is None or int(start) <= port <= int(end or start)):
                port_match = True
                break
    service_match = protocol_match and port_match and protocol_number_match
    return {"protocolMatch": protocol_match, "portMatch": port_match, "protocolNumberMatch": protocol_number_match,
            "serviceMatch": service_match, "anyService": False, "serviceProtocols": protocols,
            "servicePorts": ports, "serviceProtocolNumbers": protocol_numbers}


def service_match(protocol: str, port: int | None, service_names: str, resolved: str, semantic_wildcard: bool = False) -> bool:
    return service_match_details(protocol, port, service_names, resolved, semantic_wildcard)["serviceMatch"]


def _position(value: str) -> int | None:
    match = re.fullmatch(r"\s*#?(\d+)\s*", value or "")
    return int(match.group(1)) if match else None


def _action_state(candidate: dict[str, Any]) -> str:
    action = candidate["action"].casefold()
    return "allow" if action in {"allow", "accept"} else "deny" if action in {"deny", "drop", "reject"} else "matched"


def _query_address_match(network, fqdn, row, side, allow_resolved=False):
    prepared=row.get('_'+side+' Address Index')
    if not fqdn:
        if prepared is not None:
            # OR semantics: an established numeric/alias/group match dominates unresolved peers.
            if prepared.contains(network):return {'match':'full','wildcard':bool(prepared.any),'resolverFailed':False}
            result={'match':'partial' if prepared.find(network) else 'none','wildcard':False,
                'resolverFailed':bool(row.get(side+' Object','')) and not prepared.prefixes and not row.get('_'+side+' EmptyGroup')}
        else:
            result=address_match_details(network,row.get(side+' Object',''),row.get(side+' Resolved',''),row.get(side.lower()+'_wildcard') is True)
        if result['match']=='full':return {**result,'resolverFailed':False}
        pending=row.get('_'+side+' Unresolved FQDNs',row.get('_'+side+' FQDNs',[]))
        return {**result,'resolverFailed':result['resolverFailed'] or bool(pending) or bool(row.get('_'+side+' Missing Objects'))}
    wildcard = row.get(f'{side.lower()}_wildcard') is True or any(is_wildcard_value(value) for value in row.get(f'{side} Object', '').splitlines())
    matched = wildcard or any(fqdn_matches(fqdn, pattern) for pattern in row.get(f'_{side} FQDNs', []))
    if allow_resolved and network is not None:
        numeric = address_match_details(network, row.get(f'{side} Object', ''), row.get(f'{side} Resolved', ''))
        matched = matched or numeric['match'] == 'full'
    return {'match': 'full' if matched else 'none', 'wildcard': wildcard, 'resolverFailed': False}


def _query_endpoint(value, side, cached_addresses=None):
    try:
        network = ipaddress.ip_network(value, strict=False)
        return network, None, [], resolve_input_network(value)
    except ValueError:
        if '/' in value:
            raise ValueError(f'{side} IP 또는 CIDR을 확인하세요')
        fqdn = normalize_fqdn(value, side=side)
        addresses = resolve_fqdn(fqdn) if cached_addresses is None else cached_addresses
        network = ipaddress.ip_network(addresses[0]) if len(addresses) == 1 else None
        endpoint = resolve_input_network(str(network)) if network else None
        endpoint = {**(endpoint or {'network': '', 'site': 'FQDN', 'category': '', 'managedFirewall': ''}),
                    'input': fqdn, 'fqdn': fqdn, 'resolvedIps': addresses}
        return network, fqdn, addresses, endpoint


def normalize_service(protocol, port, protocol_number):
    protocol = (protocol or "ANY").strip().upper()
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9 _+./-]{0,31}", protocol):
        raise ValueError("Protocol 형식을 확인하세요")
    normalized_port = None if port is None or str(port).strip().upper() in {"", "ANY"} else int(port)
    if normalized_port is not None and not 1 <= normalized_port <= 65535:
        raise ValueError("Destination Port는 비우거나 1~65535 범위여야 합니다")
    if protocol not in {"TCP", "UDP"}:
        normalized_port = None
    normalized_protocol_number = None if protocol_number is None or str(protocol_number).strip() == "" else int(protocol_number)
    if normalized_protocol_number is not None and protocol != "IP":
        raise ValueError("Protocol Number는 IP Protocol에서만 사용할 수 있습니다")
    if normalized_protocol_number is not None and not 0 <= normalized_protocol_number <= 255:
        raise ValueError("Protocol Number는 비우거나 0~255 범위여야 합니다")
    return protocol, normalized_port, normalized_protocol_number


def match_rules(
    rows: list[dict[str, Any]],
    source: ipaddress.IPv4Network,
    destination: ipaddress.IPv4Network,
    protocol: str = "ANY",
    port: int | None = None,
    expected_source_zone: str | None = None,
    expected_destination_zone: str | None = None,
    protocol_number: int | None = None,
    destination_fqdn: str | None = None,
    source_fqdn: str | None = None,
    resolved_fqdn_addresses: bool = False,
    published_destination=None,
) -> dict[str, Any]:
    protocol = protocol.upper()
    broad_query = protocol == "ANY" or (protocol in {"TCP", "UDP"} and port is None) or (protocol == "IP" and protocol_number is None)
    matches = []
    evaluations = []
    for row in rows:
        source_result = _query_address_match(source, source_fqdn, row, 'Source', resolved_fqdn_addresses)
        destination_result = _query_address_match(destination, destination_fqdn, row, 'Destination', resolved_fqdn_addresses)
        destination_basis='translated_or_current'
        if published_destination is not None and row.get('_Destination Interface Networks'):
            published=address_match_details(published_destination,'\n'.join(row['_Destination Interface Networks']),'\n'.join(row['_Destination Interface Networks']))
            if published['match']=='full':
                destination_result=published;destination_basis='published_interface_reference'

        source_match, destination_match = source_result["match"], destination_result["match"]
        source_zone_match = zone_match(expected_source_zone, row.get("Source Zone", ""))
        destination_zone_match = zone_match(expected_destination_zone, row.get("Destination Zone", ""))
        service = service_match_details(protocol, port, row.get("Service", ""), row.get("Service Resolved / Protocol / Port", ""), row.get("service_wildcard") is True, protocol_number)
        active = row.get("Status", "") == "활성" or row.get("Status", "").casefold() in {"enable", "enabled"}
        address_candidate = source_match == destination_match == "full" and source_zone_match and destination_zone_match
        reject_reasons = []
        if not active: reject_reasons.append("status_inactive")
        if source_result["resolverFailed"]: reject_reasons.append("source_resolver_failed")
        if destination_result["resolverFailed"]: reject_reasons.append("destination_resolver_failed")
        if source_match != "full": reject_reasons.append("source_partial" if source_match == "partial" else "source_no_match")
        if destination_match != "full": reject_reasons.append("destination_partial" if destination_match == "partial" else "destination_no_match")
        if not source_zone_match: reject_reasons.append("source_zone_no_match")
        if not destination_zone_match: reject_reasons.append("destination_zone_no_match")
        if not broad_query and not service["protocolMatch"]: reject_reasons.append("protocol_no_match")
        if not broad_query and not service["portMatch"]: reject_reasons.append("port_no_match")
        if not broad_query and not service["protocolNumberMatch"]: reject_reasons.append("protocol_number_no_match")
        evaluation = {
            "rule": row.get("Rule Name", ""),
            "status": row.get("Status", ""),
            "action": row.get("Action", ""),
            "sourceMatch": source_match,
            "destinationMatch": destination_match,
            "destinationMatchBasis": destination_basis,
            **service,
            "sourceZone": row.get("Source Zone", ""),
            "destinationZone": row.get("Destination Zone", ""),
            "service": row.get("Service", ""),
            "serviceResolved": row.get("Service Resolved / Protocol / Port", ""),
            "sourceObject": row.get("Source Object", ""),
            "sourceResolved": row.get("Source Resolved", ""),
            "destinationObject": row.get("Destination Object", ""),
            "destinationResolved": row.get("Destination Resolved", ""),
            "position": _position(str(row.get("_Rule Order", ""))) or _position(str(row.get("_Rule Position", ""))),
            "positionSource": row.get("_Rule Order Source", "numeric_position" if _position(str(row.get("_Rule Position", ""))) is not None else ""),
            "fullMatch": address_candidate and service["serviceMatch"],
            "addressCandidate": address_candidate,
            "source_match": source_match,
            "destination_match": destination_match,
            "source_zone_match": source_zone_match,
            "destination_zone_match": destination_zone_match,
            "protocol_match": service["protocolMatch"],
            "port_match": service["portMatch"],
            "source_wildcard": source_result["wildcard"],
            "destination_wildcard": destination_result["wildcard"],
            "source_resolver_failed": source_result["resolverFailed"],
            "destination_resolver_failed": destination_result["resolverFailed"],
            "broad_query": broad_query,
            "full_match": address_candidate and service["serviceMatch"],
            "reject_reason": ",".join(reject_reasons),
        }
        evaluations.append(evaluation)
        if address_candidate:
            matches.append(evaluation)
    full = [item for item in matches if item["fullMatch"]]
    active = [item for item in full if item["status"] == "활성" or item["status"].casefold() in {"enable", "enabled"}]
    if broad_query:
        if len(active) == 1 and active[0]["anyService"]:
            return {"state": _action_state(active[0]), "orderReliable": True, "matchedRule": active[0], "matches": matches, "evaluations": evaluations, "broadQuery": True}
        if active:
            return {"state": "service_varies", "orderReliable": len(active) == 1, "matchedRule": None, "matches": matches, "evaluations": evaluations, "broadQuery": True}
        return {"state": "no_matching_rule", "orderReliable": True, "matchedRule": None, "matches": matches, "evaluations": evaluations, "broadQuery": True}
    if len(active) == 1:
        return {"state": _action_state(active[0]), "orderReliable": True, "matchedRule": active[0], "matches": matches, "evaluations": evaluations, "broadQuery": False}
    if len(active) > 1:
        positions = [item["position"] for item in active]
        if all(position is not None for position in positions) and len(set(positions)) == len(positions):
            first = min(active, key=lambda item: item["position"])
            state = _action_state(first)
            return {"state": state, "orderReliable": True, "orderSource": first["positionSource"], "matchedRule": first, "matches": matches, "evaluations": evaluations}
        return {"state": "order_check_required", "orderReliable": False, "matchedRule": None, "matches": matches, "evaluations": evaluations}
    return {"state": "no_matching_rule", "orderReliable": True, "matchedRule": None, "matches": matches, "evaluations": evaluations, "broadQuery": False}



def match_static_route(routes: list[dict[str, str]], destination: ipaddress.IPv4Network) -> dict[str, str] | None:
    candidates = []
    for route in routes:
        if route.get("status", "").strip().casefold() in {"disable", "disabled", "inactive", "off"}:
            continue
        try:
            suffix = route["netmask"] or "32"
            network = ipaddress.ip_network(route["destination"] if "/" in route["destination"] else f"{route['destination']}/{suffix}", strict=False)
        except ValueError:
            continue
        if destination.version == network.version and destination.subnet_of(network): candidates.append((network.prefixlen, route, str(network)))
    if not candidates: return None
    _prefix, route, network = max(candidates, key=lambda item: item[0])
    return {**route, "network": network}


class FirewallPathCheckService:
    def __init__(self, root: Path, ttl_seconds: int = 300):
        self.root, self.ttl_seconds = root, ttl_seconds
        self.firewalls = FirewallService(root)
        from backend.services.firewall_configuration import FirewallConfigurationStore
        self.configuration = FirewallConfigurationStore(root,self.firewalls,self._collect_snapshot)

    def _collect_snapshot(self, config: dict[str, Any], refresh: bool = True) -> dict[str, Any]:
        """Online collection only. Never consult the analysis Snapshot-only reader."""
        from backend.services.firewall_rule_export import _object_maps, _fqdn_object_patterns, _safe_export_error
        from backend.services.firewall_nat import parse_nat_rules
        from backend.services.firewall_network_export import parse_interfaces, parse_aliases, parse_zones, parse_gateways
        from backend.services.firewall_configuration import validate_response, normalize_objects, failure_diagnostic, log_failure
        client=FirewallClient(config)
        payloads,errors,diagnostics={},{},[]
        last_entity=['FirewallRule']
        collected=[0]
        native_get=client.get
        def tracked_get(entity):
            self.configuration.report_collection(config['name'],entity,collected[0],len(ENTITIES)+7)
            last_entity[0]=entity
            response=native_get(entity)
            collected[0]+=1
            return response
        client.get=tracked_get
        def failed(exc,entity,stage,raw=None):
            diagnostic=failure_diagnostic(exc,config['name'],entity,stage,raw)
            errors[entity]=_safe_export_error(exc,entity)
            diagnostics.append(diagnostic);log_failure(diagnostic)
        def read(entity):
            raw=None;stage='api_request'
            try:
                raw=client.get(entity);stage='response_validation'
                return validate_response(raw,entity)
            except Exception as exc:
                failed(exc,entity,stage,raw);return None
        raw=None;stage='api_request';rule_entity='FirewallRule'
        try:
            rule_response=client.get_rules_compatible()
            raw=rule_response['raw'];rule_entity=rule_response['entity'];stage='response_validation'
            payloads['Rule']=validate_response(raw,rule_entity)
        except Exception as exc:failed(exc,last_entity[0],stage,raw)
        for entity in ENTITIES:
            raw=read(entity)
            if raw is not None:payloads[entity]=raw
        try:rows,_=parse_firewall_rules(payloads,rule_entity) if 'Rule' in payloads else ([],[])
        except Exception as exc:
            rows=[];failed(exc,rule_entity,'parse',payloads.get('Rule'))
        snapshot={'rules':rows,'routes':[],'routeError':'','natRules':[],'interfaces':[],'aliases':[],
            'zones':[],'gateways':[],'configurationErrors':errors,'collectionDiagnostics':diagnostics,
            'objects':{},'services':{},'fqdnObjects':{},'checkedAt':datetime.now(timezone.utc).isoformat()}
        try:
            snapshot['objects'],snapshot['services']=_object_maps(payloads)
            snapshot['fqdnObjects']=_fqdn_object_patterns(payloads)
        except Exception as exc:failed(exc,'Objects','normalize')
        for entity in ('UnicastRoute','NATRule','Interface','Alias','Zone','GatewayConfiguration'):
            raw=read(entity)
            if raw is None:
                if entity=='UnicastRoute':snapshot['routeError']=errors[entity]
                continue
            try:
                if entity=='UnicastRoute':snapshot['routes']=parse_unicast_routes(raw)
                elif entity=='NATRule':snapshot['natRules']=parse_nat_rules(raw,rows)
                elif entity=='Interface':snapshot['interfaces']=parse_interfaces(raw)
                elif entity=='Alias':snapshot['aliases']=parse_aliases(raw,snapshot['interfaces'])
                elif entity=='Zone':snapshot['zones']=parse_zones(raw,snapshot['interfaces'])
                else:snapshot['gateways'],snapshot['gatewayTimeouts']=parse_gateways(raw)
            except Exception as exc:
                failed(exc,entity,'parse',raw)
                if entity=='UnicastRoute':snapshot['routeError']=errors[entity]
        self.configuration.report_collection(config['name'],'Normalize',0,0)
        try:normalize_objects(payloads,snapshot)
        except Exception as exc:failed(exc,'Objects','normalize')
        snapshot['confirmedEmptyRules']=bool(re.search(r'(?:totalrecords|totalcount|total)[=\s>]+[\"\']?0(?:[\"\'<\s])',payloads.get('Rule',''),re.I))
        return snapshot

    def _snapshot(self, config, refresh=False):
        snapshot=self.configuration.get(config['name'])
        if snapshot is None:
            return {'rules':[],'routes':[],'interfaces':[],'aliases':[],'zones':[],'gateways':[],'natRules':[],
                'objects':{},'services':{},'fqdnObjects':{},'configurationErrors':{'FirewallRule':'Configuration Snapshot 없음 · 최신 정보 다시 조회를 실행하세요','NATRule':'Configuration Snapshot 없음'},
                'routeError':'Configuration Snapshot 없음','checkedAt':''}
        return snapshot

    def analysis_snapshots(self, refresh=False):
        # Only the published Memory generation is visible to normal queries.
        with self.configuration.lock:
            return dict(self.configuration.snapshots)

    def check_job(self,payload,progress):
        from backend.services.firewall_path_payload import pack_path_result,cached_path_result
        from backend.services.firewall_operation import OperationProgress
        started=time.perf_counter()
        source,destination=str(payload.get('source','')).strip(),str(payload.get('destination','')).strip()
        protocol,port,number=normalize_service(str(payload.get('protocol','ANY') or 'ANY'),payload.get('port'),payload.get('protocolNumber'))
        with self.configuration.lock:
            topology=self.configuration.topology
            state=repr(self.configuration.status['firewalls'])
        key=(source,destination,protocol,port,number,state)
        cached=None
        if topology is not None:
            with topology.cache_lock:cached=topology.wire_cache.get(key)
        finalizing=OperationProgress('path_analysis',progress,timeout=65)
        if cached is not None:
            finalizing('FINALIZING','분석 결과 준비')
            result=cached_path_result(cached,round((time.perf_counter()-started)*1000,3))
            finalizing('COMPLETED','Firewall Path 분석 완료',1,1)
            return result
        def report(value):
            if value.get('stage')!='COMPLETED':progress(value)
        result=self.check(source,destination,protocol,port,protocol_number=number,progress_callback=report,timeout_seconds=60)
        finalizing('FINALIZING','분석 결과 전송 준비')
        packed=pack_path_result(result)
        if topology is not None:
            with topology.cache_lock:
                topology.wire_cache[key]=packed
                if len(topology.wire_cache)>4:topology.wire_cache.popitem(last=False)
        finalizing('COMPLETED','Firewall Path 분석 완료',1,1)
        return packed

    def check(self, source_value: str = '', destination_value: str = '', protocol: str = "ANY", port: Any = None,
              refresh: bool = False, protocol_number: Any = None, progress_callback=None, timeout_seconds=60) -> dict[str, Any]:
        from backend.services.firewall_path_analysis import PathAnalysis
        if not str(source_value or "").strip() and not str(destination_value or "").strip():raise ValueError("Source 또는 Destination을 입력하세요")
        normalize_service(protocol,port,protocol_number)
        started=time.perf_counter()
        if refresh:self.configuration.refresh()
        from backend.services.firewall_operation import OperationProgress
        operation=OperationProgress('path_analysis',progress_callback,timeout=timeout_seconds)
        operation('STARTING','Firewall Path 분석 시작')
        analysis=PathAnalysis(self,False,operation=operation)
        import copy
        normalized=normalize_service(protocol,port,protocol_number)
        key=(str(source_value or '').strip(),str(destination_value or '').strip(),*normalized)
        with analysis.topology.cache_lock:
            cached=analysis.topology.query_cache.get(key)
        if cached is not None:
            result=copy.deepcopy(cached);analysis.metrics['cache_hit']=True;analysis.metrics['path_cache_hit_count']=1
        else:
            try:result=analysis.analyze(source_value,destination_value,protocol,port,protocol_number)
            except Exception as exc:
                if isinstance(exc,TimeoutError):
                    import logging
                    fields=('cidr_object_candidates','group_candidates','rule_candidates_before_dedup','rule_candidates_after_dedup','nat_candidates','service_intervals','service_interval_contexts','path_calculation_count','path_cache_hit_count','processed','remaining','known_scope_count','opposite_scope_count')
                    logging.getLogger('smu.firewall.path').warning('Path analysis bounded failure exception_type=%s metrics=%s elapsed_ms=%.3f',type(exc).__name__,{key:analysis.metrics.get(key,0) for key in fields},(time.perf_counter()-started)*1000)
                operation.fail('Firewall Path 분석 실패')
                raise
            analysis.metrics['cache_hit']=False
            with analysis.topology.cache_lock:
                analysis.topology.query_cache[key]=copy.deepcopy(result)
                if len(analysis.topology.query_cache)>16:analysis.topology.query_cache.popitem(last=False)
        if not analysis.snapshots and not analysis.aws_data:
            result['summary'].update(status='UNKNOWN',primaryReason='Configuration Snapshot이 없습니다. 최신 정보 다시 조회를 먼저 실행해 주세요.')
        stamps={name:snapshot.get('checkedAt','') for name,snapshot in analysis.snapshots.items() if snapshot.get('checkedAt')}
        operation('FINALIZING','분석 결과 준비')
        result['configuration']={'refreshedAt':analysis.configuration_metadata.get('last_successful_refresh') or (min(stamps.values()) if stamps else None),'firewalls':stamps,
            'snapshots':{name:snapshot.get('metadata',{}).get('snapshot_id') for name,snapshot in analysis.snapshots.items()}}
        result['configuration']['awsCollectedAt']=(analysis.topology.aws_data.get('metadata') or {}).get('fetched_at')
        result['configuration']['topologySnapshots']=analysis.topology.snapshot_ids
        refresh_status=self.configuration.info().get('firewalls',{})
        result['configuration']['refreshStatus']=refresh_status
        used=set(result.get('path',[]))
        used.update(step.get('firewall') for group in result.get('groups',[]) for case in group.get('results',[]) for step in case.get('analysisPath',[]) if step.get('firewall'))
        for name in used:
            if refresh_status.get(name,{}).get('refresh_status')=='failed':
                message=name+' Configuration 최신화 실패 · 이전 정상 Snapshot으로 분석했습니다'
                result.setdefault('findings',[]).append({'severity':'WARNING','message':message})
                result['summary'].setdefault('warnings',[]).append(message)
                if result['summary']['status']=='PASS':result['summary']['status']='WARNING'
        analysis.metrics['work_units']=operation.work
        analysis.metrics.update(object_lookup_ms=analysis.metrics['object_index_lookup_ms'],service_lookup_ms=analysis.metrics['service_index_lookup_ms'],nat_lookup_ms=analysis.metrics['nat_index_lookup_ms'],total_nat_count=sum(len(index.nat_rows) for index in analysis.indexes.values()))
        result['metrics']={**analysis.metrics,'total_ms':round((time.perf_counter()-started)*1000,3)}
        import logging
        logging.getLogger('smu.firewall.path').debug('Path analysis mode=%s metrics=%s',result.get('mode'),result['metrics'])
        operation('COMPLETED','Firewall Path 분석 완료',1,1)
        return result
