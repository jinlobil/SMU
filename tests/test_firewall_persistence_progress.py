"""Offline persistence, real job stages, bounded work and prefix queries."""
import json
import threading
import time
from datetime import timedelta

import pytest

from backend.services.firewall_path_check import FirewallPathCheckService
from backend.services.jobs import JobManager
from test_firewall_configuration_bootstrap import native,finished,NAMES
from test_firewall_daily_schedule import daily
from test_firewall_dynamic_packet import service,topology,policy


def unpack(value):
    if value.get('format')!='smu-firewall-path-graph-v1':return value
    nodes=[[] if node['type']=='list' else {} for node in value['nodes']]
    def read(item):
        if isinstance(item,dict):
            if '$path_ref' in item:return nodes[item['$path_ref']]
            return value['texts'][item['$path_text']]
        return item
    for output,node in zip(nodes,value['nodes']):
        if node['type']=='list':output.extend(read(item) for item in node['items'])
        else:output.update((key,read(item)) for key,item in node['items'].items())
    return read(value['root'])


def test_generation_files_and_restart_never_require_online_refresh(native,monkeypatch):
    current,client,calls,_=native
    client.post('/api/firewall/configuration/refresh');state=finished(client)
    store=current.configuration
    pointer=json.loads((store.directory/'current.json').read_text())
    assert pointer['snapshot_id']==state['metadata']['snapshot_id']
    assert store.active_directory==store.directory/'generations'/pointer['snapshot_id']
    assert {p.name for p in store.active_directory.iterdir()}=={name.casefold()+'.json' for name in NAMES}|{'aws_network.json','topology.json','metadata.json','index.json'}
    expected=state['configuration']['refreshedAt'];before=len(calls)
    from backend.services.firewall import FirewallClient
    monkeypatch.setattr(FirewallClient,'get',lambda *args:pytest.fail('restart queried Firewall'))
    restored=FirewallPathCheckService(store.root)
    assert restored.configuration.info()['configuration']['refreshedAt']==expected
    restored.check('10.0.0.10','203.0.113.10','TCP',443)
    assert len(calls)==before
    # Repeated page status reads must use the same persisted successful timestamp.
    for _ in range(3):assert client.get('/api/firewall/configuration/status').json()['data']['configuration']['refreshedAt']==expected


def test_pointer_save_failure_keeps_previous_complete_generation(native,monkeypatch):
    current,client,_,_=native;store=current.configuration
    client.post('/api/firewall/configuration/refresh');finished(client)
    previous=store.topology;pointer=(store.directory/'current.json').read_bytes()
    old={name:store.path(name).read_bytes() for name in NAMES};metadata=store.info()['metadata']
    from backend.services.refresh import RefreshService
    save=RefreshService.save_json_atomic
    def fail(self,path,value):
        if path.name=='current.json':raise OSError('synthetic publication failure')
        return save(self,path,value)
    monkeypatch.setattr(RefreshService,'save_json_atomic',fail)
    client.post('/api/firewall/configuration/refresh');state=finished(client)
    assert state['progress']['stage']=='FAILED'
    assert store.topology is previous and state['metadata']==metadata
    assert (store.directory/'current.json').read_bytes()==pointer
    assert all(store.path(name).read_bytes()==value for name,value in old.items())
    restored=FirewallPathCheckService(store.root)
    assert restored.configuration.metadata==metadata
    assert restored.configuration.topology.snapshot_ids==previous.snapshot_ids


def test_refresh_progress_and_analysis_job_are_actual_backend_state(native,monkeypatch):
    current,client,calls,state=native;entered=threading.Event();release=threading.Event()
    def hold(name,entity):
        if not entered.is_set():entered.set();assert release.wait(3)
    state['hook']=hold
    client.post('/api/firewall/configuration/refresh')
    assert entered.wait(2)
    progress=client.get('/api/firewall/configuration/status').json()['data']['progress']
    assert progress['status']=='running' and progress['stage'].startswith('FETCH_')
    assert progress['entity'] and progress['firewall'] and progress['updated_at']
    release.set();assert finished(client)['progress']['stage']=='COMPLETED'
    count=len(calls)
    import backend.app as app
    monkeypatch.setattr(app,'job_manager',JobManager())
    response=client.post('/api/jobs/firewall-path-analysis',json={'source':'10.0.0.10','destination':'203.0.113.10','protocol':'TCP','port':443,'refresh':True})
    assert response.status_code==202
    identifier=response.json()['data']['id']
    deadline=time.monotonic()+3
    while time.monotonic()<deadline:
        job=client.get('/api/jobs/'+identifier).json()['data']
        if job['status'] in {'completed','failed'}:break
        time.sleep(.01)
    assert job['status']=='completed' and unpack(job['result'])['configuration']['refreshedAt']
    assert job['progress']['stage']=='COMPLETED' and len(calls)==count


def test_job_watchdog_seals_timeout_without_late_completion():
    manager=JobManager();release=threading.Event()
    def task(progress):
        progress({'operation':'path_analysis','status':'running','stage':'POLICY_VALIDATION','message':'검증','current':0,'total':1,'updated_at':'fixture'})
        release.wait(2)
        progress({'stage':'COMPLETED'})
        return {'late':True}
    created=manager.create('firewall-path-analysis',task,timeout_seconds=.03)
    try:
        time.sleep(.06)
        job=manager.get(created['id'])
        assert job['status']=='failed' and job['progress']['stage']=='FAILED'
        release.set();time.sleep(.03)
        assert manager.get(created['id'])['status']=='failed'
        assert manager.get(created['id'])['result'] is None
    finally:release.set()


def test_analysis_timeout_and_real_stages_do_not_refresh(tmp_path,monkeypatch):
    current=service(tmp_path,topology());events=[]
    monkeypatch.setattr(current.configuration,'refresh',lambda:pytest.fail('implicit refresh'))
    result=current.check('10.41.0.25','10.42.0.25','TCP',443,progress_callback=events.append)
    stages={item['stage'] for item in events}
    assert {'STARTING','PARSING_INPUT','RESOLVING_ENDPOINT','POLICY_CANDIDATE_LOOKUP','POLICY_VALIDATION','DYNAMIC_PATH_ANALYSIS','FINALIZING','COMPLETED'}<=stages
    assert result['metrics']['total_ms']>=0
    with pytest.raises(TimeoutError):current.check('10.41.0.25','10.42.0.25','TCP',443,timeout_seconds=0)


def test_manual_successful_kst_snapshot_skips_scheduled_and_startup_refresh(daily):
    scheduler,calls,clock=daily;clock[0]=clock[0].replace(hour=9)
    # UTC previous date, KST today: persisted metadata is authoritative, including manual refresh.
    stamp=clock[0].replace(hour=1).astimezone(__import__('datetime').timezone.utc).isoformat()
    scheduler.firewall_configuration_info=lambda:{'configuration':{'refreshedAt':stamp}}
    scheduler._run_cycle();assert calls==[]
    clock[0]+=timedelta(days=1)
    scheduler._run_cycle(firewall_only=True);assert len(calls)==1


@pytest.mark.parametrize('mode',['source','destination'])
def test_cidr_uses_prefix_candidates_without_ip_expansion_or_raw_scan(tmp_path,monkeypatch,mode):
    import ipaddress
    from test_firewall_published_index import IndexedOnly
    snapshots=topology();snapshots['Hub']['rules']=[policy('range',source='10.41.0.0/23',destination='10.42.0.0/23')]
    current=service(tmp_path,snapshots)
    monkeypatch.setattr(ipaddress.IPv4Network,'hosts',lambda *args:pytest.fail('expanded CIDR hosts'))
    monkeypatch.setattr(ipaddress.IPv4Network,'__iter__',lambda *args:pytest.fail('iterated CIDR addresses'))
    for snapshot in snapshots.values():
        for table in ('rules','natRules','routes'):snapshot[table]=IndexedOnly(snapshot[table])
    start=time.monotonic()
    result=current.check('10.41.0.0/23' if mode=='source' else '', '10.42.0.0/23' if mode=='destination' else '', 'TCP',None)
    assert result['groups'] and time.monotonic()-start<3
    assert result['metrics']['candidate_rule_count']<=2


def test_prefix_relationships_preserve_group_overlap():
    import ipaddress
    from backend.services.firewall_configuration import PrefixIndex
    index=PrefixIndex()
    index.add('172.22.4.0/23','exact')
    index.add('172.22.0.0/16','parent')
    index.add('172.22.4.128/25','child')
    index.add('172.22.4.128/25\n172.23.0.0/24','mixed-group')
    index.freeze();query=ipaddress.ip_network('172.22.4.0/23')
    assert index.find(query)=={'exact','parent','child','mixed-group'}
    assert {name:index.relation(query,name) for name in index.find(query)}=={'exact':'EXACT','parent':'CONTAINED_BY','child':'CONTAINS','mixed-group':'OVERLAP'}
    assert index.relation(query,'missing')=='NO_MATCH'


def test_service_class_reuse_matches_unmerged_reference_and_keeps_port_ranges(tmp_path,monkeypatch):
    import ipaddress
    from backend.services.firewall_path_analysis import PathAnalysis
    snapshots=topology();hub=snapshots['Hub']
    row=policy('two ports',source='9.9.9.9',destination='10.42.0.25')
    row.update({'Service':'multi','Service Resolved / Protocol / Port':'Protocol: TCP | Destination: 80\nProtocol: TCP | Destination: 443'})
    hub['rules']=[row,policy('drop remaining',action='Drop',source='9.9.9.9',destination='10.42.0.25',order=2)]
    current=service(tmp_path,snapshots)
    optimized=current.check('9.9.9.9','10.42.0.25','TCP',None)
    assert optimized['metrics'].get('service_path_reused',0)>0
    def raw(self,slices,*args):return [(*scope,('unique',i)) for i,scope in enumerate(slices)]
    monkeypatch.setattr(PathAnalysis,'_deduplicate_service_slices',raw)
    current.configuration.topology.query_cache.clear();current.configuration.topology.partition_cache.clear()
    reference=current.check('9.9.9.9','10.42.0.25','TCP',None)
    for port in (1,79,80,81,442,443,444,65535):
        def signature(result):
            case=next(scope for scope in result['serviceResults'] if scope['fromPort']<=port<=scope['toPort'])
            return case['summary']['status'],[(step['type'],step['status'],(step.get('matchedRule') or {}).get('rule')) for step in case['analysisPath']]
        assert signature(optimized)==signature(reference)


def test_startup_catches_missed_success_even_after_prior_failed_attempt_once(daily,tmp_path):
    from backend.services.settings import SchedulerService
    scheduler,calls,clock=daily;clock[0]=clock[0].replace(hour=9)
    def fail():calls.append(1);raise TimeoutError()
    scheduler.firewall_configuration_refresh=fail
    scheduler._run_cycle();assert len(calls)==1
    restarted=SchedulerService(tmp_path,object(),firewall_configuration_refresh=fail,
        firewall_configuration_info=lambda:{'configuration':{'refreshedAt':(clock[0]-timedelta(days=1)).isoformat()}})
    assert restarted._daily_due_at()<=clock[0].timestamp()
    restarted._run_cycle(firewall_only=True);restarted._run_cycle(firewall_only=True)
    assert len(calls)==2


def test_lossless_job_graph_prevents_repeated_result_expansion():
    from backend.services.firewall_path_payload import pack_path_result
    common={'reason':'Evidence '*100,'matchedRule':{'rule':'same rule','status':'PASS'}}
    original={'cases':[{'summary':common,'analysisPath':[common]} for _ in range(100)]}
    packed=pack_path_result(original);restored=unpack(packed)
    assert restored==original
    assert restored['cases'][0]['summary'] is restored['cases'][99]['analysisPath'][0]
    assert len(json.dumps(packed))<len(json.dumps(original))/5


def test_wire_cache_is_generation_and_refresh_status_bound(tmp_path,monkeypatch):
    import backend.services.firewall_path_payload as wire
    current=service(tmp_path,topology());calls=[];pack=wire.pack_path_result
    monkeypatch.setattr(wire,'pack_path_result',lambda value:calls.append(1) or pack(value))
    query={'source':'10.41.0.25','destination':'10.42.0.25','protocol':'TCP','port':443}
    first=unpack(current.check_job(query,lambda value:None))
    warm=unpack(current.check_job(query,lambda value:None))
    assert len(calls)==1 and warm['metrics']['cache_hit']
    assert first['summary']==warm['summary']
    current.configuration.status['firewalls']['Edge']={'refresh_status':'failed','last_refresh_attempt':'fixture attempt'}
    stale=unpack(current.check_job(query,lambda value:None))
    assert len(calls)==2
    assert stale['summary']['status']=='WARNING'
    from backend.services.firewall_topology import TopologyIndex
    store=current.configuration
    store.topology=TopologyIndex(store.snapshots,store.indexes,store.aws_data)
    current.check_job(query,lambda value:None)
    assert len(calls)==3


def test_legacy_analysis_http_refresh_flag_never_collects(native,monkeypatch):
    current,client,calls,_=native
    monkeypatch.setattr(current.configuration,'refresh',lambda *args:pytest.fail('analysis refreshed Configuration'))
    response=client.post('/api/firewall/path-check',json={'source':'10.0.0.10','destination':'203.0.113.10','protocol':'TCP','refresh':True})
    assert response.status_code==200
    assert 'Configuration Snapshot이 없습니다' in response.json()['data']['summary']['primaryReason']
    assert not calls


def test_invalid_aws_shape_cannot_publish_partial_generation(native,monkeypatch):
    current,client,_,_=native;store=current.configuration
    client.post('/api/firewall/configuration/refresh');finished(client)
    old=store.topology;pointer=(store.directory/'current.json').read_bytes()
    monkeypatch.setattr(store,'collect_aws_topology',lambda:{'instances':'invalid inventory shape'})
    client.post('/api/firewall/configuration/refresh');state=finished(client)
    assert store.topology is old and (store.directory/'current.json').read_bytes()==pointer
    assert any(value['error_code']=='invalid_aws_topology' for value in state['firewalls'].values())


def test_synchronous_analysis_timeout_is_explicit_without_exception_dump(native,monkeypatch):
    current,client,_,_=native
    def timeout(*args,**kwargs):raise TimeoutError('DO_NOT_RETURN_INTERNAL_EXCEPTION')
    monkeypatch.setattr(current,'check',timeout)
    response=client.post('/api/firewall/path-check',json={'source':'10.0.0.10','protocol':'TCP'})
    assert response.status_code==408
    assert response.json()['error']['code']=='PATH_ANALYSIS_TIMEOUT'
    assert 'DO_NOT_RETURN' not in response.text


def test_successful_publication_is_not_reclassified_by_a_late_deadline(native,monkeypatch):
    current,client,_,_=native;expired=[False]
    from backend.services.firewall_operation import OperationProgress
    from backend.services.refresh import RefreshService
    check=OperationProgress.check;save=RefreshService.save_json_atomic
    def deadline(operation):
        if expired[0]:raise TimeoutError('deadline after successful publication')
        return check(operation)
    def publish(self,path,value):
        result=save(self,path,value)
        if path.name=='current.json':expired[0]=True
        return result
    monkeypatch.setattr(OperationProgress,'check',deadline)
    monkeypatch.setattr(RefreshService,'save_json_atomic',publish)
    client.post('/api/firewall/configuration/refresh');state=finished(client)
    assert state['progress']['stage']=='COMPLETED'
    assert state['metadata']['status']=='success'
    assert all(row['refresh_status']=='success' for row in state['firewalls'].values())
