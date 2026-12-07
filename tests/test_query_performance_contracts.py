"""Index-first, fixed SQL count and independent request/count contracts."""
import ast,json,logging,sqlite3,threading,time
from contextlib import contextmanager
from pathlib import Path
import pytest
from fastapi import Body,FastAPI,Query,Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from backend.services.timeline import TimelineService
from backend.services.sensitive import SensitiveService,SensitiveIndexUnavailable
from backend.services.indexing import IndexService
from backend.services.event_display_exceptions import EventDisplayExceptionService
from test_timeline_initialization import app_fixture


def events(n=220):
 for i in range(n):
  for user in ['Alice','Bob']:
   for k in range(3):
    yield dict(time=f'2026-12-{1+i//1440:02} {i//60%24:02}:{i%60:02}:{k:02}',source='File',user=user,userId=user.lower(),asset='HOST-'+user,dept='IT',event='file',summary='needle' if k==0 else 'other',raw={'path':rf'C:\docs\{user}-{k}.pdf'})


def test_identity_groups_have_immediate_precomputed_counts_and_fixed_query_count(tmp_path):
 s=TimelineService(tmp_path);s.store.trace_sql=True;s.store.replace(events(),full=True)
 ten=s.search('Alice','',{'File'},limit=10);hundred=s.search('Alice','',{'File'},limit=100)
 assert ten['metrics']['query_count']==hundred['metrics']['query_count']<=6
 assert len(hundred['groups'])==100
 assert all(g['count']==3 and g['identity']=='Alice' and g['count_origin']=='precomputed' and g['start_time']<=g['end_time'] for g in hundred['groups'])
 assert s.counts('Alice','',{'File'})['totalEvents']==660
 with s.store.connection() as db:
  ctes,where,params,*_=s.store.group_predicate('Alice','',{'File'},False)
  plan=' '.join(str(tuple(row)) for row in db.execute('EXPLAIN QUERY PLAN '+s.store.with_clause(ctes)+'SELECT g.group_id FROM timeline_groups g WHERE '+where,[*s.store.cte_params(ctes),*params]))
 assert 'timeline_group_values' in plan and 'timeline_events' not in plan
 # Arbitrary query-time predicates cannot use an unfiltered stored count.
 filtered=s.search('Alice','needle',{'File'})
 assert all(g['count']==1 and g['count_origin']=='filtered_batch' for g in filtered['groups'])
 rules=EventDisplayExceptionService(tmp_path);rules.save(dict(name='one',value='Alice-0.pdf',matching='contains'))
 excluded=s.search('Alice','',{'File'});assert all(g['count']==2 for g in excluded['groups'])


def test_independent_count_job_does_not_delay_groups_health_or_other_count(tmp_path):
 s=TimelineService(tmp_path);s.store.replace(events(2),full=True);app,manager,jobs,_=app_fixture(tmp_path,s)
 original=s.counts;entered=threading.Event();release=threading.Event()
 def slow(*args):
  if args[-1]=='events':entered.set();assert release.wait(5)
  return original(*args)
 s.counts=slow
 with TestClient(app) as client:
  first=client.post('/api/jobs/timeline-count',json={'user':'Alice','sources':['File'],'count_kind':'events'}).json()['data']['id']
  assert entered.wait(1)
  second=client.post('/api/jobs/timeline-count',json={'user':'Alice','sources':['File'],'count_kind':'groups'}).json()['data']['id']
  for _ in range(100):
   if jobs.get(second)['status']=='completed':break
   time.sleep(.005)
  assert jobs.get(second)['result']['totalGroups']==2
  assert jobs.get(first)['status']=='running'
  started=time.perf_counter();response=client.get('/api/timeline?user=Alice&sources=File');assert response.status_code==200 and time.perf_counter()-started<1
  assert response.json()['data']['groups'][0]['count']==3
  assert client.get('/api/health').status_code==200
  release.set()


def file_record(source='DLP',identifier='one'):
 return dict(id='file-'+identifier,source=source,name=identifier+'.pdf',path='C:/docs/'+identifier+'.pdf',category='c',time='2026-12-01',user='Alice',dept='IT',event='write',raw={})


def test_sensitive_missing_index_is_fast_explicit_and_never_scans(tmp_path,monkeypatch,caplog):
 s=SensitiveService(tmp_path);monkeypatch.setattr(s,'file_records',lambda *a,**k:pytest.fail('Silent cache scan'))
 with caplog.at_level(logging.WARNING,logger='smu.sensitive.performance'):
  result=s.query('files','','',{'DLP','Outbound Mail'},0,50)
 assert result['source']=='index-unavailable' and result['total'] is None and result['partial']
 assert all(state['reason']=='index_missing' for state in result['sourceStatus'].values())
 assert 'fallback=disabled' in caplog.text and 'index_missing' in caplog.text
 assert not s.index_path.exists()  # query must never create/rebuild a database


def test_sensitive_one_bad_source_keeps_healthy_index_result(tmp_path,monkeypatch):
 index=IndexService(tmp_path);index._build_sensitive([file_record(),file_record('Outbound Mail','mail')],[])
 s=SensitiveService(tmp_path);monkeypatch.setattr(s,'file_records',lambda *a,**k:pytest.fail('No fallback'))
 with sqlite3.connect(s.index_path) as db:db.execute("UPDATE sensitive_files_index SET record_json='invalid JSON' WHERE source='Outbound Mail'")
 result=s.query('files','','',{'DLP','Outbound Mail'},0,50)
 assert result['source']=='sqlite-index' and result['total']==1 and result['items'][0]['source']=='DLP'
 assert result['sourceStatus']['DLP']['status']=='READY'
 assert result['sourceStatus']['Outbound Mail']['status']=='FAILED' and result['partial']
 assert s.query('files','','',{'DLP'},0,50)['total']==1


@pytest.mark.parametrize('failure,reason',[('schema','schema_mismatch'),('corrupt','index_corrupt'),('table','table_missing'),('locked','database_locked')])
def test_sensitive_diagnoses_index_failures_without_cache_scan(tmp_path,monkeypatch,failure,reason):
 index=IndexService(tmp_path);index._build_sensitive([file_record()],[]);s=SensitiveService(tmp_path)
 monkeypatch.setattr(s,'file_records',lambda *a,**k:pytest.fail('Silent scan'))
 lock=None
 if failure=='corrupt':s.index_path.write_bytes(b'not a database')
 else:
  with sqlite3.connect(s.index_path) as db:
   if failure=='schema':db.execute('ALTER TABLE sensitive_files_index RENAME COLUMN record_json TO wrong')
   elif failure=='table':db.execute('DROP TABLE sensitive_files_index')
   else:db.execute('PRAGMA journal_mode=DELETE')
  if failure=='locked':lock=sqlite3.connect(s.index_path);lock.execute('BEGIN EXCLUSIVE')
 try:
  started=time.perf_counter();result=s.query('files','','',{'DLP'},0,50)
  assert time.perf_counter()-started<1
  assert result['sourceStatus']['DLP']['reason']==reason
 finally:
  if lock:lock.rollback();lock.close()


def test_sensitive_index_cache_parity_and_explicit_recovery_only_first_page(tmp_path):
 path=tmp_path/'cache/dlp/2026-12-01.jsonl';path.parent.mkdir(parents=True)
 path.write_text('\n'.join(json.dumps({'filename':rf'C:\docs\resume-{n}.pdf','eventtimelocal':f'2026-12-01 10:{n%60:02}:00','client_name':'Alice'}) for n in range(75)))
 s=SensitiveService(tmp_path)
 recovered=s.query('files','','',{'DLP'},0,100,allow_fallback=True)
 assert recovered['source']=='cache-scan' and recovered['metrics']['dlp_scan_ms']>0
 with pytest.raises(ValueError):s.query('files','','',{'DLP'},50,50,allow_fallback=True)
 IndexService(tmp_path)._build_sensitive(s.file_records({'DLP'},retain_all=True),[])
 indexed=s.query('files','','',{'DLP'},0,100)
 assert indexed['source']=='sqlite-index' and indexed['total']==recovered['total']==75
 assert {r['id'] for r in indexed['items']}=={r['id'] for r in recovered['items']}
 assert indexed['metrics']['dlp_scan_ms']==0
 EventDisplayExceptionService(tmp_path).save(dict(name='one',value='resume-0.pdf',matching='contains'))
 assert s.query('files','','',{'DLP'},0,100)['total']==74


def test_slow_sensitive_sql_uses_fastapi_worker_not_event_loop(tmp_path,monkeypatch):
 index=IndexService(tmp_path);index._build_sensitive([file_record()],[]);s=SensitiveService(tmp_path)
 entered=threading.Event();release=threading.Event();original=s._query_index
 def slow(*a,**k):entered.set();assert release.wait(5);return original(*a,**k)
 monkeypatch.setattr(s,'_query_index',slow)
 app=FastAPI();scope=dict(app=app,sensitive_service=s,Query=Query,JSONResponse=JSONResponse,Request=Request,SensitiveIndexUnavailable=SensitiveIndexUnavailable)
 tree=ast.parse((Path(__file__).resolve().parents[1]/'backend/app.py').read_text())
 nodes=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='list_sensitive']
 exec(compile(ast.Module(body=nodes,type_ignores=[]),'backend/app.py','exec'),scope)
 @app.get('/health-test')
 async def health():return {'ok':True}
 with TestClient(app) as client:
  result=[];thread=threading.Thread(target=lambda:result.append(client.get('/api/sensitive/files')));thread.start();assert entered.wait(1)
  started=time.perf_counter();assert client.get('/health-test').status_code==200 and time.perf_counter()-started<1
  release.set();thread.join(2);assert result[0].status_code==200


def test_actual_first_response_send_is_logged_without_buffering(tmp_path,caplog):
 from backend.services.timeline_http import TimelineResponseTiming
 app=FastAPI();app.add_middleware(TimelineResponseTiming)
 @app.get('/api/timeline')
 def result():return {'groups':[]}
 with caplog.at_level(logging.INFO,logger='smu.timeline.performance'):
  with TestClient(app) as client:assert client.get('/api/timeline').status_code==200
 assert 'phase=first_response_sent' in caplog.text and 'status=200' in caplog.text


def test_explicit_recovery_request_on_healthy_index_still_reports_index_mode(tmp_path):
 IndexService(tmp_path)._build_sensitive([file_record()],[])
 result=SensitiveService(tmp_path).query('files','','',{'DLP'},0,50,allow_fallback=True)
 assert result['source']=='sqlite-index' and not result['recovery'] and result['metrics']['mode']=='index'


def test_one_recovery_source_failure_keeps_other_source_results(tmp_path,monkeypatch,caplog):
 service=SensitiveService(tmp_path)
 def recover(kind,category,keyword,sources,offset,limit,metrics=None):
  if sources=={'Outbound Mail'}:raise ValueError('PRIVATE source body')
  return {'items':[file_record()],'total':1,'categoryCounts':{'c':1}}
 monkeypatch.setattr(service,'_cache_query',recover)
 with caplog.at_level(logging.WARNING,logger='smu.sensitive.performance'):
  result=service.query('files','','',{'DLP','Outbound Mail'},0,50,allow_fallback=True)
 assert result['items'][0]['source']=='DLP' and result['total']==1 and result['partial']
 assert result['sourceStatus']['Outbound Mail']['reason']=='recovery_failed'
 assert result['sourceStatus']['DLP']['mode']=='fallback' and result['recovery']
 assert 'PRIVATE' not in caplog.text


def test_sensitive_rule_candidate_filter_is_one_path_index_batch(tmp_path,monkeypatch):
 records=[file_record(identifier='one'),file_record(identifier='two')]
 IndexService(tmp_path)._build_sensitive(records,[])
 EventDisplayExceptionService(tmp_path).save({'name':'one file','matching':'exact','value':records[0]['path']})
 statements=[];original=sqlite3.connect
 class Traced(sqlite3.Connection):
  def __init__(self,*args,**kwargs):
   super().__init__(*args,**kwargs);self.set_trace_callback(statements.append)
 def connect(*args,**kwargs):return original(*args,**{**kwargs,'factory':Traced})
 monkeypatch.setattr(sqlite3,'connect',connect)
 result=SensitiveService(tmp_path).query('files','','',{'DLP'},0,50)
 assert result['total']==1 and result['items'][0]['id']=='file-two'
 batches=[sql for sql in statements if 'WITH affected' in sql and not sql.lstrip().startswith('--')]
 assert len(batches)==1 and 'display_path_excluded(p.path,r.source)' in batches[0]


@pytest.mark.parametrize('kind',['files','sites'])
def test_normal_sensitive_read_without_completion_marker_uses_primary_index(tmp_path,kind,monkeypatch):
 record=file_record()
 site={**record,'id':'site-one','site':'example.test','url':'https://example.test'}
 IndexService(tmp_path)._build_sensitive([record],[site])
 service=SensitiveService(tmp_path)
 with sqlite3.connect(service.index_path) as db:
  db.execute("DELETE FROM sensitive_display_metadata WHERE key LIKE 'complete:%'")
  prefix,_,_=service._display_query(db,kind,{'DLP'})
 assert 'ROW_NUMBER' not in prefix and 'sensitive_display_records' not in prefix
 monkeypatch.setattr(service,'readiness',lambda *a:pytest.fail('redundant database probe'))
 monkeypatch.setattr(service,'_cache_query',lambda *a,**k:pytest.fail('cache scan'))
 assert service.query(kind,'','',{'DLP'},0,50)['total']==1
