import ast,asyncio,json,logging,multiprocessing,queue,socket,sqlite3,threading,time,uuid
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
from types import SimpleNamespace
import pytest
from fastapi import FastAPI,Query,Body,Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from backend.services.timeline import TimelineService
from backend.services.timeline_initialization import TimelineInitialization
from backend.services.timeline_lock import TimelineUnavailable
from backend.services.jobs import JobManager
from backend.services.settings import ThemeService


def old_index(root,n=30):
 p=root/'cache/index/timeline_index.db';p.parent.mkdir(parents=True,exist_ok=True)
 with sqlite3.connect(p) as db:
  db.execute('CREATE TABLE timeline_events(time,source,user,user_id,dept,asset,event,direction,peer,summary,indicator,raw_json)')
  for i in range(n):db.execute('INSERT INTO timeline_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',('2026-12-07','File','tester','t','','PC','event','','','needle','',json.dumps({'n':i})))
 return p


def app_fixture(root,service=None):
 service=service or TimelineService(root);jobs=JobManager();manager=TimelineInitialization(service,jobs);events=[]
 scope=dict(asyncio=asyncio,asynccontextmanager=asynccontextmanager,FastAPI=FastAPI,time=time,uuid=uuid,date=date,json=json,Body=Body,Query=Query,Request=Request,JSONResponse=JSONResponse,TimelineUnavailable=TimelineUnavailable,log=logging.getLogger(__name__),startup_log=logging.getLogger(__name__),timeline_service=service,timeline_initialization=manager,job_manager=jobs,WEB_ERROR_LOG=root/'errors.log',learner_store=SimpleNamespace(dashboard_readiness=lambda:{'status':'ready'}),theme_service=ThemeService(root),dashboard_service=SimpleNamespace(summary=lambda *args:{'events':0}),detection_service=SimpleNamespace(list_detections=lambda *args:{'items':[]}),scheduler_service=SimpleNamespace(start=lambda:events.append('scheduler_start')),watchdog_manager=SimpleNamespace(start=lambda:events.append('workers_start'),stop=SimpleNamespace(set=lambda:events.append('stop'))),install_windows_disconnect_handler=lambda loop:loop.get_exception_handler())
 tree=ast.parse((Path(__file__).resolve().parents[1]/'backend/app.py').read_text());names={'lifespan','health','get_theme','_dashboard_response','get_dashboard','list_detections','search_timeline','timeline_group','timeline_raw','timeline_count','timeline_not_ready','timeline_status','initialize_timeline','error_response'}
 funcs=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name in names]
 lifespan=next(n for n in funcs if n.name=='lifespan');exec(compile(ast.Module(body=[lifespan],type_ignores=[]),'backend/app.py','exec'),scope)
 app=FastAPI(lifespan=scope['lifespan']);scope['app']=app
 exec(compile(ast.Module(body=[n for n in funcs if n is not lifespan],type_ignores=[]),'backend/app.py','exec'),scope)
 return app,manager,jobs,events


def wait(manager,status='READY'):
 assert manager.finished.wait(10)
 assert manager.snapshot()['status']==status,manager.snapshot()
 job_id=manager.snapshot()['job_id'];deadline=time.monotonic()+1
 while job_id and manager.jobs.get(job_id)['status'] in ('queued','running') and time.monotonic()<deadline:time.sleep(.001)


def test_slow_migration_does_not_block_startup_or_other_real_routes(tmp_path):
 old_index(tmp_path);service=TimelineService(tmp_path);original=service.store.initialize;entered=threading.Event();release=threading.Event()
 def slow(**kwargs):entered.set();assert release.wait(5);return original(**kwargs)
 service.store.initialize=slow;app,manager,jobs,events=app_fixture(tmp_path,service)
 before=time.perf_counter()
 with TestClient(app) as client:
  elapsed=time.perf_counter()-before
  assert elapsed<1 and entered.wait(1)
  assert events[:2]==['workers_start','scheduler_start']
  for path in ['/api/health','/api/config/theme','/api/dashboard','/api/detections?start=2026-12-01&end=2026-12-07']:
   response=client.get(path);assert response.status_code==200,(path,response.text)
  health=client.get('/api/health').json()['data'];assert health['status']=='ok' and health['timeline']['status']!='READY'
  assert client.get('/api/timeline?user=tester&sources=File').status_code==503
  assert client.get('/api/timeline/raw/any').status_code==503
  job=manager.snapshot()['job_id'];assert job
  for _ in range(3):assert client.post('/api/jobs/timeline-initialize').json()['data']['job_id']==job
  from concurrent.futures import ThreadPoolExecutor
  paths=['/api/health','/api/dashboard','/api/config/theme','/api/timeline?user=tester&sources=File','/api/timeline/raw/any']*4
  with ThreadPoolExecutor(max_workers=8) as pool:
   statuses=list(pool.map(lambda path:client.get(path).status_code,paths))
  assert statuses==[200,200,200,503,503]*4
  release.set();wait(manager)
  assert client.get('/api/timeline?user=tester&sources=File').status_code==200
  assert client.get('/api/health').json()['data']['timeline']['status']=='READY'
  assert jobs.get(job)['status']=='completed'
  (tmp_path/'startup_seconds.txt').write_text(str(elapsed))


def test_migration_failure_keeps_backend_up_and_retry_is_explicit(tmp_path):
 path=old_index(tmp_path);service=TimelineService(tmp_path);original=service.store._insert
 def fail(*args,**kwargs):raise sqlite3.OperationalError('synthetic failure')
 service.store._insert=fail;app,manager,jobs,_=app_fixture(tmp_path,service)
 with TestClient(app) as client:
  wait(manager,'FAILED')
  state=client.get('/api/timeline/status').json()['data'];assert state['error']['stage'] and state['error']['exception_type']=='OperationalError'
  for path_api in ['/api/health','/api/config/theme','/api/dashboard','/api/detections?start=2026-12-01&end=2026-12-07']:assert client.get(path_api).status_code==200
  assert client.get('/api/timeline?user=tester&sources=File').status_code==503
  with sqlite3.connect(path) as db:assert db.execute('SELECT COUNT(*) FROM timeline_events').fetchone()[0]==30
  service.store._insert=original
  assert client.post('/api/jobs/timeline-initialize').status_code==202
  wait(manager);assert client.get('/api/timeline?user=tester&sources=File').status_code==200


def test_ready_startup_does_not_schedule_migration(tmp_path):
 service=TimelineService(tmp_path);service.store.replace([],full=True)
 service.store.initialize=lambda **kwargs:pytest.fail('healthy startup must not initialize')
 app,manager,jobs,_=app_fixture(tmp_path,service)
 with TestClient(app) as client:
  assert client.get('/api/health').status_code==200
  assert manager.snapshot()['status']=='READY' and manager.snapshot()['job_id'] is None


def test_startup_probe_is_readonly_and_bounded_while_database_is_locked(tmp_path):
 path=old_index(tmp_path);writer=sqlite3.connect(path);writer.execute('BEGIN EXCLUSIVE');writer.execute('UPDATE timeline_events SET user=user')
 app,manager,jobs,_=app_fixture(tmp_path)
 before=time.perf_counter()
 try:
  with TestClient(app) as client:
   assert time.perf_counter()-before<1
   assert client.get('/api/health').status_code==200
   assert client.get('/api/config/theme').status_code==200
   writer.rollback();writer.close();wait(manager)
 finally:
  try:writer.close()
  except sqlite3.Error:pass


def test_progress_counts_are_actual_and_stage_is_logged(tmp_path,caplog):
 old_index(tmp_path,1234);app,manager,jobs,_=app_fixture(tmp_path)
 with caplog.at_level(logging.INFO,logger='smu.timeline.initialization'):
  with TestClient(app):wait(manager)
 state=manager.snapshot();assert state['processed']==state['total']==1234
 assert all(stage in caplog.text for stage in ['schema','events','groups','summaries','validation','commit','complete'])
 assert jobs.get(state['job_id'])['progress']['status']=='READY'


def test_scheduler_and_incremental_replace_never_initiate_migration(tmp_path,monkeypatch):
 old_index(tmp_path);service=TimelineService(tmp_path)
 monkeypatch.setattr(service.store,'initialize',lambda **kwargs:pytest.fail('incremental path initiated migration'))
 monkeypatch.setattr(service.store,'migrate',lambda **kwargs:pytest.fail('incremental path initiated migration'))
 with pytest.raises(TimelineUnavailable):service.store.replace([],source_file='cache-file')


def interrupt_worker(root,pipe,fresh):
 service=TimelineService(Path(root))
 service.all_events=lambda *args,**kwargs:[{'time':'2026-12-07','source':'File','user':'tester','raw':{'n':n}} for n in range(2000)]
 def progress(state):
  if state['stage']=='events' and state.get('processed')==1000:
   pipe.send('writing');threading.Event().wait(60)
 service.store.initialize(progress=progress)


@pytest.mark.parametrize('fresh',[False,True])
def test_process_stop_during_initialization_rolls_back_and_restart_recovers(tmp_path,fresh):
 if not fresh:old_index(tmp_path,2000)
 context=multiprocessing.get_context('spawn');parent,child=context.Pipe();process=context.Process(target=interrupt_worker,args=(str(tmp_path),child,fresh));process.start()
 try:
  assert parent.poll(15) and parent.recv()=='writing'
 finally:process.terminate();process.join(timeout=5)
 service=TimelineService(tmp_path)
 service.all_events=lambda *args,**kwargs:[{'time':'2026-12-07','source':'File','user':'tester','raw':{'n':n}} for n in range(2000)]
 app,manager,jobs,_=app_fixture(tmp_path,service)
 with TestClient(app) as client:
  assert client.get('/api/health').status_code==200;wait(manager)
  assert service.counts('tester','',{'File'})['totalEvents']==2000
 with sqlite3.connect(service.index_path) as db:assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_legacy_migration'").fetchone()


def test_real_http_and_frontend_proxy_respond_during_migration(tmp_path):
 """Run real Uvicorn and Vite TCP listeners while Timeline remains blocked."""
 import subprocess,httpx,uvicorn
 root=Path(__file__).resolve().parents[1]
 vite=root/'frontend/node_modules/vite/bin/vite.js'
 if not vite.exists():pytest.skip('Vite dependencies not installed')
 old_index(tmp_path);service=TimelineService(tmp_path);original=service.store.initialize
 entered=threading.Event();release=threading.Event()
 def slow(**kwargs):
  entered.set()
  if not release.wait(15):raise TimeoutError('test release timeout')
  return original(**kwargs)
 service.store.initialize=slow;app,manager,_,_=app_fixture(tmp_path,service)
 def port():
  with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
 backend_port=port();frontend_port=port()
 server=uvicorn.Server(uvicorn.Config(app,host='127.0.0.1',port=backend_port,log_level='error'))
 thread=threading.Thread(target=server.run,daemon=True);started=time.perf_counter();thread.start()
 config=tmp_path/'vite.config.mjs'
 config.write_text('export default '+json.dumps({'server':{'host':'127.0.0.1','port':frontend_port,'strictPort':True,'proxy':{'/api':f'http://127.0.0.1:{backend_port}'}}}))
 proxy=None
 try:
  with httpx.Client(timeout=2) as client:
   deadline=time.monotonic()+10
   while not server.started and time.monotonic()<deadline:time.sleep(.01)
   assert server.started and entered.wait(1)
   startup=time.perf_counter()-started
   assert client.get(f'http://127.0.0.1:{backend_port}/api/health').status_code==200
   proxy=subprocess.Popen(['node',str(vite),'--config',str(config)],cwd=root/'frontend',stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
   deadline=time.monotonic()+10
   while True:
    try:response=client.get(f'http://127.0.0.1:{frontend_port}/api/health');break
    except httpx.TransportError:
     if time.monotonic()>deadline:raise
     time.sleep(.05)
   assert response.status_code==200
   assert response.json()['data']['timeline']['status']!='READY'
   assert client.get(f'http://127.0.0.1:{frontend_port}/api/config/theme').status_code==200
   assert client.get(f'http://127.0.0.1:{frontend_port}/api/timeline?user=tester&sources=File').status_code==503
   release.set();wait(manager)
   assert client.get(f'http://127.0.0.1:{frontend_port}/api/timeline?user=tester&sources=File').status_code==200
   print(f'Actual Uvicorn startup with blocked Timeline: {startup:.3f}s')
 finally:
  release.set();server.should_exit=True;thread.join(5)
  if proxy is not None:proxy.terminate();proxy.wait(timeout=5)


def test_corrupt_timeline_is_isolated_from_backend_health(tmp_path):
 path=tmp_path/'cache/index/timeline_index.db';path.parent.mkdir(parents=True);path.write_bytes(b'not sqlite')
 app,manager,_,_=app_fixture(tmp_path)
 with TestClient(app) as client:
  wait(manager,'FAILED')
  assert client.get('/api/health').status_code==200
  assert client.get('/api/config/theme').status_code==200
  assert client.get('/api/timeline?user=tester&sources=File').status_code==503
 assert path.read_bytes()==b'not sqlite'
