import concurrent.futures,json,multiprocessing,sqlite3,threading,time
from pathlib import Path
import pytest
from backend.services.timeline import TimelineService
from backend.services.timeline_store import VERSION
from backend.services.timeline_lock import TimelineUnavailable


def row(n=0,generation='old'):
 return {'time':'2026-12-04 10:01:00','source':'File','sourceFile':'one','user':'tester','summary':'needle','raw':{'generation':generation,'n':n}}


def legacy(root):
 path=root/'cache/index/timeline_index.db';path.parent.mkdir(parents=True)
 with sqlite3.connect(path) as db:
  db.execute('CREATE TABLE timeline_events(time,source,user,user_id,dept,asset,event,direction,peer,summary,indicator,raw_json)')
  for n in range(30):db.execute('INSERT INTO timeline_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',('2026-12-04','File','tester','t','','PC','rule','','','needle','',json.dumps({'n':n})))
 return path


def process_initialize(root,queue,signal_start=False):
 try:
  service=TimelineService(Path(root))
  if signal_start:queue.put(('starting',None))
  service.initialize()
  queue.put(('ready',service.counts('tester','',{'File'})['totalEvents']))
 except BaseException as exc:queue.put(('error',type(exc).__name__))


def test_query_never_creates_or_migrates_store(tmp_path,monkeypatch):
 s=TimelineService(tmp_path)
 monkeypatch.setattr(s.store,'migrate',lambda:pytest.fail('request attempted migration'))
 monkeypatch.setattr(s,'all_events',lambda *args:pytest.fail('request attempted Cache scan'))
 for call in (lambda:s.search('tester','',{'File'}),lambda:s.counts('tester','',{'File'}),lambda:s.raw_event('missing')):
  with pytest.raises(TimelineUnavailable):call()
 assert not s.index_path.exists()
 legacy(tmp_path)
 with pytest.raises(TimelineUnavailable):s.search('tester','',{'File'})
 with sqlite3.connect(s.index_path) as db:assert db.execute('select count(*) from timeline_events').fetchone()[0]==30


def test_startup_migration_wal_and_restart(tmp_path,monkeypatch):
 legacy(tmp_path);s=TimelineService(tmp_path);s.initialize()
 for path in (s.index_path,s.store.raw_path):
  with sqlite3.connect(path) as db:assert db.execute('pragma journal_mode').fetchone()[0]=='wal'
 assert s.counts('tester','',{'File'})['totalEvents']==30
 restarted=TimelineService(tmp_path)
 monkeypatch.setattr(restarted.store,'migrate',lambda:pytest.fail('unchanged version must not rebuild'))
 restarted.initialize()
 assert restarted.counts('tester','',{'File'})['totalEvents']==30


def test_readers_are_not_blocked_by_open_incremental_transaction(tmp_path):
 s=TimelineService(tmp_path);s.store.replace([row(n) for n in range(30)],full=True)
 original_id=s.search('tester','',{'File'})['groups'][0]['preview_items'][0]['event_id']
 ready=threading.Event();release=threading.Event();errors=[]
 def events():
  yield row(0,'new');ready.set();assert release.wait(5)
  yield row(1,'new')
 def write():
  try:s.store.replace(events(),source_file='one')
  except BaseException as exc:errors.append(exc)
 thread=threading.Thread(target=write);thread.start();assert ready.wait(5)
 try:
  with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
   futures=[pool.submit(s.counts,'tester','',{'File'}) for _ in range(4)]
   futures+=[pool.submit(s.search,'tester','',{'File'}) for _ in range(4)]
   for f in futures:assert f.result(timeout=3)
  assert s.raw_event(original_id)['generation']=='old'
  assert len(s.search_all('tester','',{'File'}))==30
 finally:release.set();thread.join(timeout=5)
 assert not errors and not thread.is_alive()
 assert s.counts('tester','',{'File'})['totalEvents']==2
 assert all(item['raw']['generation']=='new' for item in s.search_all('tester','',{'File'}))


def test_no_journal_mode_mutation_in_search_or_normal_write(tmp_path,monkeypatch):
 s=TimelineService(tmp_path);s.store.replace([row()],full=True);statements=[];original=sqlite3.connect
 class Traced(sqlite3.Connection):
  def __init__(self,*args,**kwargs):super().__init__(*args,**kwargs);self.set_trace_callback(statements.append)
 def connect(*args,**kwargs):kwargs['factory']=Traced;return original(*args,**kwargs)
 monkeypatch.setattr(sqlite3,'connect',connect)
 s.search('tester','',{'File'});s.counts('tester','',{'File'})
 identifier=s.search('tester','',{'File'})['groups'][0]['preview_items'][0]['event_id'];s.raw_event(identifier)
 s.store.replace([row(1)],source_file='one')
 assert not any('journal_mode=' in statement.lower().replace(' ','') for statement in statements)
 assert not any('journal_mode=delete' in statement.lower().replace(' ','') for statement in statements)


def test_multiple_processes_initialize_one_legacy_store(tmp_path):
 legacy(tmp_path);context=multiprocessing.get_context('spawn');queue=context.Queue()
 processes=[context.Process(target=process_initialize,args=(str(tmp_path),queue)) for _ in range(3)]
 for process in processes:process.start()
 for process in processes:process.join(timeout=15)
 try:
  assert all(not process.is_alive() and process.exitcode==0 for process in processes)
  assert [queue.get(timeout=2) for _ in processes]==[('ready',30)]*3
 finally:
  for process in processes:
   if process.is_alive():process.terminate();process.join()


def test_startup_waits_for_legacy_reader_then_migrates(tmp_path):
 path=legacy(tmp_path);reader=sqlite3.connect(path);reader.execute('BEGIN');reader.execute('SELECT * FROM timeline_events').fetchall()
 context=multiprocessing.get_context('spawn');queue=context.Queue();process=context.Process(target=process_initialize,args=(str(tmp_path),queue,True));process.start()
 assert queue.get(timeout=5)==('starting',None)
 import queue as queues
 with pytest.raises(queues.Empty):queue.get(timeout=.15)
 reader.close();process.join(timeout=15)
 try:assert process.exitcode==0 and queue.get(timeout=2)==('ready',30)
 finally:
  if process.is_alive():process.terminate();process.join()


def test_v4_raw_migration_does_not_require_source_cache(tmp_path,monkeypatch):
 s=TimelineService(tmp_path);s.store.replace([row()],full=True)
 with sqlite3.connect(s.index_path) as db:db.execute('PRAGMA user_version=4')
 monkeypatch.setattr(s,'legacy_raw_map',lambda:pytest.fail('v4 RAW must be recovered from RAW DB'))
 s.initialize()
 assert s.search_all('tester','',{'File'})[0]['raw']==row()['raw']
 with sqlite3.connect(s.index_path) as db:assert db.execute('PRAGMA user_version').fetchone()[0]==VERSION


def test_main_commit_failure_does_not_publish_missing_or_changed_raw(tmp_path,monkeypatch):
 s=TimelineService(tmp_path);s.store.replace([row()],full=True);original=sqlite3.connect
 class FailCommit(sqlite3.Connection):
  def commit(self):raise RuntimeError('simulated main commit failure')
 def connect(path,*args,**kwargs):
  if path==s.index_path:kwargs['factory']=FailCommit
  return original(path,*args,**kwargs)
 with monkeypatch.context() as context:
  context.setattr(sqlite3,'connect',connect)
  with pytest.raises(RuntimeError):
   with s.store.connection(True) as db:
    db.execute('BEGIN IMMEDIATE');db.execute('DELETE FROM timeline_events');s.store._insert(db,[row(0,'new')],full=True)
 assert s.search_all('tester','',{'File'})[0]['raw']['generation']=='old'
 with sqlite3.connect(s.store.raw_path) as db:assert db.execute('SELECT COUNT(*) FROM timeline_raw').fetchone()[0]==2
