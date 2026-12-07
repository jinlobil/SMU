"""Display rules change query results, never indexed data or background jobs."""
import ast,json,sqlite3,threading,time,uuid
from pathlib import Path
import pytest
from fastapi import FastAPI,Body
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from backend.services.event_display_exceptions import EventDisplayExceptionService,DisplayFilter
from backend.services.indexing import IndexService
from backend.services.sensitive import SensitiveService
from backend.services.timeline import TimelineService


def fixture(root):
 timeline=TimelineService(root)
 events=[];files=[]
 for n in range(32):
  path=rf'C:\Users\person{n%3}\Documents\xwechat_files\file{n}.pdf' if n<30 else rf'C:\safe\file{n}.pdf'
  events.append(dict(time=f'2026-12-01 10:00:{n:02}',source='File',user='person',userId='p',dept='IT',asset='host',event='old',summary='document',raw={'path':path}))
  files.append(dict(id=str(n),time=events[-1]['time'],source='DLP',name=f'file{n}.pdf',path=path,category='contract',dept='IT',user='person',raw={'path':path}))
 events.append({**events[0],'time':'2026-11-30 10:00:00','event':'hidden group'})
 timeline.store.replace(events,full=True);IndexService(root)._build_sensitive(files,[])
 raw=root/'cache/dlp.jsonl';raw.write_text(json.dumps(files))
 return timeline,SensitiveService(root),EventDisplayExceptionService(root),raw


def dump(root):
 snapshots={}
 for name in ['timeline_index.db','timeline_raw.db','app_cache.db']:
  with sqlite3.connect(root/'cache/index'/name) as db:snapshots[name]='\n'.join(db.iterdump())
 return snapshots


def config_app(root):
 class Forbidden:
  def __getattr__(self,name):pytest.fail('Rule API touched index/job: '+name)
 scope=dict(EventDisplayExceptionService=EventDisplayExceptionService,PROJECT_ROOT=root,Body=Body,uuid=uuid,JSONResponse=JSONResponse,timeline_service=Forbidden(),job_manager=Forbidden(),exception_service=Forbidden())
 app=FastAPI();scope['app']=app
 names={'save_display_exception','list_exceptions','create_exception','update_exception','delete_exception','error_response'}
 tree=ast.parse((Path(__file__).resolve().parents[1]/'backend/app.py').read_text())
 exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names],type_ignores=[]),'backend/app.py','exec'),scope)
 return app


def test_rules_save_update_disable_delete_with_locks_no_index_writes_or_jobs(tmp_path):
 timeline,sensitive,rules,raw=fixture(tmp_path);before=dump(tmp_path);original_raw=raw.read_bytes()
 entered=threading.Event();release=threading.Event()
 def hold():
  with timeline.store.lock:
   with sqlite3.connect(tmp_path/'cache/index/app_cache.db') as db:
    db.execute('BEGIN IMMEDIATE');entered.set();release.wait(10)
 blocker=threading.Thread(target=hold,daemon=True);blocker.start();assert entered.wait(1)
 try:
  with TestClient(config_app(tmp_path)) as client:
   started=time.perf_counter()
   response=client.post('/api/config/exceptions/events',json=dict(name='noise',value=r'C:\Users\*\Documents\xwechat_files\\',matching='wildcard'))
   assert response.status_code==201 and time.perf_counter()-started<1
   rule=response.json()['data']
   assert timeline.counts('person','',{'File'})['totalEvents']==2
   assert sensitive.query('files','','',{'DLP'},0,100)['total']==2
   response=client.put('/api/config/exceptions/events/'+rule['id'],json={**rule,'enabled':False});assert response.status_code==200
   assert timeline.counts('person','',{'File'})['totalEvents']==33
   assert sensitive.query('files','','',{'DLP'},0,100)['total']==32
   response=client.put('/api/config/exceptions/events/'+rule['id'],json={**rule,'value':r'C:\safe','matching':'path_prefix'});assert response.status_code==200
   assert timeline.counts('person','',{'File'})['totalEvents']==31
   assert sensitive.query('files','','',{'DLP'},0,100)['total']==30
   assert client.delete('/api/config/exceptions/events/'+rule['id']).status_code==200
   assert timeline.counts('person','',{'File'})['totalEvents']==33
   assert sensitive.query('files','','',{'DLP'},0,100)['total']==32
 finally:release.set();blocker.join(2)
 assert dump(tmp_path)==before and raw.read_bytes()==original_raw


@pytest.mark.parametrize('kind,value',[
 ('exact',r'c:/users/PERSON0//documents/xwechat_files/file0.pdf'),
 ('contains','XWECHAT_FILES'),
 ('path_prefix',r'C:\Users\person0\Documents\xwechat_files\\'),
 ('wildcard',r'C:\Users\*\Documents\xwechat_files\\')])
def test_shared_matcher_counts_pages_export_and_old_events(tmp_path,kind,value):
 timeline,sensitive,rules,_=fixture(tmp_path)
 baseline=timeline.search_all('person','',{'File'});before=dump(tmp_path)
 rule,_=rules.save(dict(name='noise',matching=kind,value=value))
 matcher=DisplayFilter(rules.list(),'timeline')
 expected=[event for event in baseline if not matcher.record_excluded(event['source'],event)]
 result=timeline.search('person','',{'File'})
 ids=[]
 for group in result['groups']:
  items=group['preview_items'];cursor=group['event_cursor']
  while cursor:
   page=timeline.group_events(group['group_id'],'person','',{'File'},cursor);items+=page['items'];cursor=page['next_cursor']
  ids.extend(e['event_id'] for e in items)
 assert set(ids)=={e['event_id'] for e in expected}
 count=timeline.counts('person','',{'File'},[g['group_id'] for g in result['groups']])
 assert count['totalEvents']==len(expected) and sum(count['groupCounts'].values())==len(expected)
 assert count['totalGroups']==len(result['groups'])
 assert {e['event_id'] for e in timeline.search_all('person','',{'File'})}==set(ids)
 assert sensitive.query('files','','',{'DLP'},0,100)['total']==len({e['raw']['path'] for e in expected})
 assert dump(tmp_path)==before
 rules.delete(rule['id']);assert timeline.counts('person','',{'File'})['totalEvents']==33


def test_rule_change_invalidates_group_and_event_cursors_without_index_revision_change(tmp_path):
 timeline,_,rules,_=fixture(tmp_path)
 first=timeline.search('person','',{'File'},limit=1);cursor=first['pagination']['next_cursor'];group=first['groups'][0]
 assert cursor and group['event_cursor']
 rules.save(dict(name='noise',value='noise',matching='contains'))
 with pytest.raises(ValueError):timeline.search('person','',{'File'},cursor=cursor)
 with pytest.raises(ValueError):timeline.group_events(group['group_id'],'person','',{'File'},group['event_cursor'])


def test_legacy_hidden_flags_and_missing_groups_reappear_without_restoring_index(tmp_path):
 timeline,sensitive,rules,_=fixture(tmp_path)
 with timeline.store.connection(True) as db:
  db.execute('UPDATE timeline_events SET visible=0')
  db.execute('DELETE FROM timeline_groups');db.execute('DELETE FROM timeline_summary')
  db.execute("DELETE FROM timeline_metadata WHERE key='display_filter_storage'")
 with sqlite3.connect(tmp_path/'cache/index/app_cache.db') as db:
  db.execute('UPDATE sensitive_display_records SET visible=0')
  db.execute('DELETE FROM sensitive_files_index')
  db.execute("DELETE FROM sensitive_display_metadata WHERE key LIKE 'complete:%'")
 # A v5 persisted catalog is rebuilt once by the explicit startup upgrade, not a rule save/query.
 with sqlite3.connect(timeline.index_path) as db:db.execute('PRAGMA user_version=5')
 timeline.initialize()
 before=dump(tmp_path)
 assert timeline.counts('','',{'File'})['totalEvents']==33
 assert timeline.search('','',{'File'})['groups']
 assert timeline.search('person','',{'File'})['groups']
 assert sensitive.query('files','','',{'DLP'},0,100)['total']==32
 rule,_=rules.save(dict(name='noise',value='xwechat_files',matching='contains'))
 assert timeline.counts('','',{'File'})['totalEvents']==2
 assert len(timeline.search('','',{'File'})['groups'])==1
 assert sensitive.query('files','','',{'DLP'},0,100)['total']==2
 rules.delete(rule['id'])
 assert timeline.counts('','',{'File'})['totalEvents']==33
 assert sensitive.query('files','','',{'DLP'},0,100)['total']==32
 assert dump(tmp_path)==before


def test_screens_sources_and_latest_visible_sensitive_alternate(tmp_path):
 index=IndexService(tmp_path);sensitive=SensitiveService(tmp_path);rules=EventDisplayExceptionService(tmp_path)
 files=[dict(id='old',source='DLP',name='same.pdf',user='p',dept='IT',category='c',time='2026-12-01',path=r'C:\safe\same.pdf',raw={}),dict(id='new',source='DLP',name='same.pdf',user='p',dept='IT',category='c',time='2026-12-02',path=r'C:\noise\same.pdf',raw={}),dict(id='mail',source='Outbound Mail',name='same.pdf',user='p',dept='IT',category='c',time='2026-12-02',path=r'C:\noise\same.pdf',raw={})]
 index._build_sensitive(files,[]);before=dump_sensitive(tmp_path)
 item,_=rules.save(dict(name='noise',value=r'C:\noise',matching='path_prefix',screens=['timeline']))
 assert {r['id'] for r in sensitive.query('files','','',{'DLP','Outbound Mail'},0,100)['items']}=={'file-new','file-mail'}
 rules.save({**item,'screens':['sensitive']},item['id'])
 result=sensitive.query('files','c','',{'DLP','Outbound Mail'},0,1)
 assert result['total']==2 and result['categoryCounts']=={'c':2} and len(result['items'])==1
 assert {r['id'] for r in sensitive.query('files','','',{'DLP','Outbound Mail'},0,100)['items']}=={'file-old','file-mail'}
 assert dump_sensitive(tmp_path)==before


def dump_sensitive(root):
 with sqlite3.connect(root/'cache/index/app_cache.db') as db:return '\n'.join(db.iterdump())


def test_request_loads_rules_once_and_never_scans_source_cache(tmp_path,monkeypatch):
 timeline,sensitive,rules,_=fixture(tmp_path)
 rules.save(dict(name='noise',value='xwechat_files',matching='contains'))
 calls=[];original=EventDisplayExceptionService.list
 def load(self,*args):calls.append(self.path);return original(self,*args)
 monkeypatch.setattr(EventDisplayExceptionService,'list',load)
 monkeypatch.setattr(timeline,'all_events',lambda *a,**k:pytest.fail('Source cache scan'))
 monkeypatch.setattr(sensitive,'file_records',lambda *a,**k:pytest.fail('Source cache scan'))
 assert timeline.search('person','',{'File'})['groups'];assert len(calls)==1
 calls.clear();assert timeline.counts('person','',{'File'})['totalEvents']==2;assert len(calls)==1
 calls.clear();assert sensitive.query('files','','',{'DLP'},0,100)['source']=='sqlite-index';assert len(calls)==1


def test_indexing_with_rules_preserves_all_candidates_for_later_unhide(tmp_path):
 rules=EventDisplayExceptionService(tmp_path)
 rule,_=rules.save(dict(name='noise',value='xwechat_files',matching='contains'))
 timeline,sensitive,_,_=fixture(tmp_path)
 assert timeline.counts('','',{'File'})['totalEvents']==2
 assert sensitive.query('files','','',{'DLP'},0,100)['total']==2
 rules.delete(rule['id'])
 assert timeline.counts('','',{'File'})['totalEvents']==33
 assert sensitive.query('files','','',{'DLP'},0,100)['total']==32


def test_outbound_rules_use_same_matcher_without_changing_dlp_scope(tmp_path):
 timeline,sensitive,rules,_=fixture(tmp_path)
 path=r'C:\attachments\contract.pdf'
 mail=dict(time='2026-12-01',source='Outbound Mail',user='person',userId='p',dept='IT',asset='p@example.test',event='Sent',summary='contract',raw={'path':path})
 timeline.store.replace([mail],source_file='mail')
 index=IndexService(tmp_path)
 index._build_sensitive([dict(id='mail',source='Outbound Mail',name='contract.pdf',path=path,category='c',time='2026-12-01',user='person',dept='IT',raw={})],[])
 before=dump(tmp_path)
 rule,_=rules.save(dict(name='attachments',source='Outbound Mail',value=r'C:\attachments',matching='path_prefix'))
 assert timeline.counts('person','',{'Outbound Mail'})['totalEvents']==0
 assert sensitive.query('files','','',{'Outbound Mail'},0,100)['total']==0
 assert timeline.counts('person','',{'File'})['totalEvents']==33
 rules.save({**rule,'enabled':False},rule['id'])
 assert timeline.counts('person','',{'Outbound Mail'})['totalEvents']==1
 assert sensitive.query('files','','',{'Outbound Mail'},0,100)['total']==1
 assert dump(tmp_path)==before


def test_current_readers_exclude_preserved_mailscreen_index_rows(tmp_path):
 timeline=TimelineService(tmp_path);index=IndexService(tmp_path);sensitive=SensitiveService(tmp_path)
 old=str(tmp_path/'cache/mailscreen/mailscreen_mail_2026-12-01.json')
 current=str(tmp_path/'cache/sophos_outbound/2026-12-01.json')
 base=dict(time='2026-12-01 10:00:00',source='Outbound Mail',user='person',userId='p',dept='IT',asset='p@example.test',event='Sent',summary='contract',raw={})
 timeline.store.replace([{**base,'sourceFile':old},{**base,'sourceFile':current}],full=True)
 file=dict(source='Outbound Mail',name='contract.pdf',path='contract.pdf',category='c',time='2026-12-01',user='person',dept='IT',raw={})
 index._build_sensitive([{**file,'id':'current','sourceFile':current},{**file,'id':'legacy','time':'2026-12-02','sourceFile':old}],[])
 before=dump(tmp_path)
 assert timeline.counts('','',{'Outbound Mail'})['totalEvents']==1
 assert len(timeline.search_all('person','',{'Outbound Mail'}))==1
 assert sensitive.query('files','','',{'Outbound Mail'},0,100)['items'][0]['id']=='file-current'
 assert dump(tmp_path)==before


def test_missing_source_file_metadata_is_not_guessed_to_be_legacy(tmp_path):
 timeline=TimelineService(tmp_path);index=IndexService(tmp_path)
 timeline.store.replace([dict(time='2026-12-01',source='Outbound Mail',user='person',userId='p',dept='IT',asset='mail',event='Sent',summary='contract',raw={})],full=True)
 index._build_sensitive([dict(id='mail',source='Outbound Mail',name='contract.pdf',path='contract.pdf',category='c',time='2026-12-01',user='person',dept='IT',raw={})],[])
 with timeline.store.connection(True) as db:db.execute('UPDATE timeline_events SET source_file=NULL')
 with sqlite3.connect(tmp_path/'cache/index/app_cache.db') as db:db.execute('UPDATE sensitive_display_records SET source_file=NULL')
 assert timeline.counts('','',{'Outbound Mail'})['totalEvents']==1
 assert SensitiveService(tmp_path).query('files','','',{'Outbound Mail'},0,100)['total']==1
