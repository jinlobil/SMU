import json,sqlite3
from pathlib import Path
import pytest
from backend.services.timeline import TimelineService
from backend.services.event_display_exceptions import EventDisplayExceptionService,normalize_path
from backend.services.indexing import IndexService
from backend.services.sensitive_display_index import SensitiveDisplayIndex


def event(n=0,**extra):
 return dict(time=f'2026-12-04 10:{n//60:02}:{n%60:02}',source='File',user='testuser',userId='test',dept='인사부',asset='HOST1',event='Detection',summary='malicious 101.1.3.50 인사',raw={'path':r'C:\Users\tester\Documents\xwechat_files\file.pdf'},**extra)


def test_preview_detail_raw_and_full_export(tmp_path):
 s=TimelineService(tmp_path);s.store.replace([event(n%60) for n in range(75)],full=True)
 result=s.search('test','mal',{'File'});g=result['groups'][0]
 assert len(g['preview_items'])==5 and all('raw' not in e for e in g['preview_items'])
 assert result['pagination']['totalEvents'] is None
 seen={e['event_id'] for e in g['preview_items']};cursor=g['event_cursor']
 while cursor:
  page=s.group_events(g['group_id'],'test','mal',{'File'},cursor)
  assert len(page['items'])<=20
  assert not seen.intersection(e['event_id'] for e in page['items'])
  seen.update(e['event_id'] for e in page['items']);cursor=page['next_cursor']
 assert len(seen)==75
 assert s.raw_event(next(iter(seen)))['path'].endswith('file.pdf')
 assert len(s.search_all('test','mal',{'File'}))==75
 with s.store.connection() as db:
  assert 'raw_json' not in {r[1] for r in db.execute('pragma table_info(timeline_events)')}
  assert [r[1] for r in db.execute('pragma database_list')]==['main']


@pytest.mark.parametrize('word',['m','mal','101.1','인사','HOST'])
def test_substrings_and_source_and_user(tmp_path,word):
 s=TimelineService(tmp_path);s.store.replace([event()],full=True)
 assert s.counts('test',word,{'File'})['totalEvents']==1
 assert s.counts('unrelated',word,{'File'})['totalEvents']==0
 assert s.counts('test',word,{'Detection'})['totalEvents']==0


def test_group_cursor_bound_to_query_and_index(tmp_path):
 s=TimelineService(tmp_path);s.store.replace([event(n) for n in range(240)],full=True)
 first=s.search('test','',{'File'},limit=2);cursor=first['pagination']['next_cursor']
 second=s.search('test','',{'File'},cursor=cursor,limit=2)
 assert {g['group_id'] for g in first['groups']}.isdisjoint(g['group_id'] for g in second['groups'])
 with pytest.raises(ValueError):s.search('other','',{'File'},cursor=cursor)
 s.store.replace([event(5)],source_file='new')
 with pytest.raises(ValueError):s.search('test','',{'File'},cursor=cursor)


def test_legacy_migration_once_and_rollback(tmp_path,monkeypatch):
 s=TimelineService(tmp_path);s.index_path.parent.mkdir(parents=True)
 with sqlite3.connect(s.index_path) as db:
  db.execute('CREATE TABLE timeline_events(time,source,user,user_id,dept,asset,event,direction,peer,summary,indicator,raw_json)')
  db.execute('INSERT INTO timeline_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',('2026-12-04','File','tester','t','IT','PC','event','','','needle','',json.dumps({'ok':True})))
 original=s.store._insert
 monkeypatch.setattr(s.store,'_insert',lambda *a,**k:(_ for _ in ()).throw(RuntimeError('failure')))
 with pytest.raises(RuntimeError):s.initialize()
 with sqlite3.connect(s.index_path) as db:assert db.execute('SELECT raw_json FROM timeline_events').fetchone()[0]
 monkeypatch.setattr(s.store,'_insert',original);s.initialize()
 monkeypatch.setattr(s,'legacy_raw_map',lambda:pytest.fail('No runtime RAW fallback'))
 item=s.search('tester','needle',{'File'})['groups'][0]['preview_items'][0]
 assert s.raw_event(item['event_id'])=={'ok':True}


@pytest.mark.parametrize('matching,value',[('exact',r'C:\Users\tester\Documents\xwechat_files\file.pdf'),('contains','xwechat_files'),('path_prefix',r'C:/Users/tester/Documents/xwechat_files/'),('wildcard',r'C:\Users\*\Documents\xwechat_files')])
def test_exception_lifecycle_preserves_raw_and_counts(tmp_path,matching,value):
 s=TimelineService(tmp_path);s.store.replace([event()],full=True);rules=EventDisplayExceptionService(tmp_path)
 payload=dict(name='diagnostic',matching=matching,value=value,screens=['timeline','sensitive'])
 item,changed=rules.save(payload);rules.reconcile(changed)
 assert s.counts('test','',{'File'})['totalEvents']==0
 assert not s.search('','mal',{'File'})['groups']
 rules.save({**item,'enabled':False},item['id']);rules.reconcile()
 assert s.counts('test','',{'File'})['totalEvents']==1
 rules.delete(item['id']);rules.reconcile()
 assert len(s.search_all('test','',{'File'}))==1


def test_path_prefix_boundary():
 r=dict(value=r'C:\Users\a\xwechat_files',matching='path_prefix')
 assert EventDisplayExceptionService.matches(r,r'c:/USERS/a//xwechat_files/f')
 assert not EventDisplayExceptionService.matches(r,r'C:\Users\a\xwechat_files_other\f')


def test_sensitive_exception_reversible_and_older_visible_alternate(tmp_path):
 index=IndexService(tmp_path)
 records=[dict(id='a',source='DLP',category='contract',name='same.pdf',user='user',dept='IT',time='2026-12-01',path=r'C:\safe\same.pdf',raw={}),dict(id='b',source='DLP',category='contract',name='same.pdf',user='user',dept='IT',time='2026-12-02',path=r'C:\noise\same.pdf',raw={})]
 index._build_sensitive(records,[])
 rules=EventDisplayExceptionService(tmp_path);rule,changed=rules.save(dict(name='noise',value=r'C:\noise',matching='path_prefix'))
 SensitiveDisplayIndex(tmp_path).reconcile(changed)
 with sqlite3.connect(index.directory/'app_cache.db') as db:
  assert json.loads(db.execute('select record_json from sensitive_files_index').fetchone()[0])['id']=='a'
 rules.delete(rule['id']);SensitiveDisplayIndex(tmp_path).reconcile(changed)
 with sqlite3.connect(index.directory/'app_cache.db') as db:
  assert json.loads(db.execute('select record_json from sensitive_files_index').fetchone()[0])['id']=='b'


def test_incremental_file_groups_summary_and_raw(tmp_path):
 s=TimelineService(tmp_path);s.store.replace([{**event(),'sourceFile':'one'},{**event(61),'sourceFile':'two'}],full=True)
 s.store.replace([],source_file='one')
 assert s.counts('','',{'File'})['totalEvents']==1
 assert s.counts('','',{'File'})['totalGroups']==1
 with sqlite3.connect(s.store.raw_path) as db:assert db.execute('select count(*) from timeline_raw').fetchone()[0]==2


def test_query_plan_uses_value_and_fts_indexes(tmp_path):
 s=TimelineService(tmp_path);s.store.replace([event()],full=True)
 with s.store.connection() as db:
  ctes,where,params=s.store.predicate('test','mal',{'File'})
  plan=' '.join(str(tuple(r)) for r in db.execute('EXPLAIN QUERY PLAN '+s.store.with_clause(ctes)+f'SELECT e.event_id FROM timeline_events e WHERE {where}',[*s.store.cte_params(ctes),*params]))
 assert 'VIRTUAL TABLE' in plan and 'timeline_values' in plan and 'PRIMARY KEY' in plan
 assert 'event_id=? AND kind=? AND value_id=?' not in plan


def test_identity_changes_reapply_indexed_aliases_without_source_scan(tmp_path,monkeypatch):
 s=TimelineService(tmp_path);users=tmp_path/'cache/users.json';users.parent.mkdir(parents=True)
 users.write_text(json.dumps([{'id':'identity1','name':'Old Name','email':'person@example.test','exchangeLogin':'DOMAIN\\person','dept':'Old Dept'}]))
 s.store.replace([{**event(),'user':'person','userId':'person','dept':'','asset':'person@example.test'}],full=True)
 assert s.counts('Old Name','',{'File'})['totalEvents']==1
 users.write_text(json.dumps([{'id':'identity1','name':'New Name','email':'person@example.test','exchangeLogin':'DOMAIN\\person','dept':'New Dept'}]))
 monkeypatch.setattr(s,'all_events',lambda *a:pytest.fail('identity change must not scan event Cache'))
 s.store.synchronize_metadata()
 assert s.counts('New Name','',{'File'})['totalEvents']==1
 assert s.counts('person@example.test','',{'File'})['totalEvents']==1
 assert s.counts('Dept','',{'File'})['totalEvents']==1
 original=s._identities
 monkeypatch.setattr(s,'_identities',lambda:pytest.fail('normal search must not rebuild identity map'))
 assert s.search('New Name','mal',{'File'})['groups']


def test_sensitive_rule_does_not_touch_unrelated_source(tmp_path):
 index=IndexService(tmp_path);records=[dict(id='dlp',source='DLP',category='contract',name='same.pdf',user='user',dept='IT',time='2026-12-01',path=r'C:\noise\same.pdf',raw={}),dict(id='mail',source='Outbound Mail',category='contract',name='same.pdf',user='user',dept='IT',time='2026-12-01',path=r'C:\noise\same.pdf',raw={})]
 index._build_sensitive(records,[]);rules=EventDisplayExceptionService(tmp_path);_,changed=rules.save(dict(name='noise',value=r'C:\noise',matching='path_prefix'))
 SensitiveDisplayIndex(tmp_path).reconcile(changed)
 with sqlite3.connect(index.directory/'app_cache.db') as db:
  assert db.execute('SELECT source FROM sensitive_files_index').fetchall()==[('Outbound Mail',)]


def test_initial_search_does_not_run_count_or_raw_queries(tmp_path,monkeypatch):
 s=TimelineService(tmp_path);s.store.replace([event(n) for n in range(120)],full=True)
 monkeypatch.setattr(s.store,'counts',lambda *a:pytest.fail('synchronous COUNT in list'))
 monkeypatch.setattr(s.store,'raw',lambda *a:pytest.fail('RAW store in list'))
 result=s.search('test','',{'File'})
 assert result['counts_pending'] and result['metrics']['raw_fetch_ms']==0
 assert result['metrics']['query_count']<=5


def test_sensitive_sites_are_not_affected_by_file_display_exception(tmp_path):
 index=IndexService(tmp_path)
 record=dict(id='site',source='DLP',category='contract',site='example.test',user='user',dept='IT',time='2026-12-01',path=r'C:\noise\same.pdf',raw={})
 index._build_sensitive([], [record])
 rules=EventDisplayExceptionService(tmp_path);_,changed=rules.save(dict(name='noise',value=r'C:\noise',matching='path_prefix'))
 SensitiveDisplayIndex(tmp_path).reconcile(changed)
 with sqlite3.connect(index.directory/'app_cache.db') as db:assert db.execute('SELECT count(*) FROM sensitive_sites_index').fetchone()[0]==1


def test_export_keeps_search_and_raw_snapshot_during_incremental_update(tmp_path):
 import threading
 s=TimelineService(tmp_path)
 s.store.replace([{**event(n),'sourceFile':'one','raw':{'generation':'old','number':n}} for n in range(10)],full=True)
 iterator=s.store.export_events('test','',{'File'});first=next(iterator)
 errors=[]
 def replace():
  try:s.store.replace([{**event(),'sourceFile':'one','raw':{'generation':'new'}}],source_file='one')
  except BaseException as exc:errors.append(exc)
 writer=threading.Thread(target=replace);writer.start()
 rows=[first,*iterator];writer.join(timeout=5)
 assert not writer.is_alive() and not errors
 assert len(rows)==10 and all(row['raw']['generation']=='old' for row in rows)
 assert s.search_all('test','',{'File'})[0]['raw']['generation']=='new'


def test_manual_full_rebuild_removes_obsolete_fts_dictionary_values(tmp_path):
 s=TimelineService(tmp_path);s.store.replace([{**event(),'summary':'obsoletevalue'}],full=True)
 s.store.replace([{**event(),'summary':'currentvalue'}],full=True)
 assert s.counts('','obsoletevalue',{'File'})['totalEvents']==0
 assert s.counts('','currentvalue',{'File'})['totalEvents']==1
 with s.store.connection() as db:assert db.execute("SELECT value FROM timeline_values WHERE value LIKE '%obsoletevalue%'").fetchall()==[]
