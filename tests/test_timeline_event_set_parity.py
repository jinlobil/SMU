"""Independent reference: pre-optimization SQL predicate, no 100-item truncation."""
import json,sqlite3
from datetime import datetime,timedelta
from pathlib import Path
import pytest
from backend.services.timeline import ALL_SOURCES,TimelineService
from backend.services.timeline_store import FIELDS
from backend.services.endpoints import normalize_key
from backend.services.event_display_exceptions import EventDisplayExceptionService

COMPARISONS=[]


@pytest.fixture(scope='module')
def data(tmp_path_factory):
 root=tmp_path_factory.mktemp('timeline-parity');(root/'cache').mkdir()
 (root/'cache/users.json').write_text(json.dumps([{'id':'identity-a','name':'시험사용자','exchangeLogin':'LAB\\accountA','email':'analyst@example.test','dept':'보안팀'}]))
 (root/'cache/endpoints.json').write_text(json.dumps([{'hostname':'TEST-HOST-a','associatedPerson':{'name':'시험사용자','viaLogin':'LAB\\accountA'}}]))
 service=TimelineService(root);identities,aliases=service._identities();events=[];reference=sqlite3.connect(':memory:')
 reference.execute('CREATE TABLE events(fixture_id INTEGER,'+','.join(('user_id' if field=='userId' else field)+' TEXT' for field in FIELDS)+')')
 sources=sorted(ALL_SOURCES)
 for n in range(6600):
  stamp=datetime(2026,12,1)+timedelta(minutes=n//55,seconds=n%55)
  row={field:'' for field in FIELDS}
  row.update(time=stamp.isoformat(' '),source=sources[(n//55)%len(sources)],user='accountA' if n%2 else 'other',userId='accountA-guest' if n%11==0 else 'accountA' if n%2 else 'other',dept='',asset='analyst@example.test' if n%5==0 else 'TEST-HOST-a' if n%7==0 else 'OTHER-HOST',event='rule',direction='192.0.2.10 → 198.51.100.20',peer='192.0.2.10',summary='인사 malicious' if n%3==0 else 'normal document',indicator='hash')
  row['raw']={'fixture_id':n,'file_path':r'C:\Users\tester\noise\file.pdf' if n%13==0 else r'C:\safe\file.pdf'}
  events.append(row);normalized=service._apply_identity(row,identities)
  reference.execute('INSERT INTO events VALUES ('+','.join('?' for _ in range(12))+')',[n,*[normalized.get(field,'') for field in FIELDS]])
 service.store.replace(events,full=True)
 with sqlite3.connect(service.store.raw_path) as raw:
  ids={row[0]:json.loads(row[1])['fixture_id'] for row in raw.execute('SELECT event_id,raw_json FROM timeline_raw')}
 yield service,reference,aliases,ids
 reference.close()
 Path("/tmp/timeline-event-set-comparison.json").write_text(json.dumps(COMPARISONS,ensure_ascii=False,indent=2))


def reference_ids(db,aliases,user,keyword,sources):
 columns=['user','user_id','dept','asset'];text=['user_id' if field=='userId' else field for field in FIELDS]
 concat=lambda fields:"LOWER("+" || ' ' || ".join("COALESCE("+field+",'')" for field in fields)+")"
 clauses=['source IN ('+','.join('?' for _ in sources)+')'];params=list(sorted(sources))
 if user.strip():
  key=normalize_key(user);terms=sorted({key,*aliases.get(key,set())})
  clauses.append('('+' OR '.join(concat(columns)+' LIKE ?' for term in terms)+')');params.extend('%'+term+'%' for term in terms)
 if keyword.strip():clauses.append(concat(text)+' LIKE ?');params.append('%'+keyword.strip().lower()+'%')
 return {row[0] for row in db.execute('SELECT fixture_id FROM events WHERE '+' AND '.join(clauses),params)}


def paged_ids(service,user,keyword,sources):
 cursor=None;seen=set();groups=set();detail_pages=0;group_pages=0
 while True:
  page=service.search(user,keyword,sources,cursor=cursor);group_pages+=1
  assert len(page['groups'])<=100
  for group in page['groups']:
   assert group['group_id'] not in groups;groups.add(group['group_id'])
   assert len(group['preview_items'])<=5
   items=group['preview_items'];next_event=group['event_cursor']
   for item in items:assert item['event_id'] not in seen;seen.add(item['event_id'])
   while next_event:
    detail=service.group_events(group['group_id'],user,keyword,sources,next_event);detail_pages+=1
    assert len(detail['items'])<=20
    for item in detail['items']:assert item['event_id'] not in seen;seen.add(item['event_id'])
    next_event=detail['next_cursor']
  cursor=page['pagination']['next_cursor']
  if not cursor:break
 return seen,group_pages,detail_pages


@pytest.mark.parametrize('user,keyword,sources',[
 ('시험사용자','',ALL_SOURCES),('accountA','',ALL_SOURCES),('TEST-HOST-a','',ALL_SOURCES),
 ('','192.0.2',ALL_SOURCES),('analyst@example.test','',ALL_SOURCES),('','mal',ALL_SOURCES),
 ('시험사용자','인사',ALL_SOURCES),('시험','',ALL_SOURCES),('','인사',{'File'}),
 ('','hash',{'Email','Outbound Mail'}),('','rule 192.0.2',ALL_SOURCES),('','',ALL_SOURCES),
])
def test_old_sql_and_all_cursor_pages_have_identical_event_set(data,user,keyword,sources):
 service,reference,aliases,ids=data
 expected=reference_ids(reference,aliases,user,keyword,sources)
 actual,pages,details=paged_ids(service,user,keyword,sources);actual={ids[identifier] for identifier in actual}
 assert expected-actual==set(),f'Missing Event: {len(expected-actual)}'
 assert actual-expected==set(),f'Unexpected Event: {len(actual-expected)}'
 COMPARISONS.append({'user':user,'keyword':keyword,'sources':sorted(sources),'expected':len(expected),'actual':len(actual),'missing':len(expected-actual),'unexpected':len(actual-expected),'group_pages':pages,'detail_pages':details})
 assert service.counts(user,keyword,sources)['totalEvents']==len(expected)
 if not user and not keyword:assert pages>1 and details>100


def test_exception_is_the_only_deliberate_event_set_difference(data):
 service,reference,aliases,ids=data
 expected=reference_ids(reference,aliases,'시험사용자','',ALL_SOURCES)
 rules=EventDisplayExceptionService(service.project_root);rule,changed=rules.save({'name':'noise','matching':'path_prefix','value':r'C:\Users\tester\noise'})
 try:
  rules.reconcile(changed)
  actual,_,_=paged_ids(service,'시험사용자','',ALL_SOURCES);actual={ids[key] for key in actual}
  intended={n for n in expected if n%13==0 and reference.execute('SELECT source FROM events WHERE fixture_id=?',(n,)).fetchone()[0]=='File'}
  assert expected-actual==intended and actual-expected==set()
 finally:rules.delete(rule['id']);rules.reconcile(changed)
