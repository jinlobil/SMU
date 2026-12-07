"""Exercise actual route definitions without starting operating-service workers."""
import ast,uuid
from pathlib import Path
from fastapi import FastAPI,Body,Query,Request
from backend.services.timeline_lock import TimelineUnavailable
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from backend.services.timeline import TimelineService


def routes(tmp_path):
 app=FastAPI();service=TimelineService(tmp_path);tasks=[]
 class Jobs:
  def create(self,kind,task):tasks.append((kind,task));return {'id':'count','status':'queued'}
 names={'search_timeline','timeline_group','timeline_raw','timeline_count','timeline_not_ready'}
 tree=ast.parse((Path(__file__).resolve().parents[1]/'backend/app.py').read_text())
 module=ast.Module(body=[node for node in tree.body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name in names],type_ignores=[])
 import logging
 scope=dict(app=app,Body=Body,Query=Query,Request=Request,TimelineUnavailable=TimelineUnavailable,uuid=uuid,timeline_service=service,job_manager=Jobs(),log=logging.getLogger(__name__),error_response=lambda request_id,code,message,status:JSONResponse({'error':{'code':code,'message':message}},status_code=status))
 exec(compile(module,'backend/app.py','exec'),scope)
 return TestClient(app),service,tasks


def test_list_count_detail_and_raw_are_separate_routes(tmp_path):
 client,service,tasks=routes(tmp_path)
 service.store.replace([{'time':'2026-12-04 10:01:00','source':'File','user':'tester','summary':'needle','raw':{'original':n}} for n in range(30)],full=True)
 response=client.get('/api/timeline',params={'user':'tester','sources':'File'})
 assert response.status_code==200 and tasks==[]
 data=response.json()['data'];assert data['counts_pending']
 group=data['groups'][0];assert len(group['preview_items'])==5
 assert all('raw' not in event for event in group['preview_items'])
 detail=client.get('/api/timeline/groups/'+group['group_id'],params={'user':'tester','sources':'File','cursor':group['event_cursor']})
 assert detail.status_code==200 and len(detail.json()['data']['items'])==20
 raw=client.get('/api/timeline/raw/'+group['preview_items'][0]['event_id'])
 assert 'original' in raw.json()['data']
 assert client.get('/api/timeline/raw/missing').status_code==404
 count=client.post('/api/jobs/timeline-count',json={'user':'tester','sources':['File'],'groups':[group['group_id']]})
 assert count.status_code==202 and tasks[0][0]=='timeline-count'
 result=tasks[0][1](lambda message:None)
 assert result['totalEvents']==30 and result['totalGroups']==1 and result['groupCounts'][group['group_id']]==30
 assert client.get('/api/timeline',params={'user':'tester','sources':'Invalid'}).status_code==400
 assert client.get('/api/timeline',params={'user':'tester','sources':'File','offset':10}).status_code==400
 assert client.get('/api/timeline/groups/'+group['group_id'],params={'user':'tester','sources':'File','cursor':'bad'}).status_code==400


def test_legacy_timeline_api_is_unavailable_without_request_migration(tmp_path,monkeypatch):
 client,service,tasks=routes(tmp_path)
 import sqlite3
 service.index_path.parent.mkdir(parents=True)
 with sqlite3.connect(service.index_path) as db:db.execute('CREATE TABLE timeline_events(time,source)')
 monkeypatch.setattr(service.store,'migrate',lambda:(_ for _ in ()).throw(AssertionError('request migration')))
 response=client.get('/api/timeline',params={'user':'tester','sources':'File'})
 assert response.status_code==503 and response.json()['error']['code']=='TIMELINE_NOT_READY'
 with sqlite3.connect(service.index_path) as db:assert db.execute('PRAGMA user_version').fetchone()[0]==0
