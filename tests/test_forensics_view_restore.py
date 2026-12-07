"""Small functional regressions for the restored pre-7982928e read paths."""
import ast
import asyncio
import hashlib
import json
import logging
import sqlite3
import time
from pathlib import Path
from unittest.mock import Mock
from fastapi import FastAPI, Query
from fastapi.testclient import TestClient

import pytest

from backend.services.event_display_exceptions import EventDisplayExceptionService
from backend.services.indexing import IndexService
from backend.services.sensitive import SensitiveService, SensitiveIndexUnavailable
from backend.services.timeline import TimelineService


def record(identifier,source='DLP',category='A'):
    result=dict(id='file-'+identifier,source=source,name='resume.pdf',path='C:/docs/resume.pdf',category=category,keywords=['resume'],user='Tester',dept='IT',time='2026-12-07 10:00:00',event='write',raw={'filename':'C:/docs/resume.pdf'})
    if source=='Outbound Mail':result.update(attachmentId=identifier,messageId='mail-'+identifier,size=123,sha256='a'*64,extension='pdf',subject='attachment',senderEmail='sender@example.test',receiver='recipient@example.test')
    return result


def snapshot(root):
    return {str(path.relative_to(root)):hashlib.sha256(path.read_bytes()).hexdigest() for path in (root/'cache/index').glob('*') if path.is_file()}


def test_sensitive_direct_index_sources_category_search_and_view_rules_do_not_write(tmp_path,monkeypatch):
    index=IndexService(tmp_path)
    index._build_sensitive([record('dlp'),record('mail1','Outbound Mail'),record('mail2','Outbound Mail','B')],[dict(record('site'),id='site-one',site='example.test',url='https://example.test')])
    with sqlite3.connect(index.directory/'app_cache.db') as db:
        assert not db.execute("SELECT name FROM sqlite_master WHERE name LIKE 'sensitive_display_%'").fetchall()
    service=SensitiveService(tmp_path)
    monkeypatch.setattr(service,'file_records',lambda *a,**k:pytest.fail('Screen scanned Cache'))
    monkeypatch.setattr(service,'site_records',lambda *a,**k:pytest.fail('Screen scanned Cache'))
    before=snapshot(tmp_path)
    app=FastAPI()
    node=next(node for node in ast.parse(Path('backend/app.py').read_text()).body if isinstance(node,ast.FunctionDef) and node.name=='list_sensitive')
    exec(compile(ast.Module(body=[node],type_ignores=[]),'sensitive-route','exec'),{'app':app,'Query':Query,'sensitive_service':service})
    client=TestClient(app)
    times=[]
    for sources,total in [({'DLP'},1),({'Outbound Mail'},2),({'DLP','Outbound Mail'},3)]:
        for category in ['전체','A','B']:
            started=time.perf_counter();response=client.get('/api/sensitive/files',params={'category':category,'keyword':'resume','sources':','.join(sorted(sources)),'offset':0,'limit':50});assert response.status_code==200;result=response.json()['data']
            times.append(round((time.perf_counter()-started)*1000,3))
            assert result['source']=='sqlite-index'
            if category=='전체':assert result['total']==total
            else:assert all(item['category']==category for item in result['items'])
    assert service.query('sites','전체','example',{'DLP'},0,50)['total']==1
    rules=EventDisplayExceptionService(tmp_path)
    rule,_=rules.save(dict(name='hide',value='C:/docs',matching='path_prefix'))
    result=service.query('files','전체','',{'DLP','Outbound Mail'},0,50)
    assert result['total']==3 and result['categoryCounts']=={'A':2,'B':1}
    rules.delete(rule['id'])
    assert service.query('files','전체','',{'DLP','Outbound Mail'},0,50)['total']==3
    assert snapshot(tmp_path)==before
    client.close()
    print('small_fixture_sensitive_category_http_response_ms='+json.dumps(times))


def test_missing_sensitive_index_is_explicit_not_a_cache_scan(tmp_path,monkeypatch):
    service=SensitiveService(tmp_path)
    monkeypatch.setattr(service,'file_records',lambda *a,**k:pytest.fail('Cache scan'))
    with pytest.raises(SensitiveIndexUnavailable):service.query('files','','',{'DLP'},0,50)
    assert not service.index_path.exists()


def timeline_event():
    return dict(time='2026-12-07 10:00:01',source='File',user='Tester',userId='tester',dept='IT',asset='PC',event='write',direction='out',peer='',summary='resume',indicator='',raw={'path':'C:/docs/resume.pdf'})


def test_restart_and_identity_file_mtime_never_rebuild_or_remap(tmp_path,monkeypatch):
    IndexService(tmp_path)._build_timeline([timeline_event()])
    before=snapshot(tmp_path)
    for filename in ['users.json','endpoints.json','user_groups.json','organizations.json']:
        (tmp_path/'cache'/filename).write_text('[]')
    rule,_=EventDisplayExceptionService(tmp_path).save(dict(name='hide',value='C:/docs'))
    for _ in range(2):
        service=TimelineService(tmp_path)
        assert service.index_status()['status']=='READY'
        monkeypatch.setattr(service,'all_events',lambda *a,**k:pytest.fail('Automatic Cache scan'))
        monkeypatch.setattr(service,'events_between',lambda *a,**k:pytest.fail('Unexpected RAW hydration'))
        result=service.search('Tester','',{'File'})
        assert result['source']=='sqlite-index' and result['pagination']['totalEvents']==1
        assert result['groups'][0]['items'][0]['raw']['path']=='C:/docs/resume.pdf'
    assert snapshot(tmp_path)==before


def test_existing_split_raw_index_is_read_without_migration(tmp_path):
    directory=tmp_path/'cache/index';directory.mkdir(parents=True)
    with sqlite3.connect(directory/'timeline_index.db') as db:
        db.execute('CREATE TABLE timeline_events(event_id TEXT PRIMARY KEY,group_id TEXT,time TEXT,source TEXT,user TEXT,user_id TEXT,dept TEXT,asset TEXT,event TEXT,direction TEXT,peer TEXT,summary TEXT,indicator TEXT)')
        db.execute('INSERT INTO timeline_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',('e','g','2026-12-07 10:00:01','File','Tester','tester','IT','PC','write','out','','resume',''))
        db.execute('PRAGMA user_version=6')
    with sqlite3.connect(directory/'timeline_raw.db') as db:
        db.execute('CREATE TABLE timeline_raw(event_id TEXT PRIMARY KEY,raw_json TEXT)')
        db.execute('INSERT INTO timeline_raw VALUES (?,?)',('e',json.dumps({'path':'C:/docs/resume.pdf'})))
    before=snapshot(tmp_path)
    result=TimelineService(tmp_path).search('Tester','',{'File'})
    assert result['source']=='sqlite-index' and result['groups'][0]['items'][0]['raw']['path']=='C:/docs/resume.pdf'
    assert len(TimelineService(tmp_path).search_all('Tester','',{'File'}))==1
    assert snapshot(tmp_path)==before


def test_lifespan_restarts_never_touch_timeline_or_enqueue_jobs():
    source=Path('backend/app.py').read_text();tree=ast.parse(source)
    node=next(node for node in tree.body if isinstance(node,ast.AsyncFunctionDef) and node.name=='lifespan')
    node.decorator_list=[]
    class Forbidden:
        def __getattr__(self,name):pytest.fail('Startup touched Timeline: '+name)
    scheduler=Mock();watchdog=Mock()
    scope=dict(asyncio=asyncio,time=time,startup_log=logging.getLogger('test'),FastAPI=object,install_windows_disconnect_handler=lambda loop:None,scheduler_service=scheduler,watchdog_manager=watchdog,timeline_service=Forbidden(),job_manager=Forbidden())
    exec(compile(ast.Module(body=[node],type_ignores=[]),'lifespan','exec'),scope)
    async def twice():
        for _ in range(2):
            lifecycle=scope['lifespan'](None)
            await anext(lifecycle)
            with pytest.raises(StopAsyncIteration):await anext(lifecycle)
    asyncio.run(twice())
    assert scheduler.start.call_count==2 and watchdog.start.call_count==2


def test_actual_frontend_matcher_is_view_only_and_file_specific():
    import shutil
    import subprocess
    if not shutil.which('node') or not Path('frontend/node_modules/react').exists():pytest.skip('Requires existing frontend dependencies')
    script=r'''
import assert from 'node:assert/strict';
import {compileDisplayRules,excludedFromView} from './src/components/useDisplayExceptions.ts';
const rule=(matching,value,extra={})=>({enabled:true,source:'DLP',field:'file_path',screens:['timeline','sensitive'],matching,value,...extra});
for(const [matching,value,path] of [['exact','C:/Docs/resume.pdf','c:\\docs\\resume.pdf'],['contains','docs','C:/docs/resume.pdf'],['path_prefix','C:/docs','C:/docs/resume.pdf'],['wildcard','C:/d?cs/[ab]*/private','C:/docs/alice/private/file.pdf']]){
 const rules=compileDisplayRules([rule(matching,value)],'sensitive');
 assert.equal(excludedFromView({path},'DLP',rules),true,matching);
 assert.equal(excludedFromView({path},'Outbound Mail',rules),false);
 assert.equal(excludedFromView({path},'DLP',compileDisplayRules([],'sensitive')),false);
}
const row={source:'Outbound Mail',attachmentId:'one',path:'visible.pdf',raw:{attachment:{file_name:'visible.pdf'},mail:{attachmentFiles:[{file_name:'hidden.pdf'}]}}};
const rules=compileDisplayRules([rule('exact','hidden.pdf',{source:'Outbound Mail'})],'sensitive');
assert.equal(excludedFromView(row,'Outbound Mail',rules),false);
assert.equal(excludedFromView({...row,path:'hidden.pdf'},'Outbound Mail',rules),true);
assert.equal(excludedFromView({path:'C:/docs2/file'},'DLP',compileDisplayRules([rule('path_prefix','C:/docs')],'sensitive')),false);
assert.equal(excludedFromView({path:'C:/docs/file'},'DLP',compileDisplayRules([rule('path_prefix','C:/docs',{enabled:false})],'sensitive')),false);
'''
    result=subprocess.run(['node','--experimental-strip-types','--input-type=module','-e',script],cwd='frontend',capture_output=True,text=True)
    assert result.returncode==0,result.stderr
