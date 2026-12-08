"""Minimal fixture parity and Timeline-only view matching checks."""
import json
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from backend.services.indexing import IndexService
from backend.services.timeline import TimelineService


def test_grouped_totals_match_previous_query_and_empty_offset(tmp_path):
    events=[]
    for index,(source,event,minute) in enumerate([('File','B','10:01'),('Detection','B','10:01'),('File','A','10:01'),('File','A','10:00'),('Email','A','10:02')]):
        for duplicate in range(index+1):
            events.append(dict(time=f'2026-12-08 {minute}:{duplicate:02}',source=source,user='fixture-user',userId='fixture',dept='IT',asset='PC',event=event,direction='out',peer='',summary='needle',indicator='',raw={'path':'C:/docs/resume.pdf'}))
    events.append({**events[0],'user':'other','userId':'other','asset':'other','summary':'unrelated'})
    IndexService(tmp_path)._build_timeline(events)
    service=TimelineService(tmp_path);sources={'File','Detection'}
    clauses,params=service._search_filter('fixture-user','needle',sources);where=' AND '.join(clauses)
    with sqlite3.connect(service.index_path) as db:
        previous_groups=db.execute(f'SELECT substr(time,1,16),source,event,COUNT(*) FROM timeline_events WHERE {where} GROUP BY substr(time,1,16),source,event ORDER BY substr(time,1,16) DESC,source ASC,event ASC',params).fetchall()
        previous_events=db.execute(f'SELECT COUNT(*) FROM timeline_events WHERE {where}',params).fetchone()[0]
    statements=[];original=service._read_connection
    def traced():
        db=original();db.set_trace_callback(statements.append);return db
    service._read_connection=traced
    result=service._indexed_search('fixture-user','needle',sources,0,3)
    assert result['pagination']==dict(offset=0,limit=3,totalEvents=previous_events,totalGroups=len(previous_groups))
    assert [(g['bucket'],g['source'],g['event'],g['count']) for g in result['groups']]==previous_groups[:3]
    assert len([sql for sql in statements if 'WITH grouped AS' in sql])==1
    assert not any('SELECT COUNT(*) FROM timeline_events' in sql for sql in statements)
    beyond=service._indexed_search('fixture-user','needle',sources,4000,100)
    assert beyond['groups']==[] and beyond['pagination']==dict(offset=4000,limit=100,totalEvents=previous_events,totalGroups=len(previous_groups))
    assert service.search('fixture-user','needle',sources)['pagination']['limit']==100
    assert 'limit: "100"' in Path('frontend/src/state/timelineSearch.ts').read_text()
    assert 'Math.min(100, totalGroups - offset)' in Path('frontend/src/pages/TimelinePage.tsx').read_text()


def test_destination_details_domain_is_timeline_view_only():
    if not shutil.which('node') or not Path('frontend/node_modules/react').exists():pytest.skip('Requires existing frontend dependencies')
    script=r'''
import assert from 'node:assert/strict';
import {compileDisplayRules,excludedFromView} from './src/components/useDisplayExceptions.ts';
import {timelineDisplayRecord} from './src/components/timelineDisplayRecord.ts';
const domain='ohttp-relay-safebrowsing-chrome.google.fastly-edge.com';
const rules=compileDisplayRules([{enabled:true,source:'DLP',field:'file_path',screens:['timeline'],matching:'contains',value:domain}],'timeline');
for(const field of ['destinationDetails','destination_details']){
 const original={source:'File',raw:{path:'C:/other/file.txt',[field]:domain}};
 const before=JSON.stringify(original);
 assert.equal(excludedFromView(timelineDisplayRecord(original),'File',rules),true);
 assert.equal(JSON.stringify(original),before);
 assert.equal(excludedFromView(original,'File',rules),false); // Shared Sensitive matcher unchanged.
 assert.equal(excludedFromView(timelineDisplayRecord(original),'Detection',rules),false);
}
'''
    result=subprocess.run(['node','--experimental-strip-types','--input-type=module','-e',script],cwd='frontend',capture_output=True,text=True)
    assert result.returncode==0,result.stderr
