"""Reproducible local Timeline benchmark; never reads operational data."""
import json,sys,tempfile,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from backend.services.timeline import TimelineService


def run(size):
    with tempfile.TemporaryDirectory(prefix='timeline-benchmark-') as directory:
        service=TimelineService(Path(directory))
        def events():
            for n in range(size):
                yield {'time':f'2026-12-{1+n%4:02} {n%24:02}:{n%60:02}:{n%60:02}','source':'File' if n%2 else 'Detection','user':f'user{n%100}','userId':f'login{n%100}','asset':f'HOST{n%1000}','event':f'Event{n%50}','summary':'인사 malicious 101.1.3.50' if n%7==0 else 'normal document','sourceFile':f'synthetic-{n%10}','raw':{'synthetic':n}}
        started=time.perf_counter();service.store.replace(events(),full=True);build=time.perf_counter()-started
        rows=[]
        for user,keyword,sources in [('','',{'File','Detection'}),('','mal',{'File','Detection'}),('user1','인사',{'File'}),('','101.1',{'Detection'}),('HOST1','',{'Detection','File'}),('HOST777','',{'File','Detection'})]:
            result=service.search(user,keyword,sources);assert all(len(g['preview_items'])<=5 and all('raw' not in e for e in g['preview_items']) for g in result['groups'])
            rows.append({'user':user,'keyword':keyword,**result['metrics']})
            if result['pagination']['next_cursor']:assert service.search(user,keyword,sources,cursor=result['pagination']['next_cursor'])
        with service.store.connection() as db:
            ctes,where,params=service.store.predicate('user1','mal',{'File'})
            plan=[list(r) for r in db.execute('EXPLAIN QUERY PLAN '+service.store.with_clause(ctes)+f'SELECT e.event_id FROM timeline_events e WHERE {where}',[*service.store.cte_params(ctes),*params])]
        first=service.search('','',{'File','Detection'})['groups'][0]
        if first['event_cursor']:
            detail=service.group_events(first['group_id'],'','',{'File','Detection'},first['event_cursor'])
            assert len(detail['items'])==20
        identifier=first['preview_items'][0]['event_id']
        assert 'synthetic' in service.raw_event(identifier)
        assert service.counts('','',{'File','Detection'})['totalEvents']==size
        service.store.replace([{'time':'2026-12-04','source':'File','user':'probe','sourceFile':'probe','raw':{'probe':True}}],source_file='probe')
        assert service.counts('','',{'File','Detection'})['totalEvents']==size+1
        service.store.replace([],source_file='probe')
        assert service.counts('','',{'File','Detection'})['totalEvents']==size
        restarted=TimelineService(Path(directory));restarted.initialize()
        assert restarted.counts('','',{'File','Detection'})['totalEvents']==size
        assert 'synthetic' in restarted.raw_event(identifier)
        modes={}
        import sqlite3
        for name,path in [('search',service.index_path),('raw',service.store.raw_path)]:
            with sqlite3.connect(path) as db:modes[name]=db.execute('PRAGMA journal_mode').fetchone()[0]
        result={'journal_modes':modes,'detail_count':20,'restart_verified':True,'incremental_verified':True,'row_count':size,'build_seconds':build,'queries':rows,'query_plan':plan}
        print(json.dumps(result,ensure_ascii=False),flush=True)
        return result

if __name__=='__main__':
    results=[run(int(size)) for size in (sys.argv[1:] or ['100000','500000','1000000'])]
    Path('/tmp/timeline-benchmark-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
