import argparse,json,sys,time
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--data',required=True);p.add_argument('--phase',required=True);p.add_argument('--build',action='store_true',help='Build synthetic data with the selected code, even for an after measurement');p.add_argument('--sizes',nargs='+',type=int,default=[100000,500000,1083145]);a=p.parse_args()
sys.path.insert(0,a.code)
from backend.services.timeline import TimelineService,ALL_SOURCES
sources=sorted(ALL_SOURCES);results=[]
for size in a.sizes:
 root=Path(a.data)/str(size);root.mkdir(parents=True,exist_ok=True);service=TimelineService(root)
 if a.phase=='before' or a.build:
  (root/'cache').mkdir(exist_ok=True)
  (root/'cache/users.json').write_text(json.dumps([{'id':'synthetic-person','name':'황현준','email':'analyst@example.test','exchangeLogin':'LAB\\analyst','dept':'Synthetic'}]))
  def events():
   for n in range(size):
    person=n%100;minute=(n//100)%120
    yield dict(time=f'2026-12-01 {minute//60:02}:{minute%60:02}:{n%3:02}',source=sources[minute%6],user='analyst' if person==0 else f'user{person}',userId='analyst' if person==0 else f'user{person}',dept='Synthetic',asset=f'FIXTURE-{person}',event=f'event{minute%5}',summary='needle' if n%7==0 else 'normal',raw={'fixture':n})
  start=time.perf_counter();service.store.replace(events(),full=True);build=time.perf_counter()-start
 else:
  start=time.perf_counter();service.initialize();build=time.perf_counter()-start
 start=time.perf_counter();page=service.search('황현준','',ALL_SOURCES);first=(time.perf_counter()-start)*1000
 start=time.perf_counter();count=service.counts('황현준','',ALL_SOURCES,[g['group_id'] for g in page['groups']]);count_ms=(time.perf_counter()-start)*1000
 results.append(dict(size=size,phase=a.phase,build_or_upgrade_seconds=round(build,3),first_response_ms=round(first,3),count_ms=round(count_ms,3),events=count['totalEvents'],groups=count['totalGroups'],metrics=page['metrics'],count_metrics={k:v for k,v in count.items() if k.endswith('_ms')}))
 out=Path(a.data)/(a.phase+'.json');out.write_text(json.dumps(results,ensure_ascii=False,indent=2));print(json.dumps(results[-1],ensure_ascii=False),flush=True)
