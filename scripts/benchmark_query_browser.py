"""Real Chromium First Group paint/independent Count benchmark on synthetic cache only.
Use a v5 snapshot + v5 code/dist for before, v6 code/dist and upgraded data for after.
"""
import argparse,ast,json,logging,socket,sys,threading,time,uuid
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--data',required=True);p.add_argument('--dist',required=True);p.add_argument('--output',required=True);a=p.parse_args()
sys.path.insert(0,a.code)
from fastapi import FastAPI,Body,Query,Request
from fastapi.responses import JSONResponse,FileResponse
from fastapi.staticfiles import StaticFiles
from backend.services.timeline import TimelineService
from backend.services.timeline_lock import TimelineUnavailable
from backend.services.jobs import JobManager
from backend.services.settings import DEFAULT_THEME
from types import SimpleNamespace
import uvicorn
from playwright.sync_api import sync_playwright
app=FastAPI();service=TimelineService(Path(a.data));jobs=JobManager()
scope=dict(app=app,timeline_service=service,job_manager=jobs,Query=Query,Body=Body,Request=Request,JSONResponse=JSONResponse,uuid=uuid,TimelineUnavailable=TimelineUnavailable,log=logging.getLogger('benchmark'),timeline_initialization=SimpleNamespace(snapshot=lambda:{'status':'READY','stage':'complete','processed':None,'total':None,'job_id':None,'message':'ready'}))
names={'error_response','search_timeline','timeline_group','timeline_raw','timeline_count','timeline_status','timeline_not_ready'}
nodes=[node for node in ast.parse(Path(a.code,'backend/app.py').read_text()).body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name in names]
exec(compile(ast.Module(body=nodes,type_ignores=[]),'backend/app.py','exec'),scope)
@app.get('/api/jobs/{job_id}')
def job(job_id:str):return {'data':jobs.get(job_id)}
@app.get('/api/config/theme')
def theme():return {'data':DEFAULT_THEME}
@app.get('/api/{path:path}')
def other(path:str):return {'data':{}}
app.mount('/static',StaticFiles(directory=Path(a.dist)/'static'),name='static')
@app.get('/forensics/timeline')
def index():return FileResponse(Path(a.dist)/'index.html')
with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
server=uvicorn.Server(uvicorn.Config(app,host='127.0.0.1',port=port,log_level='error'));thread=threading.Thread(target=server.run,daemon=True);thread.start()
try:
 deadline=time.monotonic()+10
 while not server.started and time.monotonic()<deadline:time.sleep(.01)
 assert server.started
 with sync_playwright() as playwright:
  browser=playwright.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox']);page=browser.new_page(viewport={'width':1440,'height':900});page.set_default_timeout(90000)
  page.goto(f'http://127.0.0.1:{port}/forensics/timeline')
  page.add_style_tag(content='*,*::before,*::after{animation:none!important;transition:none!important}')
  page.locator('.timeline-search input').first.fill('황현준')
  page.evaluate('''()=>{window.benchmark={};window.benchmark.started=performance.now();const observer=new MutationObserver(()=>{const now=performance.now()-window.benchmark.started;const card=document.querySelector('.timeline-card');if(card&&!window.benchmark.first_group_paint_ms)requestAnimationFrame(()=>{window.benchmark.first_group_paint_ms ||= performance.now()-window.benchmark.started;});const counts=document.querySelectorAll('.timeline-summary span b');for(let i=0;i<2;i++){const text=counts[i]?.textContent||'';const key=i?'group_count_ready_ms':'event_count_ready_ms';if(/^[0-9,]+$/.test(text)&&!window.benchmark[key])window.benchmark[key]=now;}});observer.observe(document.body,{childList:true,subtree:true,characterData:true});}''')
  page.get_by_role('button',name='조회',exact=True).click()
  page.locator('.timeline-card').first.wait_for(state='visible')
  page.wait_for_function('window.benchmark.first_group_paint_ms && window.benchmark.event_count_ready_ms && window.benchmark.group_count_ready_ms',timeout=90000)
  measurements=page.evaluate('window.benchmark');measurements.pop('started',None)
  measurements['groups_on_screen']=page.locator('.timeline-card').count()
  measurements['summary']=page.locator('.timeline-summary').inner_text()
  Path(a.output).write_text(json.dumps(measurements,ensure_ascii=False,indent=2));print(json.dumps(measurements,ensure_ascii=False),flush=True)
  browser.close()
finally:
 server.should_exit=True;thread.join(5)
