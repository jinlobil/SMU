"""Real Chromium checks for progressive detail, virtualization and SPA retention."""
from contextlib import contextmanager
import functools,http.server,shutil,threading
from pathlib import Path
import pytest


@contextmanager
def timeline_browser():
 playwright=pytest.importorskip('playwright.sync_api');chromium=shutil.which('chromium');dist=Path(__file__).resolve().parents[1]/'frontend/dist'
 if not chromium or not (dist/'index.html').exists():pytest.skip('Requires Chromium and frontend build')
 class Handler(http.server.SimpleHTTPRequestHandler):
  def do_GET(self):
   if self.path.startswith(('/forensics/','/config/')):self.path='/index.html'
   super().do_GET()
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),functools.partial(Handler,directory=str(dist)));thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
 counts={'list':0,'raw':0,'detail':0,'count':0};pending=[]
 def item(n):return dict(event_id=str(n),time='2026-12-04',source='File',user='tester',userId='t',asset='HOST1',event='test',summary='needle',direction='out')
 with playwright.sync_playwright() as p:
  browser=p.chromium.launch(executable_path=chromium,args=['--no-sandbox']);page=browser.new_page(viewport={'width':1440,'height':800});page.set_default_timeout(10000);page.add_init_script("document.addEventListener('DOMContentLoaded',()=>{const style=document.createElement('style');style.textContent='*, *::before, *::after {animation:none !important;transition:none !important} button, button:hover {transform:none !important}';document.head.appendChild(style);})")
  def api(route):
   url=route.request.url
   if '/api/timeline?' in url:
    counts['list']+=1;data={'groups':[dict(group_id=f'g{i}',bucket='2026-12-04',source='File',event=f'event{i}',count=25,preview_items=[item(i*25+n) for n in range(5)],event_cursor='after5') for i in range(100)],'pagination':{'next_cursor':None},'source':'sqlite-index'}
   elif '/api/timeline/groups/' in url:
    counts['detail']+=1;pending.append(route);return
   elif '/api/timeline/raw/' in url:counts['raw']+=1;data={'only':'raw'}
   elif '/api/jobs/timeline-count' in url:counts['count']+=1;data={'id':'count-'+route.request.post_data_json.get('count_kind','all'),'status':'queued'}
   elif '/api/jobs/count-' in url:data={'id':'count-job','status':'failed','error':{'message':'count failed'}}
   elif '/api/sensitive/' in url:data={'items':[],'categoryCounts':{},'total':0,'source':'sqlite-index'}
   elif '/api/config/theme' in url:
    from backend.services.settings import DEFAULT_THEME
    data=DEFAULT_THEME
   else:data={}
   route.fulfill(json={'success':True,'data':data})
  page.route('**/api/**',api);page.goto(f'http://127.0.0.1:{server.server_port}/forensics/timeline');page.add_style_tag(content='*, *::before, *::after {animation:none !important;transition:none !important} .timeline-group, .timeline-card, .timeline-card:hover {transform:none !important}');page.locator('.timeline-search input').first.fill('tester');page.get_by_role('button',name='조회',exact=True).click();page.locator('.timeline-card').first.wait_for()
  try:yield page,counts,pending,item
  finally:browser.close();server.shutdown();server.server_close();thread.join()


def test_preview_progressive_detail_raw_virtualization_and_navigation():
 with timeline_browser() as (page,counts,pending,item):
  assert page.locator('.timeline-group').count()<25 and counts['raw']==0
  page.locator('.timeline-card').first.click();page.locator('.timeline-inline-detail button').first.wait_for()
  assert page.locator('.timeline-inline-detail button').count()==6 # five previews plus More
  assert counts['count']==0
  page.get_by_role('button',name='전체 건수 확인',exact=True).click()
  page.wait_for_function("document.querySelector('.timeline-summary')?.textContent.includes('계산 실패')")
  assert page.locator('.timeline-card').count()>0 # count failure preserves results
  pending.pop().fulfill(json={'success':True,'data':{'items':[item(n) for n in range(5,25)],'next_cursor':None}})
  page.wait_for_function("document.querySelectorAll('.timeline-inline-detail button').length===25")
  page.locator('.timeline-inline-detail button').first.click();page.locator('.timeline-raw pre').wait_for();assert counts['raw']==1
  page.locator('.timeline-raw header button').click();page.evaluate('window.scrollTo(0,900)');page.wait_for_timeout(100)
  page.locator('.sidebar').dispatch_event('mouseenter');page.get_by_role('button',name='Sensitive Files',exact=True).dispatch_event('click');page.get_by_role('button',name='Timeline',exact=True).dispatch_event('click')
  assert page.locator('.timeline-search input').first.input_value()=='tester'
  assert counts['list']==1 and counts['count']==1
  assert page.evaluate('window.scrollY')>0


def test_scheduler_checkboxes_share_existing_structure_and_computed_style():
 with timeline_browser() as (page,counts,pending,item):
  def config(route):
   if route.request.url.endswith('/config/status'):data={'sources':{},'indexes':{}}
   else:data={'enabled':True,'interval':30,'targets':[],'targetStatus':{},'firewallConfiguration':{'enabled':True,'time':'03:00'},'lastResult':'-'}
   route.fulfill(json={'data':data})
  page.route('**/api/config/status',config);page.route('**/api/config/scheduler',config)
  page.route('**/api/firewall/configuration/generations',lambda r:r.fulfill(json={'data':[]}))
  page.goto(page.url.replace('/forensics/timeline','/config/data'))
  labels=page.locator('.scheduler-enable');labels.first.wait_for()
  assert labels.count()==2
  styles=labels.locator('input').evaluate_all("els=>els.map(el=>Object.fromEntries(['width','height','border','borderRadius','accentColor','appearance'].map(k=>[k,getComputedStyle(el)[k]])))")
  assert styles[0]==styles[1]
  labels.locator('input').nth(1).uncheck();labels.locator('input').nth(1).check()
  assert labels.locator('input').first.is_checked()


def test_display_exception_tab_reuses_modal_and_saves_explicit_rule():
 with timeline_browser() as (page,counts,pending,item):
  saved=[]
  def rules(route):
   if route.request.method=='POST':saved.append(route.request.post_data_json);route.fulfill(json={'data':{**saved[-1],'id':'rule'}})
   else:route.fulfill(json={'data':{'items':[]}})
  page.route('**/api/config/exceptions/**',rules)
  page.goto(page.url.replace('/forensics/timeline','/config/exceptions'))
  page.get_by_role('button',name='이벤트 표시 예외',exact=True).click()
  page.get_by_role('button',name='＋ 예외 추가',exact=True).last.click()
  modal=page.locator('.exception-modal')
  modal.get_by_label('이름',exact=True).fill('Test path')
  modal.get_by_label('File Path',exact=True).fill(r'C:\Users\tester\Documents\xwechat_files')
  modal.get_by_label('Matching',exact=True).select_option('path_prefix')
  modal.get_by_role('button',name='저장',exact=True).click()
  page.get_by_text('표시 예외 설정을 저장했습니다. 다음 조회부터 적용됩니다.').wait_for()
  assert saved[0]['source']=='DLP' and saved[0]['screens']==['timeline','sensitive']


def test_count_completion_while_away_is_retained_without_requery():
 with timeline_browser() as (page,counts,pending,item):
  waiting=[]
  page.route('**/api/jobs/count-*',lambda route:waiting.append(route))
  page.get_by_role('button',name='전체 건수 확인',exact=True).click()
  page.wait_for_timeout(1100)
  page.locator('.sidebar').dispatch_event('mouseenter')
  page.get_by_role('button',name='Sensitive Files',exact=True).dispatch_event('click')
  page.wait_for_timeout(500)
  assert waiting
  for route in waiting:route.fulfill(json={'data':{'id':'count-job','status':'completed','result':{'totalEvents':2500,'totalGroups':100,'groupCounts':{}}}})
  page.wait_for_timeout(100)
  page.get_by_role('button',name='Timeline',exact=True).dispatch_event('click')
  page.locator('.timeline-summary').get_by_text('2,500',exact=True).wait_for()
  assert counts['list']==1 and counts['count']==1


@pytest.mark.parametrize('width,height',[(1440,900),(1280,720),(800,500),(390,640),(640,360),(320,240)])
def test_exception_dialog_footer_stays_in_effective_viewport(width,height):
 with timeline_browser() as (page,counts,pending,item):
  page.set_viewport_size({'width':width,'height':height})
  page.route('**/api/config/exceptions/**',lambda route:route.fulfill(json={'data':{'items':[]}}))
  page.goto(page.url.replace('/forensics/timeline','/config/exceptions'))
  page.get_by_role('button',name='이벤트 표시 예외',exact=True).click()
  page.get_by_role('button',name='＋ 예외 추가',exact=True).last.click()
  modal=page.get_by_role('dialog',name='이벤트 표시 예외',exact=True)
  modal.wait_for()
  assert page.locator('.modal-backdrop').evaluate('el=>el.parentElement===document.body')
  geometry=modal.evaluate('''el=>{
    const rect=el.getBoundingClientRect(),body=el.querySelector('.exception-form'),footer=el.querySelector('footer');
    const before=footer.getBoundingClientRect().top;body.scrollTop=body.scrollHeight;
    return {top:rect.top,bottom:rect.bottom,height:innerHeight,footerBefore:before,footerAfter:footer.getBoundingClientRect().top,
      bodyOverflow:getComputedStyle(body).overflowY,buttons:[...footer.querySelectorAll('button')].map(b=>({top:b.getBoundingClientRect().top,bottom:b.getBoundingClientRect().bottom,clipped:b.scrollWidth>b.clientWidth+1}))};
  }''')
  assert geometry['top']>=-1 and geometry['bottom']<=geometry['height']+1
  assert geometry['bodyOverflow']=='auto' and geometry['footerBefore']==geometry['footerAfter']
  assert all(b['top']>=0 and b['bottom']<=height+1 and not b['clipped'] for b in geometry['buttons'])
  assert modal.get_by_role('button',name='저장',exact=True).is_visible()
  assert modal.get_by_role('button',name='취소',exact=True).is_visible()
  if width==640 and height==360:page.screenshot(path='/tmp/smu-event-exception-fixed.png')


def test_initialization_status_retry_and_ready_do_not_requery():
 with timeline_browser() as (page,counts,pending,item):
  state={'status':'MIGRATING','stage':'events','processed':1000,'total':2000,'message':'Timeline 인덱스를 준비 중입니다.','job_id':'init'}
  calls=[]
  page.route('**/api/timeline/status',lambda route:route.fulfill(json={'data':state}))
  def retry(route):
   calls.append(route.request.method);state.update(status='REINDEXING',stage='cache_scan',processed=0,total=None)
   route.fulfill(status=202,json={'data':state})
  page.route('**/api/jobs/timeline-initialize',retry)
  page.reload();banner=page.locator('[role=status]').filter(has_text='Timeline 인덱스를 준비 중입니다.')
  banner.wait_for();page.locator('.timeline-search input').first.fill('tester');assert '1,000 / 2,000건' in banner.inner_text()
  assert page.get_by_role('button',name='조회',exact=True).is_disabled()
  before=counts['list'];state.update(status='FAILED',message='Timeline 초기화 실패')
  page.get_by_role('button',name='준비 다시 시도',exact=True).click()
  assert calls==['POST']
  state.update(status='READY',stage='complete',processed=2000,total=2000,message='Timeline 인덱스 준비 완료')
  page.wait_for_function("!document.querySelector('.timeline-search button').disabled")
  assert counts['list']==before


def test_group_paint_and_precomputed_count_do_not_wait_for_either_total():
 with timeline_browser() as (page,counts,pending,item):
  held_groups=[];held_counts=[];starts=[]
  page.route('**/api/timeline?*',lambda route:held_groups.append(route))
  def start(route):
   kind=route.request.post_data_json['count_kind'];starts.append(kind)
   route.fulfill(json={'data':{'id':'slow-'+kind,'status':'queued'}})
  page.route('**/api/jobs/timeline-count',start)
  page.route('**/api/jobs/slow-*',lambda route:held_counts.append(route))
  page.reload();page.locator('.timeline-search input').first.fill('tester');page.get_by_role('button',name='조회',exact=True).click()
  page.wait_for_timeout(500)
  assert starts==[] and len(held_groups)==1
  held_groups.pop().fulfill(json={'data':{'groups':[dict(group_id='new',bucket='2026-12-07',source='File',event='immediate',count=9,preview_items=[item(1)],event_cursor=None)],'pagination':{'next_cursor':None},'source':'sqlite-index'}})
  page.locator('.timeline-card').filter(has_text='immediate').wait_for()
  assert page.locator('.timeline-card strong').inner_text()=='9건'
  assert page.get_by_role('button',name='조회',exact=True).is_enabled()
  assert '미계산' in page.locator('.timeline-summary').inner_text()
  page.get_by_role('button',name='전체 건수 확인',exact=True).click()
  page.wait_for_timeout(1100)
  assert starts==['all']
  for route in held_counts:
   route.fulfill(json={'data':{'status':'failed'}})
  page.wait_for_function("document.querySelector('.timeline-summary').textContent.includes('계산 실패')")
  assert page.locator('.timeline-summary span').nth(1).inner_text()=='그룹 계산 실패'
  assert page.locator('.timeline-card strong').inner_text()=='9건'
  assert page.locator('.error-banner').count()==0


def test_sensitive_initial_state_is_index_pending_not_cache_scan_or_zero():
 with timeline_browser() as (page,counts,pending,item):
  waiting=[];requests=[]
  def sensitive(route):requests.append(route.request.url);waiting.append(route)
  page.route('**/api/sensitive/files?*',sensitive)
  page.goto(page.url.replace('/forensics/timeline','/forensics/sensitive-files'))
  page.wait_for_timeout(500)
  assert waiting
  header=page.locator('.sensitive-table header')
  assert '인덱스 조회 중' in header.inner_text() and '총 계산 중' in header.inner_text()
  assert '캐시 직접 검색' not in header.inner_text() and '총 0건' not in header.inner_text()
  waiting.pop().fulfill(json={'data':{'items':[],'categoryCounts':{},'total':None,'source':'index-unavailable','sourceStatus':{'DLP':{'status':'INITIALIZING','mode':'unavailable','reason':'index_missing'}}}})
  page.get_by_role('button',name='원본 데이터로 복구 조회',exact=True).wait_for()
  assert all('recovery=false' in url for url in requests)
  page.get_by_role('button',name='원본 데이터로 복구 조회',exact=True).click();page.wait_for_timeout(200)
  assert any('recovery=true' in url for url in requests)
  assert '복구' in page.locator('.sensitive-table').inner_text()
  waiting.pop().fulfill(json={'data':{'items':[],'categoryCounts':{},'total':0,'source':'cache-scan','sourceStatus':{}}})
  page.wait_for_timeout(100)
  assert page.get_by_role('button',name='다음',exact=True).is_disabled()
