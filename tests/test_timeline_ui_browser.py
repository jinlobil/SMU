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
 def item(n):return dict(event_id=str(n),time='2026-12-04',source='File',user='tester',userId='t',asset='HOST1',event='test',summary='needle',direction='out',raw={'path':'C:/docs/resume.pdf'})
 with playwright.sync_playwright() as p:
  browser=p.chromium.launch(executable_path=chromium,args=['--no-sandbox']);page=browser.new_page(viewport={'width':1440,'height':800});page.set_default_timeout(10000);page.add_init_script("document.addEventListener('DOMContentLoaded',()=>{const style=document.createElement('style');style.textContent='*, *::before, *::after {animation:none !important;transition:none !important} button, button:hover {transform:none !important}';document.head.appendChild(style);})")
  def api(route):
   url=route.request.url
   if '/api/timeline?' in url:
    counts['list']+=1;data={'groups':[dict(group_id=f'g{i}',bucket='2026-12-04',source='File',event=f'event{i}',count=5,items=[item(i*5+n) for n in range(5)],event_cursor='after5') for i in range(2)],'pagination':{'totalEvents':10,'totalGroups':2},'source':'sqlite-index'}
   elif '/api/timeline/groups/' in url:
    counts['detail']+=1;pending.append(route);return
   elif '/api/timeline/raw/' in url:counts['raw']+=1;data={'only':'raw'}
   elif '/api/jobs/timeline-count' in url:counts['count']+=1;data={'id':'count-'+route.request.post_data_json.get('count_kind','all'),'status':'queued'}
   elif '/api/jobs/count-' in url:data={'id':'count-job','status':'failed','error':{'message':'count failed'}}
   elif '/api/config/exceptions/events' in url:data={'items':[]}
   elif '/api/sensitive/' in url:data={'items':[],'categoryCounts':{},'total':0,'source':'sqlite-index'}
   elif '/api/config/theme' in url:
    from backend.services.settings import DEFAULT_THEME
    data=DEFAULT_THEME
   else:data={}
   route.fulfill(json={'success':True,'data':data})
  page.route('**/api/**',api);page.goto(f'http://127.0.0.1:{server.server_port}/forensics/timeline');page.add_style_tag(content='*, *::before, *::after {animation:none !important;transition:none !important} .timeline-group, .timeline-card, .timeline-card:hover {transform:none !important}');page.locator('.timeline-search input').first.fill('tester');page.get_by_role('button',name='조회',exact=True).click();page.locator('.timeline-card').first.wait_for()
  try:yield page,counts,pending,item
  finally:browser.close();server.shutdown();server.server_close();thread.join()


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



def test_frontend_view_rules_hide_and_restore_without_requery_or_counts():
 with timeline_browser() as (page,counts,pending,item):
  rules=[]
  page.route('**/api/config/exceptions/events',lambda route:route.fulfill(json={'data':{'items':rules}}))
  assert page.locator('.timeline-card').count()==2
  assert page.locator('.timeline-summary').get_by_text('10',exact=True).count()==1
  rules.append(dict(enabled=True,source='DLP',field='file_path',matching='path_prefix',value='C:/docs',screens=['timeline','sensitive']))
  page.evaluate("window.dispatchEvent(new Event('smu-display-exceptions-changed'))")
  page.wait_for_function("document.querySelectorAll('.timeline-card').length===0")
  assert counts['list']==1 and counts['count']==0
  rules.clear();page.evaluate("window.dispatchEvent(new Event('smu-display-exceptions-changed'))")
  page.locator('.timeline-card').first.wait_for()
  assert page.locator('.timeline-card').count()==2 and counts['list']==1
  page.locator('.timeline-card').first.click()
  page.locator('.timeline-inline-detail button').first.click()
  page.locator('.timeline-raw pre').get_by_text('C:/docs/resume.pdf',exact=False).wait_for()


def test_sensitive_view_filter_preserves_counts_and_never_refetches_rows():
 with timeline_browser() as (page,counts,pending,item):
  rules=[];queries=[]
  records=[dict(id='file-one',source='DLP',category='A',keywords=['resume'],user='Tester',dept='IT',time='2026-12-07',name='resume.pdf',path='C:/docs/resume.pdf',event='write'),dict(id='file-mail1',source='Outbound Mail',category='A',keywords=[],user='Tester',dept='IT',time='2026-12-07',name='same.pdf',path='same.pdf',event='sent',attachmentId='mail1'),dict(id='file-mail2',source='Outbound Mail',category='A',keywords=[],user='Tester',dept='IT',time='2026-12-07',name='same.pdf',path='same.pdf',event='sent',attachmentId='mail2')]
  page.route('**/api/config/exceptions/events',lambda route:route.fulfill(json={'data':{'items':rules}}))
  def listing(route):
   queries.append(route.request.url)
   route.fulfill(json={'data':{'items':records,'categoryCounts':{'A':3},'total':3,'source':'sqlite-index'}})
  page.route('**/api/sensitive/files?*',listing)
  page.locator('.sidebar').dispatch_event('mouseenter');page.get_by_role('button',name='Sensitive Files',exact=True).dispatch_event('click')
  page.locator('.sensitive-table tbody tr').filter(has_text='resume.pdf').wait_for()
  assert page.locator('.sensitive-table tbody tr').count()==3
  assert page.locator('.sensitive-table tbody tr').filter(has_text='same.pdf').count()==2
  initial=len(queries)
  rules.append(dict(enabled=True,source='DLP',field='file_path',matching='path_prefix',value='C:/docs',screens=['sensitive']))
  page.evaluate("window.dispatchEvent(new Event('smu-display-exceptions-changed'))")
  page.wait_for_function("document.querySelectorAll('.sensitive-table tbody tr').length===2")
  assert len(queries)==initial
  assert '총 3건' in page.locator('.sensitive-table header').inner_text()
  rules.clear();page.evaluate("window.dispatchEvent(new Event('smu-display-exceptions-changed'))")
  page.locator('.sensitive-table tbody tr').filter(has_text='resume.pdf').wait_for()
  assert page.locator('.sensitive-table tbody tr').count()==3 and len(queries)==initial


def test_pending_timeline_search_survives_menu_navigation_without_requery():
 from urllib.parse import parse_qs,urlparse
 with timeline_browser() as (page,counts,pending,item):
  waiting=[]
  page.route('**/api/timeline?*',lambda route:waiting.append(route))
  page.locator('.timeline-search input').first.fill('fixture-user')
  page.locator('.timeline-search input').nth(1).fill('needle')
  page.locator('.source-filters label').filter(has_text='Detection').click()
  page.get_by_role('button',name='조회',exact=True).click()
  page.wait_for_timeout(100)
  assert len(waiting)==1
  query=parse_qs(urlparse(waiting[0].request.url).query)
  assert query['limit']==['100'] and query['user']==['fixture-user'] and query['keyword']==['needle']
  assert 'Detection' not in query['sources'][0].split(',')
  page.locator('.sidebar').dispatch_event('mouseenter');page.get_by_role('button',name='Sensitive Files',exact=True).dispatch_event('click')
  page.get_by_role('heading',name='Sensitive Files',exact=True).wait_for()
  page.get_by_role('button',name='Timeline',exact=True).dispatch_event('click')
  assert page.get_by_role('button',name='전체 캐시 검색 중...',exact=True).is_disabled()
  page.get_by_role('button',name='Sensitive Files',exact=True).dispatch_event('click')
  waiting[0].fulfill(json={'data':{'groups':[dict(bucket='2026-12-08 10:00',source='File',event='retained',count=7,items=[item(1)])],'pagination':{'totalEvents':7,'totalGroups':121},'source':'sqlite-index'}})
  page.wait_for_timeout(100)
  page.get_by_role('button',name='Timeline',exact=True).dispatch_event('click')
  page.locator('.timeline-card').filter(has_text='retained').wait_for()
  assert page.locator('.timeline-search input').first.input_value()=='fixture-user'
  assert page.locator('.timeline-search input').nth(1).input_value()=='needle'
  assert not page.locator('.source-filters label').filter(has_text='Detection').locator('input').is_checked()
  assert page.get_by_role('button',name='더 보기 (100개)',exact=True).is_visible()
  assert page.locator('.timeline-summary').get_by_text('7',exact=True).count()==1
  assert page.locator('.timeline-summary').get_by_text('121',exact=True).count()==1
  assert len(waiting)==1 and counts['list']==1
