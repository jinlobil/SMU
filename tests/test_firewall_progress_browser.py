from test_firewall_path_layout_browser import path_browser
from test_firewall_dynamic_packet import service,topology
from test_firewall_configuration_bootstrap import native,finished


def test_page_reentry_reads_successful_snapshot_time_without_analysis_or_refresh(native):
    from playwright.sync_api import expect
    from datetime import datetime,timezone,timedelta
    current,client,api_calls,_=native
    client.post('/api/firewall/configuration/refresh');state=finished(client)
    expected=datetime.fromisoformat(state['configuration']['refreshedAt']).astimezone(timezone(timedelta(hours=9)))
    date_label=f'{expected.year}. {expected.month}. {expected.day}.'
    result=current.check('10.0.0.10','203.0.113.10','TCP',443)
    calls=[];collected=len(api_calls)
    with path_browser(result) as page:
        def status(route):
            calls.append(1)
            route.fulfill(json=client.get('/api/firewall/configuration/status').json())
        page.route('**/api/firewall/configuration/status',status)
        def no_refresh(route):raise AssertionError('navigation refreshed Configuration')
        page.route('**/api/firewall/configuration/refresh',no_refresh)
        page.route('**/api/jobs/firewall-path-analysis',no_refresh)
        base=page.url.split('/response/')[0]
        for other in ('/dashboard','/detections/xdr'):
            page.goto(base+other)
            page.goto(base+'/response/firewall-path-check')
            expect(page.locator('.path-config-status')).to_contain_text(date_label)
            expect(page.locator('.path-config-status')).not_to_contain_text('저장된 Snapshot 없음')
            assert page.locator('.path-summary, .path-policy-summary').count()==0
        assert len(calls)==2 and len(api_calls)==collected


def test_ui_polls_actual_stage_counts_and_backend_failure(tmp_path):
    from playwright.sync_api import expect
    current=service(tmp_path,topology());result=current.check('10.41.0.25','10.42.0.25','TCP',443)
    with path_browser(result) as page:
        polls=[];state={'current':1,'failed':False}
        def start(route):route.fulfill(status=202,json={'data':{'id':'observed-job','status':'queued'}})
        def status(route):
            polls.append(1)
            failed=state['failed']
            progress={'status':'failed' if failed else 'running','operation':'path_analysis','stage':'FAILED' if failed else 'POLICY_VALIDATION','message':'작업 제한 시간 초과' if failed else '관련 정책 검증','current':state['current'],'total':5,'updated_at':'2024-02-10T00:00:00+00:00'}
            route.fulfill(json={'data':{'status':'failed' if failed else 'running','progress':progress,'error':{'message':'작업 제한 시간 초과'} if failed else None}})
        page.route('**/api/jobs/firewall-path-analysis',start);page.route('**/api/jobs/observed-job',status)
        page.get_by_role('button',name='분석',exact=True).click()
        panel=page.get_by_role('status',name='작업 진행상태')
        expect(panel).to_contain_text('관련 정책 검증');expect(panel).to_contain_text('1 / 5')
        state['current']=3
        expect(panel).to_contain_text('3 / 5')
        assert panel.get_by_role('progressbar').get_attribute('value')=='3'
        state['failed']=True
        expect(panel).to_contain_text('작업 제한 시간 초과')
        expect(page.get_by_role('button',name='분석',exact=True)).to_be_enabled()
        assert len(polls)>=3


def test_job_graph_is_restored_without_changing_path_or_service_selection(tmp_path):
    from playwright.sync_api import expect
    from backend.services.firewall_path_payload import pack_path_result
    current=service(tmp_path,topology());result=current.check('10.41.0.25','10.42.0.25','TCP',443)
    with path_browser(result) as page:
        page.route('**/api/jobs/firewall-path-analysis',lambda route:route.fulfill(status=202,json={'data':{'id':'graph-job','status':'queued'}}))
        page.route('**/api/jobs/graph-job',lambda route:route.fulfill(json={'data':{'status':'completed','result':pack_path_result(result),'progress':{'status':'completed','operation':'path_analysis','stage':'COMPLETED','message':'분석 완료','current':1,'total':1,'updated_at':'2024-02-10T00:00:00+00:00'}}}))
        page.get_by_role('button',name='분석',exact=True).click()
        expect(page.get_by_role('button',name='분석',exact=True)).to_be_enabled()
        expect(page.locator('.path-summary')).to_contain_text(result['summary'].get('causeSummary',result['summary']['primaryReason']))
        assert page.locator('.path-vertical-step').count()==len(result['analysisPath'])+2


def test_new_analysis_advances_snapshot_time_and_older_result_cannot_regress_it(tmp_path):
    import copy
    from playwright.sync_api import expect
    current=service(tmp_path,topology());result=current.check('10.41.0.25','10.42.0.25','TCP',443)
    result['configuration']['refreshedAt']='2024-02-10T01:00:00+00:00'
    with path_browser(result) as page:
        expected=copy.deepcopy(result);expected['configuration']['refreshedAt']='2024-02-11T01:00:00+00:00'
        page.route('**/api/jobs/firewall-path-analysis',lambda route:route.fulfill(status=202,json={'data':{'id':'date-job','status':'queued'}}))
        page.route('**/api/jobs/date-job',lambda route:route.fulfill(json={'data':{'status':'completed','result':expected}}))
        page.get_by_role('button',name='분석',exact=True).click()
        expect(page.locator('.path-config-status')).to_contain_text('2024. 2. 11.')
        expected['configuration']['refreshedAt']='2024-02-10T01:00:00+00:00'
        page.get_by_role('button',name='분석',exact=True).click()
        expect(page.get_by_role('button',name='분석',exact=True)).to_be_enabled()
        expect(page.locator('.path-config-status')).to_contain_text('2024. 2. 11.')
