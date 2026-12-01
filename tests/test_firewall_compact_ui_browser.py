"""Real browser checks of layout, interactions and computed status colors; synthetic data only."""
from pathlib import Path

import pytest

from test_firewall_path_layout_browser import path_browser
from test_firewall_network_policy_evidence import configured, port_rule
from test_firewall_dynamic_packet import topology, service, aws_data, policy

ARTIFACTS = Path(__file__).resolve().parents[1] / 'runtime/validation/compact-path-ui'


def capture(page, name):
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    page.mouse.move(page.viewport_size['width']-5, 300)
    page.keyboard.press('Escape')
    page.screenshot(path=str(ARTIFACTS / name), full_page=True)
    panels=page.locator('.path-detail:visible')
    if panels.count()==1:panels.screenshot(path=str(ARTIFACTS / name.replace('.png','-panel.png')))


def detail(page, heading):
    card=page.locator('.path-vertical-step article').filter(has=page.get_by_role('heading',name=heading,exact=True))
    card.get_by_text('판정 근거 보기',exact=True).click()
    return card.locator('.path-detail')


def test_any_rows_neutral_summary_and_selected_sg_block(tmp_path):
    result=configured(tmp_path).check('10.41.0.25','10.42.0.25','TCP',None)
    with path_browser(result) as page:
        path=page.get_by_role('region',name='구성 기준 Network Path')
        rows=page.get_by_role('region',name='서비스별 정책 판정')
        assert rows.locator('select,ul,li').count()==0
        assert path.locator('li:not([data-status="NEUTRAL"])').count()==0
        assert page.get_by_label('최종 판단',exact=True).locator('dl').count()==0
        for row in rows.locator('.path-card-toggle').all():
            assert 56 <= row.bounding_box()['height'] <= 72
            assert row.evaluate('el=>getComputedStyle(el).borderBottomWidth')=='0px'
        assert rows.locator('.panel').first.evaluate('el=>getComputedStyle(el).borderRadius')==page.locator('.panel').first.evaluate('el=>getComputedStyle(el).borderRadius')
        capture(page,'A-any-summary.png')
        index=next(i for i,item in enumerate(result['serviceVariants']) if any(r['fromPort']<=22<=r['toPort'] for r in item['ranges']))
        rows.locator('.path-card-toggle').nth(index).click()
        sg=path.locator('li').filter(has=page.get_by_text('AWS SG Inbound',exact=True))
        destination=path.locator('li').filter(has=page.get_by_text('Destination',exact=True))
        assert sg.get_attribute('data-status')=='BLOCK'
        assert destination.get_attribute('data-status')=='NOT_REACHED'
        assert sg.evaluate("""el => {const probe=document.createElement('span');probe.style.color='var(--status-fail)';el.append(probe);const expected=getComputedStyle(probe).color;probe.remove();return getComputedStyle(el).color===expected;}""")
        assert destination.evaluate('el=>getComputedStyle(el).borderTopStyle')=='dashed'
        assert destination.locator('.result-pill').evaluate("""el => {const probe=document.createElement('span');probe.style.color='var(--text-muted)';el.append(probe);const expected=getComputedStyle(probe).color;probe.remove();return getComputedStyle(el).color===expected;}""")
        capture(page,'B-any-selected-block.png')
        page.get_by_role('button',name='전체 요약',exact=True).click()
        assert path.locator('li:not([data-status="NEUTRAL"])').count()==0
        assert page.locator('.path-vertical').count()==0


@pytest.mark.parametrize('port,status,name',[(22,'PASS','C-allow-detail.png'),(443,'BLOCK','D-drop-detail.png')])
def test_firewall_four_regions_and_compact_three_columns(tmp_path,port,status,name):
    result=configured(tmp_path).check('10.41.0.25','10.42.0.25','TCP',port)
    with path_browser(result) as page:
        capture(page,'allow-collapsed.png' if port==22 else 'drop-collapsed.png')
        panel=detail(page,'Hub Firewall')
        assert panel.locator(':scope > header').count()==1
        assert panel.locator(':scope > .path-detail-flow').count()==1
        assert panel.locator('.path-match-matrix > section').count()==3
        assert panel.locator(':scope > footer').count()==1
        assert panel.locator('dl,ul,li,table,pre').count()==0
        assert panel.locator('.result-pill').get_attribute('data-status')==status
        boxes=[node.bounding_box() for node in panel.locator('.path-match-matrix > section').all()]
        assert max(box['y'] for box in boxes)-min(box['y'] for box in boxes)<2
        assert panel.bounding_box()['height']<=400
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        capture(page,name)


def test_sg_allow_and_block_use_compact_group_rows(tmp_path):
    for port,status in [(22,'BLOCK'),(3389,'PASS')]:
        current=configured(tmp_path)
        if port==3389:
            # Rebuild fixture policy index rather than mutating a live snapshot.
            snapshots=topology();snapshots['Hub']['rules']=[port_rule('desktop allow',3389)]
            data=aws_data();eni=data['network_interfaces'][0]
            eni['PrivateIpAddress']='10.42.0.25';eni['PrivateIpAddresses']=[{'PrivateIpAddress':'10.42.0.25'}]
            data['security_group_rules']=[{'GroupId':'sg-fixture','IsEgress':False,'IpProtocol':'6','FromPort':3389,'ToPort':3389,'CidrIpv4':'10.41.0.0/24'}]
            current=service(tmp_path,snapshots,data)
        result=current.check('10.41.0.25','10.42.0.25','TCP',port)
        with path_browser(result) as page:
            panel=detail(page,'AWS SG Inbound')
            assert panel.locator('.path-sg-rows > div').count()==1
            assert panel.locator('dl,ul,table,pre').count()==0
            assert panel.locator('.result-pill').get_attribute('data-status')==status
            assert panel.bounding_box()['height']<300
            capture(page,f'E-sg-{status.lower()}.png')


@pytest.mark.parametrize('width',[390,768])
def test_mobile_matrix_stacks_without_overflow(tmp_path,width):
    result=configured(tmp_path).check('10.41.0.25','10.42.0.25','TCP',22)
    with path_browser(result,width) as page:
        panel=detail(page,'Hub Firewall')
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        boxes=[node.bounding_box() for node in panel.locator('.path-match-matrix > section').all()]
        assert boxes[0]['y']<boxes[1]['y']<boxes[2]['y']
        capture(page,f'F-responsive-{width}.png')


def test_unknown_policy_colors_stop_at_own_firewall(tmp_path):
    snapshots=topology();snapshots['Hub']['configurationErrors']={'FirewallRule':'fixture unavailable'}
    result=service(tmp_path,snapshots).check('10.41.0.25','10.42.0.25','TCP',22)
    with path_browser(result) as page:
        path=page.get_by_role('region',name='구성 기준 Network Path')
        unknown=path.locator('li[data-status="UNKNOWN"]').filter(has=page.get_by_text('Hub Configuration',exact=True))
        assert unknown.count()==1
        assert path.locator('li').last.get_attribute('data-status')==result['progress']['nodes'][-1]['status']
        assert path.locator('li[data-status="NOT_REACHED"]').count()>0


def test_long_service_ranges_are_text_with_expandable_full_scope(tmp_path):
    result=configured(tmp_path).check('10.41.0.25','10.42.0.25','TCP',None)
    label='TCP / 21–22, 25, 443, 1433–1434, 1443, 1521, 3306, 3389'
    result['serviceVariants'][0]['label']=label
    with path_browser(result) as page:
        rows=page.get_by_role('region',name='서비스별 정책 판정')
        row=rows.locator('.path-card-toggle').first
        assert '외 3개' in row.locator('h3').inner_text()
        assert rows.get_by_text('서비스 범위: '+label,exact=True).count()==0
        row.click()
        assert rows.get_by_text('서비스 범위: '+label,exact=True).is_visible()
        assert rows.locator('select,ul').count()==0


def test_three_service_rows_fit_with_neutral_path_on_desktop(tmp_path):
    snapshots=topology()
    drop=policy('other services drop','Drop',order=3);drop.update({'Source Zone':'VPN','Destination Zone':'LAN'})
    snapshots['Hub']['rules']=[port_rule('SSH allow',22),port_rule('desktop allow',3389,order=2),drop]
    data=aws_data();eni=data['network_interfaces'][0]
    eni['PrivateIpAddress']='10.42.0.25';eni['PrivateIpAddresses']=[{'PrivateIpAddress':'10.42.0.25'}]
    data['security_group_rules']=[{'GroupId':'sg-fixture','IsEgress':False,'IpProtocol':'6','FromPort':3389,'ToPort':3389,'CidrIpv4':'10.41.0.0/24'}]
    result=service(tmp_path,snapshots,data).check('10.41.0.25','10.42.0.25','TCP',None)
    with path_browser(result) as page:
        page.set_viewport_size({'width':1440,'height':1080})
        rows=page.locator('.path-service-results .path-card-toggle')
        assert rows.count()==3
        assert rows.last.bounding_box()['y']+rows.last.bounding_box()['height']<=1080
        assert page.locator('.path-progress li[data-status="PASS"]').count()==0
        assert page.get_by_label('최종 판단',exact=True).get_by_text('서비스별 결과 · MIXED',exact=True).is_visible()
        capture(page,'G-any-three-results.png')
        index=next(i for i,item in enumerate(result['serviceVariants']) if item['status']=='PASS')
        rows.nth(index).click()
        assert page.locator('.path-progress li:not([data-status="PASS"])').count()==0
        rows.nth(index).click()
        assert page.locator('.path-progress li:not([data-status="NEUTRAL"])').count()==0
