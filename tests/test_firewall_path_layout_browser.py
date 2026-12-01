"""Optional Chromium layout regression: build frontend, install playwright, then run."""
from contextlib import contextmanager
import functools
import http.server
import shutil
import threading
from pathlib import Path

import pytest

from test_aws_security_group_path import payload, path_service, save


@contextmanager
def path_browser(result, width=1440):
    playwright = pytest.importorskip("playwright.sync_api")
    chromium = shutil.which("chromium")
    dist = Path(__file__).resolve().parents[1] / "frontend/dist"
    if not chromium or not (dist / "index.html").exists():
        pytest.skip("Requires Chromium and npm run build")
    class SpaHandler(http.server.SimpleHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/response/firewall-path-check":
                self.path = "/index.html"
            super().do_GET()
    handler = functools.partial(SpaHandler, directory=str(dist))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(executable_path=chromium, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": width, "height": 600})
            page.set_default_timeout(10000)
            def api(route):
                url=route.request.url
                if url.endswith('/jobs/firewall-path-analysis'):data={'id':'fixture-path-job','status':'queued'}
                elif url.endswith('/jobs/fixture-path-job'):data={'id':'fixture-path-job','status':'completed','result':result,'progress':{'status':'completed','operation':'path_analysis','stage':'COMPLETED','message':'분석 완료','current':1,'total':1,'updated_at':'2024-01-01T00:00:00+00:00'}}
                elif url.endswith('/config/theme'):
                    from backend.services.settings import DEFAULT_THEME
                    data=DEFAULT_THEME
                elif url.endswith('/configuration/status'):
                    configuration=dict(result.get('configuration',{}))
                    if configuration.get('refreshedAt') and 'T' not in str(configuration['refreshedAt']):configuration['refreshedAt']='2024-01-01T00:00:00+00:00'
                    data={'running':False,'configuration':configuration}
                else:data={}
                route.fulfill(json={'data':data})
            page.route("**/api/**",api)
            page.goto(f"http://127.0.0.1:{server.server_port}/response/firewall-path-check")
            page.add_style_tag(content="*, *::before, *::after { animation: none !important; transition: none !important; } .panel, .panel:hover, button, button:hover { transform: none !important; }")
            source = result.get('summary', {}).get('source') or '192.0.2.10'
            destination = result.get('summary', {}).get('destination', '198.51.100.10')
            page.get_by_label('Source IP / CIDR / FQDN', exact=True).fill(source)
            page.get_by_label('Destination IP / CIDR / FQDN', exact=True).fill(destination)
            request_protocol=result.get('protocol','TCP')
            if request_protocol in {'TCP','UDP','ICMP','ICMPV6','IP','ANY'}:
                page.locator('.path-check-form select').first.select_option(request_protocol)
                if request_protocol in {'TCP','UDP','IP'}:
                    value=result.get('protocolNumber' if request_protocol=='IP' else 'port')
                    page.get_by_label('Protocol Number (Optional)' if request_protocol=='IP' else 'Destination Port (Optional)',exact=True).fill(str(value) if value is not None and str(value).isdigit() else '')
            page.get_by_role("button", name="분석", exact=True).dispatch_event("click")
            page.locator(".path-summary, .path-policy-summary").first.wait_for()
            try:
                yield page
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("width,extra_steps", [(1440, 0), (1024, 6), (390, 6)])
def test_path_cards_use_page_scroll_without_clipping(tmp_path, monkeypatch, width, extra_steps):
    save(tmp_path, payload())
    result = path_service(tmp_path, monkeypatch).check("10.10.0.10", "100.1.2.10", "TCP", 443)
    result["steps"] = [result["steps"][0]] * extra_steps + result["steps"]
    result["analysisPath"] = [result["analysisPath"][0]] * extra_steps + result["analysisPath"]
    with path_browser(result, width) as page:
        geometry = page.locator(".path-diagram").evaluate("""el => {
            const bounds = el.getBoundingClientRect();
            return {overflow: getComputedStyle(el).overflowY,
                scrollHeight: el.scrollHeight, clientHeight: el.clientHeight,
                cardsVisible: [...el.querySelectorAll('article')].every(card => {
                    const r = card.getBoundingClientRect();
                    return r.left >= bounds.left - 1 && r.right <= bounds.right + 1 &&
                        r.top >= bounds.top - 1 && r.bottom <= bounds.bottom + 1 &&
                        card.scrollWidth <= card.clientWidth + 1 && card.scrollHeight <= card.clientHeight + 1;
                })};
        }""")
        assert geometry["overflow"] == "visible"
        assert geometry["scrollHeight"] <= geometry["clientHeight"] + 1
        assert geometry["cardsVisible"]
        assert page.locator(".path-diagram article").count() == extra_steps + len(result["analysisPath"]) - extra_steps + 2
        page.mouse.move(width // 2, 400)
        page.mouse.wheel(0, 500)
        page.wait_for_function("window.scrollY > 0")
        assert page.locator(".path-diagram").evaluate("el => el.scrollTop") == 0


def test_sg_pass_shows_exact_only_fail_hides_mismatches_firewall_drop_remains(tmp_path, monkeypatch):
    from backend.services.aws_security_group_path import firewall_step
    from backend.services.firewall_path_check import match_rules
    import ipaddress
    save(tmp_path, payload())
    result = path_service(tmp_path, monkeypatch).check("10.10.0.10", "100.1.2.10", "TCP", 443)
    outbound, inbound = result["steps"]
    candidate = {**outbound["matches"][0], "ruleId": "hidden-candidate", "description": "hidden SG candidate", "match": "CANDIDATE"}
    outbound["matches"].append(candidate)
    inbound.update(state="FAIL", matches=[], evaluations=[{**candidate, "match": "NO_MATCH"}], reason="일치하는 Allow Rule 없음")
    rule = {"Rule Name": "visible-fw-drop", "Status": "Enable", "Action": "Drop", "Source Object": "Any", "Destination Object": "Any", "Service": "Any"}
    firewall = {"firewall": "Seoul", "available": True, "policy": match_rules([rule], ipaddress.ip_network("10.10.0.10"), ipaddress.ip_network("100.1.2.10"), "TCP", 443), "routing": {"destination": None, "return": None}}
    result["firewalls"] = [firewall]
    result["steps"] = [outbound, firewall_step(firewall), inbound]
    result.pop("analysisPath", None)  # Exercise retained legacy-response rendering.
    result.pop("summary", None)
    result.pop("progress", None)
    with path_browser(result) as page:
        assert page.locator("table, pre").count() == 0
        assert page.get_by_text("hidden SG candidate", exact=True).count() == 0
        assert page.get_by_text("일치하는 Allow Rule 없음", exact=True).count() == 0  # Downstream SG is NOT_REACHED, not a second failure.
        assert page.get_by_text("visible-fw-drop", exact=True).count() == 1
        assert page.locator(".path-progress li[data-status=BLOCK]").count() == 1
        assert page.locator(".path-progress li[data-status=NOT_REACHED]").count() >= 1


def test_fqdn_sg_confirmation_shows_only_port_candidates(tmp_path, monkeypatch):
    import backend.services.firewall_path_check as module
    data = payload()
    data["security_group_rules"].append({"GroupId": "sg-b", "SecurityGroupRuleId": "unrelated-port", "IsEgress": False, "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "CidrIpv4": "0.0.0.0/0", "Description": "hidden port 80"})
    save(tmp_path, data)
    monkeypatch.setattr(module, "resolve_fqdn", lambda _: ["100.1.2.10"])
    result = path_service(tmp_path, monkeypatch).check("10.10.0.10", "api.example.com", "TCP", 443)
    with path_browser(result) as page:
        assert page.locator(".path-progress").count() == 1
        assert page.get_by_text("hidden port 80", exact=True).count() == 0
        assert page.get_by_text("Inbound HTTPS", exact=False).count() == 1
        assert page.locator("table, pre").count() == 0
        assert page.get_by_text("PASS · 정책 허용", exact=True).count() == 0
