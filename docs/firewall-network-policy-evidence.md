# Firewall Path Analysis: 구성 경로와 서비스 판정 분리

## 변경 사항

- `DynamicPathBuilder`의 같은 Route/Next Hop/Interface/NAT 연결 로직으로 정책과 독립적인 `networkPath`를 계산한다. Firewall/SG 차단으로 실제 평가가 멈춰도 확인된 구성 경로가 줄어들지 않는다. 이후 정책을 허용으로 평가하거나 실행하지 않는다.
- 기존 `analysisPath`는 실제 평가 결과이며 차단 이후 정책을 계속 평가하지 않는다. `policyDecisions`와 구성 경로를 분리했다.
- ANY 응답의 최상위 경로·정책·SG에 특정 포트 결과를 복사해 표시하지 않는다. `serviceVariants`는 같은 결과를 비연속 포트까지 묶고, 서비스별 실제 적용 정책·NAT·SG는 선택 후 표시한다. 기존 `serviceResults` 범위 정보는 유지한다.
- 실제 NAT 조건에 따라 변환/경로가 달라지는 경우 `networkPathVariants`와 서비스 조건에 의한 변경 설명을 표시한다. PBR/SD-WAN 자료가 없는 경로는 만들지 않는다.
- `decisionEvidence`에 현재 Flow, 정책명/Action, Zone, Object/Service의 실제 해석값과 일치 Member, Interface, 검증된 순서를 제공한다. 순서를 검증하지 못하면 first-match를 주장하지 않는다.
- Group은 일치 Member를 최대 3개까지 기본 표시하고 나머지와 전체 구성은 접어서 표시한다. 실제 적용 NAT와 SG의 일치 Allow/미일치 이유도 동일한 카드 안에서 읽을 수 있다.
- 분석은 기존 Snapshot/Memory Index/AWS Cache만 사용한다. 운영 API나 DNS 호출을 추가하지 않았다. Snapshot 저장/갱신 흐름, Export, SSM은 변경하지 않았다.

## 변경 파일

- `backend/services/firewall_packet.py`
- `backend/services/firewall_path_analysis.py`
- `backend/services/firewall_decision_evidence.py` (신규)
- `backend/services/firewall_network_view.py` (신규)
- `frontend/src/pages/FirewallPathCheckPage.tsx`
- `tests/test_firewall_network_policy_evidence.py` (신규)
- `tests/test_firewall_path_decisions.py`
- `tests/test_firewall_path_analysis_browser.py`
- `tests/test_firewall_path_cached_analysis.py`
- `tests/test_firewall_dynamic_packet.py`
- 이 문서

## 첨부 자료 오프라인 재현

입력: 첨부 `Sophos_Firewall_Rules_2026-11-25.xlsx`, `aws.json`.
조회: `101.1.3.50 → 100.1.2.230`. 운영 API/DNS 연결을 금지한 상태에서 기존 Workbook Loader로 Snapshot/Index를 구성했다. 운영 IP/정책명을 제품 코드나 영구 테스트 상수에 추가하지 않았다.

| 요청 | 구성 경로 | 정책 평가 결과 |
|---|---|---|
| TCP/22 | Source → Seoul Firewall → Seoul Static Route (xfrm3) → Cloud Firewall → Cloud Static Route (PortA) → AWS → Destination | Seoul PASS, Cloud UNKNOWN: `KR OT SCM_RDS` Object/Service 해석값 부족. 이후 SG 통과 여부 미평가 |
| TCP/443 | 동일 | Seoul PASS, Cloud UNKNOWN: 동일 해석값 부족. 이후 SG 통과 여부 미평가 |
| TCP/ANY | 동일한 공통 경로 | 서비스별 결과/적용 정책 차이를 그룹별로 제공. 최상위 WARNING이며 임의 대표 정책/포트 경로 없음 |

세 요청의 구성 경로 signature가 동일함을 확인했다. 첨부 자료만으로 Cloud의 실제 Allow/Drop을 확정할 수 없으므로 예시 결과에 맞춰 임의 변경하지 않았다. 정상 Allow/Drop/SG 차이 및 서비스 NAT 분기는 별도의 합성 Configuration 회귀 테스트로 검증했다.

## 검증

- 신규 회귀 테스트: 구성 경로 불변, 차단 이후 정책 미평가, 서비스 DNAT 분기, Object/Service Group 실제 일치 Member, 순서 미확정 시 first-match 금지, NAT Alias/SG 근거, 브라우저 Allow/Drop 상세, ANY 대표 경로 제거, 모바일 Group 펼침, FirewallRule 수집 실패와 Route 분리, 미해석 Object 이름에서 IP 추출 금지.
- 기존 ANY 테스트는 최상위 대표 정책 대신 서비스별 결과를 확인하도록 수정했다. 고정 서비스의 실제 차단·후속 미도달 검증은 유지한다.
- Frontend typecheck/build 통과.
- 신규 회귀 테스트 파일: **13 passed** (브라우저 4건 포함).
- 관련 집중 테스트: **111 passed** (이후 추가한 2건은 신규 파일/최종 전체 실행에서 별도 통과).
- 최종 전체 로컬 테스트: **1300 passed, 3 skipped, 2 failed** (106.11초).
- 기존 HEAD를 별도 임시 디렉터리에 추출하여 실패 2건을 재현했다. 이번 변경으로 발생한 실패가 아니다.
  - `test_settings_service.py::test_scheduler_runs_every_target_then_index`: `ScheduledIndex.mode` 속성 없음.
  - `test_timeline_export.py::test_search_all_is_not_limited_by_timeline_group_item_cap`: 기대 150건, 실제 100건.
- `git diff --check` 통과. 추가 Python/Frontend dependency 없음.
- 구현 검증 후 사용자 PR 요청에 따라 별도 브랜치로 커밋/푸시 진행.
