# Firewall Path Analysis UI 정리

두 요청서의 레이아웃/상태 표시 요구사항을 함께 적용했다. 제품 변경은 화면과 기존 stylesheet에 한정한다. Backend 판정 엔진, Persistent Snapshot, Index, CIDR 최적화, API/Refresh, Progress 로직은 변경하지 않았다. 구현 검증 시에는 커밋/푸시하지 않았으며, 이후 사용자 PR 요청으로 별도 브랜치에 커밋/푸시한다.

## 기존 디자인 재사용

- Card/Row: 기존 `panel`, `path-result-card`, `path-card-toggle`, `path-card-identity`, `path-card-expanded`.
- 상태: 기존 `Badge` / `result-pill` / `success`, `fail`, `exists`.
- 전체 요약 복귀: 기존 `source-filters exception-tabs` 버튼.
- Grid/정보 정렬: 기존 `firewall-detail-grid`, `path-facts`를 재사용하고 레이아웃만 조정.
- 새로운 Theme, Radius, 색상 상수, Gradient, 독립 Button/Select/Badge 스타일 없음. Divider/상태색은 기존 CSS Variable 사용.

## 적용한 구조

- Firewall Detail: **Policy Header → Current Flow → 3-column Match Matrix → Decision Footer**. 정책명/상태와 Rule/Zone/Interface를 묶고 Flow를 한 줄로 표시한다. Source/Destination/Service는 Desktop에서 같은 행에 놓이고 작은 화면에서 세로로 내려간다.
- Group/복수 Object: 실제 일치 Member/Service 우선 표시, 다른 Member는 `다른 Member +N`으로 접는다. 기본 Bullet/전체 Member 덤프를 사용하지 않는다.
- SG Detail: 같은 Header/Flow와 Group별 compact row를 사용한다. 실제 Allow 조건 또는 확정된 Match 없음/차단 이유를 보여준다.
- ANY: 서비스 Dropdown/Bullet/밑줄 버튼 제거. 범위는 기존 Rounded Result Row 안의 일반 텍스트, 상태는 기존 Badge다. 긴 범위는 5개 단위까지 요약하고 Row를 펼치면 전체를 표시한다. 선택 해제/`전체 요약`으로 복귀한다.
- ANY 기본 경로는 Neutral이며 최종 판정은 범위 집계/MIXED Summary다. `-`로 채운 빈 판정 표를 표시하지 않는다.
- 특정 서비스 선택/단일 Port: 구성 경로에 실제 평가 Step을 순서대로 대응하고 NAT/SG 등 실제 Step도 반영한다. Source AWS Outbound, Firewall 수집 오류, Local Endpoint도 실제 위치를 유지한다.
- 실제 `AWS SG Inbound BLOCK`은 해당 노드의 Red X/기존 Badge로 표시하며 Destination은 Backend의 미도달 상태와 회색 점선을 표시한다. UNKNOWN은 Warning이다. 실제 PASS가 아닌 구성 노드의 선을 기본 Green으로 칠하지 않는다.

## 브라우저 캡처

캡처는 운영 API 호출 없이 **합성 Snapshot/AWS Cache를 실제 Backend 판정 엔진에 입력한 결과**로 생성했다. 기본 Theme API도 프로젝트의 `DEFAULT_THEME`로 mock했다. 모션만 테스트 중 비활성화한다.

| 확인 화면 | 파일 (`runtime/validation/compact-path-ui/`) |
|---|---|
| Allow 접힘 | `allow-collapsed.png` |
| Allow 4영역/3열 근거 | `C-allow-detail.png`, `C-allow-detail-panel.png` |
| Drop 근거 | `D-drop-detail.png`, `D-drop-detail-panel.png` |
| AWS SG Allow / Block 근거 | `E-sg-pass-panel.png`, `E-sg-block-panel.png` |
| ANY Summary | `A-any-summary.png` |
| ANY 차단 Row 선택 / SG 차단 경로 | `B-any-selected-block.png` |
| Desktop 공통 경로 + 결과 Row 3개 | `G-any-three-results.png` |
| 390px / 768px Responsive | `F-responsive-390.png`, `F-responsive-768.png` |

실측: Allow Detail **343px**, Drop **287px**, SG Block **167px**, SG Allow **186px**. 기본 서비스 Row는 **56~72px** 범위다. 1440×1080에서 공통 Network Path와 결과 Row 3개가 함께 보임을 검증했다.

이전 첨부 Excel/AWS 데이터의 `101.1.3.50 → 100.1.2.230`은 원본의 `KR OT SCM_RDS` 해석 정보가 부족하여 Cloud UNKNOWN이던 상태다. UI 수정으로 이를 임의 Allow로 바꾸지 않았다. 기대하신 Firewall PASS → SG BLOCK → Destination NOT_REACHED 표시는 동일 조건의 합성 데이터로 검증했다.

## 변경 파일

- `frontend/src/pages/FirewallPathCheckPage.tsx`
- `frontend/src/styles.css`
- `tests/test_firewall_compact_ui_browser.py` (신규)
- `tests/test_firewall_network_policy_evidence.py`
- `tests/test_firewall_path_analysis_browser.py`
- `tests/test_firewall_path_layout_browser.py`
- `tests/test_firewall_dynamic_packet.py`
- 이 문서

## 검증 항목

3열 배치/상세 높이, 기존 Card Radius 재사용, Dropdown/Bullet/Underline 부재, 실제 SG Red/미도달 점선, ANY Neutral, Row 선택 및 요약 복귀, 긴 범위 펼침, SG Allow/Block, UNKNOWN 위치, 모바일 넘침 부재를 브라우저 DOM/계산 스타일/캡처로 확인한다. 기존 테스트의 Dropdown 선택은 Row 클릭으로 갱신했다. 추가 Dependency 없음.

## 최종 결과

- Frontend `typecheck` / `build` 통과.
- UI 집중 회귀 **44 passed**.
- 전체 로컬 테스트 **1309 passed, 3 skipped, 2 failed** (146.36초).
- 실패는 이전 HEAD에서도 재현된 기존 2건:
  - `test_settings_service.py::test_scheduler_runs_every_target_then_index` — `ScheduledIndex.mode` 없음.
  - `test_timeline_export.py::test_search_all_is_not_limited_by_timeline_group_item_cap` — 150건 기대/100건 반환.
- 신규 브라우저 테스트는 화면 높이/3열/상태 색상/Row 상호작용/Responsive/긴 범위/UNKNOWN을 검증하고 캡처를 생성한다. 고정 Port 캡처에는 동일한 요청 Port를 입력하여 입력/결과를 일치시켰다.
- `git diff --check` 통과. 운영 Firewall/AWS/DNS 호출 없음. 검증 후 사용자 PR 요청에 따라 별도 브랜치로 커밋/푸시.
- 최종 입력/Theme/캡처 fixture 정리 후 신규 브라우저 테스트 **9 passed** (27.00초). A/B/C 화면 및 SG/Responsive 캡처 생성 완료.
- 미도달 Badge의 공통 Warning 우선순위까지 보정한 뒤 브라우저/Theme 회귀 **12 passed** (29.80초). 실제 계산된 미도달 Badge 색상이 기존 `--text-muted`인지 확인했다.
