# Firewall Path Analysis: SG 적용 대상 / 주소 OR 판정 / Destination CIDR

## 변경 파일

- `backend/services/firewall_packet.py`
- `backend/services/firewall_configuration.py`
- `backend/services/firewall_path_check.py`
- `backend/services/firewall_path_decisions.py`
- `backend/services/firewall_path_analysis.py`
- `frontend/src/pages/FirewallPathCheckPage.tsx`
- `tests/test_firewall_sg_or_cidr.py` (신규)
- `tests/test_firewall_network_policy_evidence.py`
- 이 문서

## AWS SG

Destination은 DNAT 적용 후 실제 주소로 기존 Topology ENI Index에서 다시 Resolve한다. ENI의 Attached Group ID가 있으면 기존 `AwsSecurityGroupPathService._step()`으로 현재 Source/변환된 Source, Protocol/Port, Source CIDR 또는 Source SG 조건을 평가한다. 일치 Allow는 PASS, 정보가 완전하고 일치 Allow가 없으면 BLOCK이다. BLOCK 뒤 Destination 미도달은 유지한다.

명시적인 `Groups=[]`는 EC2 ENI/Managed ENI 모두 SG 비대상이다. 실제 `aws_sg` Step을 생성하지 않는다. 식별하지 못한 AWS 소유권/ENI는 SG를 만들어 추측하지 않고 `AWS Resource Resolve`라는 topology UNKNOWN으로 구분한다. Attached SG 데이터 자체가 누락/불완전한 경우는 명시적인 빈 목록과 다르므로 검증 오류 UNKNOWN을 유지한다.

상단 UI는 실제 `aws_sg` 결과가 있을 때만 SG 명칭/상태를 사용한다. 구성상의 AWS 연결만 존재하면 `AWS Network`로 표시한다. 따라서 SG 평가가 없는데 `AWS SG Inbound / 구성 경로`가 나타나는 현상을 제거했다. 기존 Card/Progress/UI 구조와 CSS는 유지했다.

**첨부 AWS/Workbook 실제 결과**: `203.236.80.30 → 10.30.1.212:50000`은 DNAT로 `100.1.2.28`에 연결된다. 이 주소는 `eni-06bf08edd0ee8bbe8`, 설명 `ELB net/locknlock-PO-MS-NLB/6091b91bc566f9c5`의 Managed ENI이며 Cache의 Group 목록은 명시적으로 비어 있다(`groupsValid=true`, `groupIds=[]`). 따라서 이번 자료에서는 **SG 비대상 / SG Step 없음**, Cloud Firewall/Route가 허용되어 최종 Configuration PASS다. SG를 임의 연결하지 않았다.

Attached SG가 있는 EC2/Managed ENI에 대해서는 Allow/BLOCK 양쪽을 별도의 합성 Cache 테스트로 검증했다.

## Literal IP / FQDN OR

준비된 주소 Predicate의 확정 `full` 일치는 가장 먼저 반환하며 `resolverFailed=false`로 확정한다. Literal Host/Network, Group Member, Interface/Alias가 여기에 포함된다. 같은 OR 조건의 다른 미해결 FQDN/Member로 결과를 다시 UNKNOWN으로 바꾸지 않는다. Source/Destination 모두 같은 함수를 사용한다.

다른 Member가 일치하지 않았고 FQDN이 아직 미해결인 경우에는 UNKNOWN이 필요하다. 기존에는 일부 IP prefix가 존재하면 미해결 FQDN 추적이 약해질 수 있었다. Index 생성 때 Cache의 DNS 주소를 준비하고, Side별 미해결 FQDN 목록을 별도로 유지한다. DNS가 준비됐으나 IP가 불일치하는 경우에는 일반 no-match이며, 입력 FQDN 자체의 주소가 없어서 경로를 만들 수 없는 경우에는 UNKNOWN이다. 검색 중 DNS/API 호출을 추가하지 않았다.

또한 기존 오류 메시지는 `_Object Resolution Errors`를 Source/Destination 구분 없이 모아 반환했다. Source 조건이 불명확하지만 Destination은 확정 일치한 경우에도 Destination FQDN 경고가 원인처럼 출력될 수 있었다. 실제 미확정 Side의 메시지만 사용하도록 수정했고 이를 회귀 테스트로 재현했다.

**첨부 실제 Public IP Resolve**: `3.38.46.51 → eni-0ddebd5da4a537a90 → 10.30.1.201 → Cloud PortB → WAN`이 기존 AWS/Sophos Join으로 확인된다. Parent Interface는 PortB다. 하드코딩한 관계가 아니다.

**실제 정책 한계도 분리**: 첨부 Workbook으로 `101.1.3.50 → 3.38.46.51:4430`을 분석하면 여전히 Seoul UNKNOWN이다. 원인은 별도 상위 Rule `250827_위험국가 차단`, `noname-18`의 Destination 조건 미수집이며, 둘 다 `sourceMatch=full`, `destinationMatch=none`, `source_resolver_failed=false`, `destination_resolver_failed=true`다. 이것은 같은 Rule의 확정 Member를 미해결 Member가 덮는 경우와 다르다. 하위 Allow가 일치하더라도 상위 Rule을 배제할 원본이 없으므로 임의 PASS로 만들지 않았다. Resolver의 Cloud 매핑이 확인됐다는 사실을 실제 Flow가 Cloud까지 통과했다는 의미로 사용하지 않는다.

공개 주소 이후 DNAT/Transit 정책 우선, 명시적 Local Service/Device Access 확인 순서는 유지했다. 합성 Public ENI와 명시적 Local Service를 이용해 연속 Resolve/Local 분류 경로를 검증했으며, 단순 Interface 소유만으로 관리 서비스라고 추정하지 않는다.

## Destination Only CIDR

기존 Source/Destination 후보 검색은 Prefix Index를 사용하고 있었지만, 이후 Object/ANY 후보마다 CIDR을 다시 분할하고 서비스/경로를 재계산하는 중복이 남아 있었다. 동일 Publication도 여러 Source Object에서 반복 검토됐으며, 경로 Cache는 고정 크기에 도달하면 새 주소 쌍을 더 이상 저장하지 않았다.

수정 흐름:

1. Destination Prefix 후보 + `hostObjects` + `objectParents`(전이 Parent) + `objects` Rule Reverse Index를 실제 조회한다.
2. NAT Original/Translated Destination Prefix와 ANY 후보를 합치고 Rule ID를 Set으로 dedup한 뒤 활성/서비스 조건을 검증한다.
3. Destination의 주소 동치 구간을 한 번 만들고, 반대편 Object 영역도 한 번 분류한다. Object 영역과 동치 구간의 교차는 Prefix Index로 찾는다.
4. 입력 Side에 필요한 조건만 동치 Key에 포함한다. Destination 분류에 무관한 Source Member 차이로 주소를 쪼개지 않는다. SG peer 경계 역시 실제 방향을 구분한다.
5. 각 Source/Destination 쌍은 결과를 공유하는 request-local memo로 Path 계산 전에 dedup한다. Publication도 Original Source Prefix 조건을 먼저 확인한다.
6. 기존 실제 서비스 경계 Interval/동일 Decision Key 재사용을 유지한다. 공통 Network Path는 NAT 서비스 조건 Key로 재사용하며, bounded Cache가 찬 뒤에도 새 주소 쌍을 저장하도록 오래된 항목을 교체한다.
7. CIDR 하위 범위는 기존 `networkResults`로 제공한다. Source Only의 기존 CIDR 분할 경로는 유지했다.

IP/Port 열거 없음. Work Limit 기본 **1,000,000**, timeout 기본 **60초**를 늘리지 않았다. 정상 검색은 Snapshot/Memory Index/Cache만 사용한다.

## 첨부 데이터 실측

입력 자료: `Sophos_Firewall_Rules_2026-11-25.xlsx` 및 제공된 `aws.json`. 운영 12월 1일 Snapshot과 동일한 데이터라고 가정하지 않았다. Firewall/AWS/DNS 호출을 막은 로컬 실행이다.

| Destination Only / TCP ANY | 시간(초) | 실제 정책 Path 계산 | 주소 동치 구간 |
|---|---:|---:|---:|
| `101.1.1.50` | 2.439 | 1,754 | 1 |
| `101.1.1.0/24` | 31.513 | 32,647 | 14 |
| `101.1.1.0/23` | 30.363 | 32,647 | 14 |
| 같은 `/23` 반복 | 6.285 | 0 | 전체 Query Cache |

최종 계측 재실행에서는 `/23` **34.665초**, 반복 **7.308초**였다. 머신 부하/Cache warm-up에 따라 시간이 달라진다. Source Only 같은 `/23` 비교 실행도 **32.994초**, Work **263,885**로 완료했다.

최종 `/23` 상세:

| Metric | 값 |
|---|---:|
| cidr_object_candidates | 152 |
| group_candidates | 0 (첨부 Export는 그룹 구성 원본 대신 Flattened Resolved 값을 포함) |
| rule_candidates_before_dedup | 545 |
| rule_candidates_after_dedup | 178 |
| nat_candidates | 20 |
| service_intervals (서로 다른 Interval) | 557 |
| service_interval_contexts (주소/정책 Context별 Interval 합계) | 61,894 |
| path_calculation_count (실제 정책 Path) | 32,647 |
| path_cache_hit_count (주소 쌍/Path memo) | 5,562 |
| network_path_calculation_count | 17,948 |
| network_path_cache_hit_count | 92,285 |
| service_path_reused | 29,247 |
| processed / remaining | 53 / 0 |
| work_units | 450,605 |

반복 검색은 `cache_hit=true`, `path_calculation_count=0`, `path_cache_hit_count=1`, Work 2다. 완료 상태는 서비스/정책별 차이에 따른 WARNING이며 Timeout/Work Limit 오류가 아니다.

원본 HEAD를 별도 디렉터리에 추출해 같은 첨부 자료로 비교했다. 이 구버전 첨부에서는 원본도 기본 한도 안에 완료됐다(**32.220초 / Work 655,305**). 따라서 운영 이미지의 정확한 Work Limit 실패를 이 구버전 자료로 동일 재현했다고 주장하지 않는다. 최종 작업 횟수는 약 **31% 감소**했다. 원본 cProfile 실행은 계측 overhead로 60초 Timeout에 도달했고, 반복 CIDR 분할·서비스 분석·Network Path 계산이 누적되는 위치를 확인하는 용도로 사용했다.

## 진단 및 테스트

Timeout/Work Limit으로 분석이 중단되면 로그에 위 후보/interval/path/cache/processed/remaining 수치와 `elapsed_ms`, 예외 타입을 기록한다. 원문 API 응답/credential은 기록하지 않는다. 성공 응답의 기존 `metrics`에도 수치를 제공한다.

신규 회귀는 SG 적용/비대상/불완전/미식별 상태, EC2 및 Managed ENI, DNAT 후 최종 IP, Source/Destination OR, Group/Alias 확정 일치, DNS 필수 UNKNOWN 및 finite DNS no-match, 오류 Side 분리, Public ENI→Interface→명시적 Local Service, CIDR host/24/23 비교, 반복 Cache, raw table scan/IP 전개 금지, 제한 실패 로그를 검증한다.

### 검증 결과

- 신규 회귀 파일: **20 passed** (최종 실행 4.54초).
- Firewall 관련 회귀: **488 passed, 3 skipped** (이후 추가한 SG 미식별/Managed 분기까지 최종 전체 실행에 포함).
- 최종 전체 로컬 테스트: **1329 passed, 3 skipped, 2 failed** (143.97초).
- 기존 실패 2건 유지: `test_settings_service.py::test_scheduler_runs_every_target_then_index` (`ScheduledIndex.mode` 없음), `test_timeline_export.py::test_search_all_is_not_limited_by_timeline_group_item_cap` (150건 기대/100건 반환).
- Frontend typecheck/build, Python compile, `git diff --check` 통과.
- 추가 Dependency 없음. 운영 Firewall/AWS/DNS 호출 없음. 구현 검증 시에는 커밋/푸시하지 않았으며, 이후 사용자 PR 요청에 따라 별도 브랜치로 커밋/푸시.
