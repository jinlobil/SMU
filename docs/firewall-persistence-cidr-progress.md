# Firewall Snapshot Persistence / CIDR 검색 / 실제 작업 진행상태

2026-11-27 작업 보고. 운영 Firewall/AWS/DNS 호출 없이 첨부 Workbook/AWS JSON, mock, 로컬 API/브라우저로 검증했다. 커밋·푸시하지 않았다. 이전 보고의 장비별 파일 교체 후 rollback 방식은 아래 세대 포인터 방식으로 대체한다.

핵심 변경은 마지막 정상 Snapshot의 영속성, 페이지 재진입 시 저장 시각 복원, CIDR/서비스 조합의 중복 계산 제거, Backend Job 진행상태 및 대용량 결과 전송 개선이다. 제공 데이터의 광범위한 CIDR/ANY 첫 조회는 여전히 단일 PATH보다 오래 걸린다. 이를 즉시 응답이라고 표현하지 않으며, 실제 단계/완료 건수/마지막 갱신 시각과 명시적 Timeout을 제공한다.

## 1–8. 저장 / 시작 / 날짜 기준

### 실제 경로와 파일

```text
cache/firewall_config/
  current.json                         # 활성 snapshot_id 하나를 가리키는 원자적 포인터
  generations/<snapshot_id>/
    cloud.json
    seoul.json
    icheon.json
    anseong.json
    aws_network.json
    topology.json                      # Firewall snapshot_ids + 같은 세대 AWS Network
    metadata.json                      # 마지막 성공 시각, 장비별 성공, 세대 ID
    index.json                         # Index 버전/세대 descriptor
  tmp/<snapshot_id>/                    # 검증 전 임시 세대, 실패 시 정리
  status.json                          # 최신 시도/실패 및 진행상태
```

기존 프로젝트의 `cache/firewall_config` convention을 재사용했다. 새 Inventory DB는 없다. 장비 JSON에는 기존 정규화 Rule/NAT/Route/Interface/Alias/Zone/Gateway 및 Object/Group/Service/FQDN 정보가 그대로 저장된다. AWS Network는 기존 수집 범위의 Instances/ENIs/Private/Public IP/SG/SG Rules/Subnet/VPC를 보관하며 `cache/aws.json`을 덮어쓰지 않는다.

`metadata.json`의 실제 필드는 `snapshot_id`, `last_successful_refresh`(timezone-aware ISO UTC), `status=success`, `firewalls={장비명:success}`, `snapshot_ids`이다. UI는 이 성공 시각을 Asia/Seoul로 변환해 표시한다. 실패 시각을 기준 시각으로 사용하지 않는다.

### Atomic 저장

Firewall 수집 → Parsing/Normalize → Snapshot Validation → tmp 세대 JSON 저장 → 각 Index 생성/ID 검증 → 필요한 AWS Network 수집 → 결합 Topology 검증 → metadata/Index descriptor 저장 → 디스크 Snapshot readback 검증 → 완성된 디렉터리를 generations로 이동 → `current.json` atomic replace → 동일 Lock 안에서 Memory generation 교체 순서다. 기존 `RefreshService.save_json_atomic()`의 임시 파일/`os.replace()`를 재사용한다.

활성 디렉터리의 장비 파일을 하나씩 덮어쓰지 않는다. 일부 Firewall/Entity/AWS 구조 오류 또는 포인터 저장 실패는 전체 새 세대를 거부하며 기존 포인터, 정상 파일, Memory, 성공 시각을 유지한다. 실패한 tmp는 제거한다. 포인터 발행 전 남은 완성 세대가 있어도 활성 포인터가 가리키지 않으면 사용하지 않는다. 파일시스템 전원 장애에 대한 fsync 보장까지 새로 추가한 것은 아니다.

### Backend 시작과 페이지 재진입

시작 시 current 포인터 → 해당 metadata → Snapshot 검증/Index 재구성 → topology snapshot_ids 일치 확인 → Memory 활성화. Index descriptor는 버전 기록용이며 Python Index는 Snapshot으로 재구성한다. 새 세대 파일이 불완전하거나 manifest가 다르면 AWS/Firewall 세대를 섞지 않는다. 기존 루트의 장비 JSON/topology.json은 이전 Cache 이관 경로로 계속 읽는다.

페이지는 mount마다 `/api/firewall/configuration/status`를 읽고 `configuration.refreshedAt`을 별도 state로 유지한다. 분석 결과를 비우거나 오래 걸린 이전 Job 결과가 도착해도 마지막 성공 Snapshot 시각을 지우지 않는다. 상태 확인 실패를 Snapshot 없음으로 바꾸지 않는다. Dashboard/Detection으로 이동했다가 재진입하는 브라우저 테스트를 추가했다.

### KST 일일 수집 / Startup 보정

기존 Config → Auto Refresh Scheduler의 Firewall Configuration 하루 1회 enable/시각(기본03:00)을 유지한다. `runtime/scheduler.json`의 `firewallConfiguration` 설정을 사용한다. 전역 Scheduler enable 및 Firewall target 선택도 유지한다. 다른 Source의 Interval과 다음 예정 시각을 변경하지 않는다.

당일 성공 여부는 저장된 Snapshot 성공 시각을 KST 날짜로 바꿔 판단한다. 당일 수동 성공도 자동 수집을 생략하는 근거다. 예정 시각 이후 Backend가 시작됐고 오늘 성공 Snapshot이 없으면 별도 Interval 대기 없이 1회 보정한다. 실행 전 lastAttemptDate를 저장해 같은 프로세스에서 실패를 Interval마다 반복하지 않는다. 성공이 없는 채 Backend를 다시 시작한 경우에는 Startup 보정 기회를 한 번 제공한다. 성공 Snapshot이 있으면 재시작해도 재수집하지 않는다. 기존 테스트/비연결 소비자는 Scheduler의 lastSuccessAt을 fallback으로 쓰지만 실제 앱은 Store info를 직접 연결한다.

일반 동기 분석 HTTP 및 신규 분석 Job의 Firewall/AWS/DNS 호출은 0회다. 동기 HTTP의 예전 `refresh` 필드도 수집을 유발하지 않는다. 수동 버튼은 기존 Configuration Refresh API만 사용하며 날짜 제한이 없다. Backend 내부 `check(refresh=True)` helper의 명시적 수동 호출 호환성은 남겼다. 검색 날짜/Idle/TTL을 원인으로 Refresh하지 않는다.

## 9–15. CIDR / Index / 중복 계산

`PrefixIndex`는 version/prefixlen → 정수 Network 주소 → IDs와 정렬된 주소 배열을 보관한다. 상위 prefix는 mask lookup, CIDR 내부 child는 bisect 범위 조회로 찾는다. Any는 별도 후보 집합이며 Object/Group → Rule 및 NAT Original/Translated 네 방향의 Index를 유지한다. `relation()`은 EXACT, CONTAINS, CONTAINED_BY, OVERLAP, NO_MATCH를 구분한다. 단일 정규 CIDR끼리는 포함/분리 관계이며, 복수 Network를 포함한 Group의 부분 교차가 OVERLAP이 될 수 있다.

입력 `101.1.1.0/23`은 IPv4 규칙에 따라 내부적으로 `101.1.0.0/23`으로 정규화된다. IP/hosts() 열거를 하지 않는다. 관련 정책/NAT/Route/Endpoint/SG 경계의 정수 구간으로 나눈 후 같은 predicate/ownership/routing 조건을 먼저 묶고 sourceNetworks/destinationNetworks/coveredNetworks로 실제 커버 범위를 보존한다. Source Only/Destination Only는 기존 Prefix/Reverse Index에서 후보를 추출하며 원본 전체 테이블을 매 요청 Scan하지 않는다.

기존 지연 원인은 개별 IP 확장이 아니라 관련 없는 주소 조건으로 과도하게 분할한 Network, Source/Destination/서비스 구간의 곱, 같은 정책 판정의 반복, 큰 중첩 결과 복사 및 전송이었다. 초기 cProfile은 45초 제한까지 끝나지 않았고 약1.28억 함수 호출을 기록했다. 이 수치를 profiler 없는 최종 wall time과 직접적인 속도 배율로 비교하지 않는다.

수정 내용:

- Source/Destination 양쪽과 Service가 관련되는 Rule 후보로 분할 경계를 좁힌다.
- 이미 Resolve한 Interface/Alias를 미해석 NAT Object로 잘못 취급하지 않는다.
- 아직 Original selector가 확인되지 않은 NAT 후보의 변환 대상을 실제 Endpoint처럼 확장하지 않는다. 최종 미확정 NAT 진단은 유지한다.
- SG 경계는 관련 Endpoint/방향에 부착된 SG만 조회한다.
- CIDR Source/Destination 자체도 wildcard 상대 범위와 별개로 필요한 주소 조건에서 분할한다.
- Object/Service Group은 Refresh/Load 때 확장한다. 요청 중 Group 재귀 Resolve를 추가하지 않는다.
- Service 범위를 먼저 후보/Zone/우선순위와 비교하고 동일한 최종 정책 판정 구간을 묶는다. 순서 미확정, FQDN/Interface reference 등의 경우 보수적으로 전체 해당 후보의 서비스 조건을 유지한다.
- 떨어진 포트 구간이라도 같은 검증 조건이면 PacketContext 결정을 재사용한다. 실제 구간 경계와 진단 근거를 보존하고 DNAT 포트 metadata는 현재 포트/연쇄 변환에 맞게 재구성한다.
- 주소/서비스 분할의 동등성 memo, 정확 matcher 결과 memo, 최대2048개 요청 내 Path memo 및 세대별 bounded cache를 사용한다. 최종 판정은 기존 `decide_policy()`/Dynamic Builder로 수행한다.

이전 Alias/Published/Transit 우선 판정, 실제 Local Service 근거, API precedence, NAT/Route/SG/Return 판정은 유지했다. broad CIDR에 서로 다른 실제/미확정 망이 포함되면 한 대표 주소의 Allow를 전체에 확대하지 않고 범위별 WARNING을 유지한다.

## 16–19. 실제 Progress / 전송

신규 `POST /api/jobs/firewall-path-analysis`는 기존 JobManager로 job_id를 반환한다. 기존 `GET /api/jobs/{id}`를 재사용하며 UI는 700ms마다 상태를 읽는다. 동기 `/api/firewall/path-check`는 기존 결과 구조를 유지한다. POST 응답은 worker 시작 전에 캡처한 작은 queued 상태로 고정하여, 빠른 작업이 먼저 완료돼 큰 결과를 POST 응답에 끼워 넣는 race도 막는다. Refresh POST는 즉시 STARTING 진행상태를 반환한다.

Progress는 `status`, `operation`, `stage`, `message`, `current`, `total`, `updated_at` 및 실제 장비/entity 또는 scope_current/scope_total을 가진다. 백엔드 작업 지점에서만 갱신하며 같은 상태의 과도한 갱신은 제한한다. `current/total`은 해당 단계의 실제 완료 수이고 scope 카운터는 주소 범위 검증 진행이다. 전체 공정의 가짜 %를 만들지 않는다.

분석 단계: STARTING → PARSING_INPUT → RESOLVING_ENDPOINT → 필요한 CIDR/OBJECT/POLICY_CANDIDATE/SERVICE/NAT LOOKUP → POLICY_VALIDATION → DYNAMIC_PATH_ANALYSIS → GROUPING_RESULTS → FINALIZING → COMPLETED/FAILED. 불필요한 단계를 실제 실행한 것처럼 표시하지 않는다.

Refresh 단계: FETCH_장비명(entity 포함) → NORMALIZING → VALIDATING → SAVING_SNAPSHOT → BUILDING_OBJECT/RULE/NAT/SERVICE/ROUTE_INDEX → FETCH_AWS → BUILDING_TOPOLOGY_INDEX → VALIDATING → SWAPPING_MEMORY_INDEX → COMPLETED/FAILED.

UI는 입력 바로 아래 기존 panel/scheduler-progress 및 테마 변수를 사용한다. 실제 단계/건수, progress bar, 마지막 상태 갱신 N초 전을 표시한다. total을 모를 때는 % 없는 indeterminate bar와 실제 stage를 함께 표시한다. Raw log/개발용 시간 통계/새 테마/Modal은 추가하지 않았다. 완료 후 초당 화면 재렌더 타이머는 정지한다.

### 큰 결과로 인한 전송 Pending 수정

CIDR Source Only 결과는 일반 중첩 JSON으로 확장하면 약785.85MB였다. 같은 정책/경로를 여러 범위에서 반복해 참조하는 구조를 풀어 쓰는 것이 계산 후 Pending의 또 다른 원인이었다.

신규 Job 응답만 `smu-firewall-path-graph-v1`으로 동일 값/공유 객체를 한 번씩 전송한다. Python에서 구조와 문자열을 intern하고 Frontend가 동일 객체 참조로 복원한다. 결과를 삭제하거나 순서를 바꾸지 않는다. 기존 Summary/Case/Service/Network/Path UI는 복원된 결과를 그대로 읽는다. 완료 Job에는 직접 JSONResponse와 지원 클라이언트의 gzip을 적용하여 FastAPI의 중복 recursive encoding도 피한다.

동일 세대·동일 Query·같은 Refresh 상태의 packed 응답은 최대4개 재사용한다. 새 세대나 실패 상태 변경은 새 cache key이며, 재사용 시 요청 metrics만 교체한다. 원문 동기 API는 그대로 유지하므로 외부 소비자는 신규 Job transport를 선택해 사용할 수 있다. 대규모 CIDR을 동기 API로 요청하면 큰 결과가 될 수 있다.

## 20. Hang / Loop 방어

분석은 cooperative 60초 deadline과 작업량 guard, 기존 Hop/visited-state 및 Group cycle 보호를 사용한다. JobManager는 65초 watchdog으로 FAILED를 확정하고 늦은 완료/진행 갱신이 이를 덮어쓰지 못하게 한다. 수동 Refresh는 전체600초 cooperative guard와 기존 개별 API/DNS timeout을 유지한다. 영원한 polling이나 임의 plugin/route fallback은 추가하지 않았다.

새 Path Job은 실제 worker 동시2개와 완료 이력8개로 제한하여 대용량 결과가 무한 누적되지 않게 한다. 실행 중인 작업은 이력 정리에서 제외하며, 다른 종류의 기존 Job 보존 정책은 바꾸지 않는다. 오래된 분석 Job이 정리되면 UI에서 재분석을 안내하며 정상 Snapshot은 계속 유지한다.

기존500개 그룹/256개 Network 조합/1024개 Service partition 한도는 명시적 부분 범위 WARNING과 함께 유지한다. Graph transport는 object 수/깊이 guard를 가진다. 정상 Snapshot이 0개이면 즉시 안내하며 수집 대기를 시작하지 않는다.

Frontend의 단일 상태 요청에는 15초 연결 제한이 있다. 연결 실패를 Backend 작업 실패로 추정하지 않고 진행 상태 재확인을 제공한다. Backend 재시작 등으로 Job이 없으면 job_id를 정리하고 재분석을 안내한다. Snapshot 기준시각과 마지막 성공 데이터는 이 Job 상태와 독립적이다.

## 21–23. 실제 데이터 측정

첨부 Workbook/AWS JSON을 Memory에 준비한 뒤 운영 API/DNS/AWS client를 실패 spy로 막고 측정했다. Index build/네트워크 지연/브라우저 렌더는 제외했다. 내부 metrics는 parse_input/endpoint/cidr_index/object/group/service/nat lookup 시간, 후보/전체 Rule·NAT 수, policy_validation/dynamic_path/total 시간과 root mode를 제공한다. 일부 시간은 상위 단계에 포함되므로 합산하지 않으며, group_lookup=0은 사전 확장된 Group을 요청 중 다시 풀지 않았다는 의미다. 아래 Job 시간은 계산과 graph packing을 포함하며, GET 복사/JSON/gzip은 별도다. 단일 실행값이므로 운영 성능 보장이 아니다.

| 조건(TCP, 포트 ANY unless noted) | 첫 Job | 동일 세대 재조회 Job | GET 복사 | JSON/gzip | 전송 bytes(gzip) |
|---|---:|---:|---:|---:|---:|
| Source Only 101.1.1.50 | 4656ms | 0.51ms | 352ms | 146ms | 536,787 |
| Source Only 101.1.1.0/23 | 11819ms | 27.30ms | 1791ms | 324ms | 1,261,543 |
| Destination Only 101.1.1.0/23 | 14760ms | 71.74ms | 460ms | 154ms | 701,162 |
| PATH 단일 IP/TCP443 | 3.06ms | 41.43ms | 32ms | 1ms | 5,032 |

PATH 재조회 값은 개발 프로세스의 GC 등을 포함한 단일 측정으로 첫 조회보다 크게 나왔으며 속도 배율의 근거로 사용하지 않는다.

Source CIDR 순수 분석은 약9.56초, 단일 IP는 약3.56초였다. 주소 수512배에 비례하지 않고 대상 Group/조건 클래스/서비스 증가에 따라 약2.7배가 됐다. Source CIDR은 Rule 후보205/514, NAT 후보11/51, 서비스 Path 재사용31,587회였다. Destination CIDR은 Rule178/514, NAT19/51이다. 모두 정상 종료했고 API 호출은0이었다. CIDR 첫 조회는 여전히 수초 이상 걸리므로 실제 단계와 진행 건수를 표시한다.

Source CIDR graph JSON은 약21.72MB, gzip 전송은 약1.26MB였다. 약785.85MB의 논리 결과를 브라우저에서 풀어 쓰는 대신 공유 참조로 유지한다. 상세 결과나 판정 범위를 잘라낸 방식이 아니다.

## 24–28. 테스트 / Self Review

추가 테스트는 `test_firewall_persistence_progress.py`, `test_firewall_progress_browser.py`이며 기존 브라우저 fixture/기대 요청은 신규 Job 경로에 맞췄다.

- 정상 Snapshot 파일/포인터/metadata/Index descriptor 존재, Backend 재시작 재사용과 API0.
- 발행 실패 시 이전 세대 파일/Memory/성공 시각 보존, AWS 구조 오류의 발행 거부, 정상 발행 직후 deadline 경과가 성공을 실패로 바꾸지 않는 commit-point 검증.
- 실제 Refresh/Job stage, 건수, updated_at, Job Timeout과 늦은 완료 거부.
- KST 날짜 경계, 수동 성공으로 자동skip, 예정 시각 후 Startup 보정과 동일 프로세스 반복 억제.
- CIDR Prefix 관계5종, hosts() 확장 금지, Source/Destination Only raw table 전체 scan 금지.
- 서비스 동등성 재사용을 비최적화 reference와 비교해 포트 범위/판정/Rule 검증.
- Lossless graph roundtrip/공유 identity, 브라우저 복원, wire cache의 세대/실패 상태 분리.
- Dashboard/Detection 이동 후 기준 시각 유지, 진행 카운터 갱신과 Backend FAILED 표시.
- 기존 동기 HTTP에 refresh=true를 보내도 API 수집0, 명시적 분석 Timeout 응답.

Self Review에서 추가 수정한 문제는 Query 결과와 새 metadata의 세대 혼합, 결과 초기화 시 저장 시각 소실, 페이지 이탈 Job 재연결, 재시작 후 존재하지 않는 Job, 완료 후에도 돌아가는 초 표시 타이머, 더 최신 성공 시각의 반영과 늦은 응답의 시각 되돌림, 미확정 NAT의 가상 변환 확장, 같은 서비스 클래스의 반복 실행, 공유 결과의 거대한 JSON 확장, Timeout 뒤의 늦은 성공 덮어쓰기, 수동 성공/Startup 보정 날짜 판단, AWS 구조 오류의 세대 발행이었다.

SSM/Excel Export/Launcher/Health/Watchdog 구현은 변경하지 않았다. 추가 Dependency는 없다.

## 변경 파일

- `backend/app.py`
- `backend/services/firewall_configuration.py`
- `backend/services/firewall_packet.py`
- `backend/services/firewall_path_analysis.py`
- `backend/services/firewall_path_check.py`
- `backend/services/firewall_path_decisions.py`
- `backend/services/firewall_topology.py`
- `backend/services/jobs.py`
- `backend/services/settings.py`
- `frontend/src/pages/FirewallPathCheckPage.tsx`
- `tests/test_firewall_configuration.py`
- `tests/test_firewall_configuration_bootstrap.py`
- `tests/test_firewall_dynamic_packet.py`
- `tests/test_firewall_path_analysis_browser.py`
- `tests/test_firewall_path_cached_analysis.py`
- `tests/test_firewall_path_check_frontend.py`
- `tests/test_firewall_path_decisions.py`
- `tests/test_firewall_path_layout_browser.py`
- `tests/test_firewall_policy_cards_browser.py`
- `tests/test_firewall_source_fqdn.py`
- `tests/test_jobs.py`
- `backend/services/firewall_operation.py`
- `backend/services/firewall_path_payload.py`
- `docs/firewall-persistence-cidr-progress.md`
- `tests/test_firewall_persistence_progress.py`
- `tests/test_firewall_progress_browser.py`

## 최종 검증 결과

- 첨부 데이터 opt-in 재현 포함 전체 로컬 테스트: **1290 passed, 2 failed**, 101.02초. 이번 수정 관련 추가 실패는 없다.
- 기존 실패1: `test_settings_service.py::test_scheduler_runs_every_target_then_index` — ScheduledIndex mock의 mode 속성 누락.
- 기존 실패2: `test_timeline_export.py::test_search_all_is_not_limited_by_timeline_group_item_cap` — 150건 기대 대비100건 반환.
- 두 실패는 수정 전부터 재현했으며 이번 범위에서 변경하지 않았다.
- Frontend 타입 검사/Production build 및 `git diff --check` 통과. Vite의 기존 bundle 크기 안내는 남는다.
- 운영 API 호출, SSM Document 수정, commit/push 없음.
