# SMU 통합 수정 결과 — 2026-12-04

## 1. 변경 파일

Backend:

- `backend/app.py`: Timeline cursor/detail/RAW/count-job API, 표시 예외 CRUD 및 인덱스 반영, Configuration generation/diff API.
- `backend/services/timeline.py`: 중복 검색 메서드와 runtime cache/RAW fallback 제거, 단일 Store 연결, migration 시점의 RAW 복구.
- `backend/services/timeline_store.py`: 버전 관리, 검색/RAW 분리, FTS/필드 인덱스, 집계, cursor, migration 및 증분 처리.
- `backend/services/indexing.py`: 기존 full/range/file 작업을 새 Timeline/Sensitive 저장소에 연결.
- `backend/services/sensitive.py`: 표시 예외 공통 엔진 적용, 인덱싱 시 최신 한 건으로 축약하기 전 후보 보존.
- `backend/services/sensitive_display_index.py`: 숨김 후보 보존, 경로별 증분 반영 및 최신 visible 후보 재선정.
- `backend/services/event_display_exceptions.py`: DLP 표시 예외 저장/검증/정규화/매칭 및 기존 인덱스 반영.
- `backend/services/firewall_configuration_diff.py`: 저장된 Snapshot 간 entity/field 비교.
- `backend/services/firewall_path_analysis.py`: 실제 최초 실패 단계 기반 `causeSummary`.

Frontend:

- `frontend/src/pages/TimelinePage.tsx`: 100-group cursor, Preview 5, 추가 20, 가변 높이 virtualization, RAW 요청, 비동기 count, SPA 상태 보존.
- `frontend/src/pages/ExceptionManagementPage.tsx`: 이벤트 표시 예외 탭.
- `frontend/src/components/EventDisplayExceptions.tsx`: 기존 예외 관리 card/table/modal/form 패턴 재사용.
- `frontend/src/pages/ConfigPage.tsx`: 공통 체크박스 및 Snapshot Diff 연결.
- `frontend/src/components/SchedulerCheckbox.tsx`: 기존 `scheduler-enable` DOM/class를 두 체크박스에서 공유.
- `frontend/src/components/ConfigurationDiff.tsx`: Config → Data Management의 이전/이후 Snapshot 선택 및 필드 변경 표.
- `frontend/src/pages/FirewallPathCheckPage.tsx`: 최종 원인 문장 표시.

검증:

- `tests/test_timeline_cursor_store.py`
- `tests/test_timeline_endpoints.py`
- `tests/test_timeline_ui_browser.py`
- `tests/test_configuration_diff.py`
- `tests/test_timeline_service.py`
- `tests/test_timeline_export.py`는 변경하지 않고 기존 10개 테스트를 실행.
- `tests/test_indexing_service.py`
- `tests/test_firewall_progress_browser.py`
- `scripts/benchmark_timeline.py`
- 본 문서 및 `docs/timeline-benchmark-20261204.json`.

## 2. Timeline 흐름 변경

기존에는 조회 중 Identity Map 재생성, 문자열 결합 LIKE 검색, 동기 count/group 처리, RAW 동봉 및 cache fallback이 섞여 있었습니다.

변경 후 기본 조회는 검색 인덱스의 Group 목록과 Group당 Preview 최대 5건만 읽습니다. 전체 count는 별도 job이며, 그룹을 펼치면 Preview를 즉시 표시한 뒤 cursor로 20건을 추가합니다. RAW는 버튼 선택 시 event_id 한 건만 별도 DB에서 읽습니다. Excel은 동일 검색 조건의 전체 결과를 사용하며 Preview 제한을 적용하지 않습니다.

API:

- `GET /api/timeline?user=...&keyword=...&sources=...&limit=100&cursor=...`
- `GET /api/timeline/groups/{group_id}?user=...&keyword=...&sources=...&cursor=...`
- `GET /api/timeline/raw/{event_id}`
- `POST /api/jobs/timeline-count`: 기존 JobManager로 계산, 기존 `/api/jobs/{id}`로 polling.

목록 응답의 `pagination.totalEvents/totalGroups`는 `null`, `counts_pending=true`입니다. `groups[].preview_items`에는 RAW가 없습니다. Count 실패는 이미 표시한 목록을 지우지 않습니다. 추가 Group 페이지의 count job은 해당 Group count만 계산하여 전체 count 반복을 피합니다.

## 3. DB / Table / Index

`cache/index/timeline_index.db`, `PRAGMA user_version=4`:

- `timeline_events`: event_id, group_id, 정규화 검색 필드, original_user/dept, source_file, paths, visible. RAW 컬럼 없음.
- `timeline_values`: 중복 제거된 검색 값, `value` UNIQUE B-tree.
- `timeline_event_values`: event_id/kind/value_id 연결. identity/text 구분, 정방향 PK와 역방향 value/kind/event index.
- `timeline_value_fts`: 값 사전의 FTS5 trigram 인덱스.
- `timeline_paths`: 정규화 경로 → event_id 및 역방향 인덱스.
- `timeline_groups`: 분 단위 bucket/source/event, visible count, latest_time, 정렬 인덱스.
- `timeline_summary`: 날짜/source별 event_count/group_count.
- `timeline_metadata`: schema 관련 stamp, Identity catalog, rule version, revision.
- 이벤트의 group/visible/time/event_id, source/time, source_file 등에 별도 인덱스.

기존 `app_cache.db`:

- 기존 sensitive_files_index / sensitive_sites_index 구조를 유지하며 source_file 없는 과거 형식은 보완.
- `sensitive_display_records`: 제외 전 후보를 보존하는 shadow index.
- `sensitive_display_paths`: 경로별 후보 탐색.
- `sensitive_display_metadata`: 초기화/rule version.

## 4. FTS 구성

정확한 값은 `timeline_values.value` B-tree로 찾고 FTS 결과와 UNION합니다. 사용자 검색은 identity 연결, 키워드는 text 연결을 사용하며 두 조건은 동일 이벤트에 AND로 적용됩니다. Source 조건과 visible 조건도 함께 적용합니다.

선택적인 사용자 검색은 역방향 Identity 연결에서 후보 Group을 먼저 구합니다. SQLite가 source 전체를 먼저 훑지 않도록 후보 event_id → 이벤트 PK 탐색의 join 순서를 고정했습니다.

## 5. 부분 문자열

FTS5 기본 trigram의 3문자 한계를 피하기 위해 casefold한 UTF-8의 각 byte를 `x` + 2자리 hex로 인코딩합니다. 이를 trigram phrase로 검색하면 ASCII 한 글자, 한글 두 글자, IP 일부, 문자열 중간 부분을 동일한 인덱스로 검색할 수 있습니다. `x` 표식은 byte 경계를 구분합니다.

`mal`, `101.1`, `인사`, 한 글자, Hostname 일부 및 사용자+키워드 AND를 테스트했습니다. 정상 검색은 이벤트 컬럼을 결합한 `%LIKE%`로 되돌아가지 않습니다.

## 6. 증분 반영

기존 IndexService의 파일/날짜 범위 단위 증분 처리 패턴을 유지합니다. 영향받은 이벤트와 값 연결, RAW, Group 및 해당 날짜/source 집계만 갱신합니다. 전체 Group/일자 집계는 최초 생성/full rebuild 때만 계산합니다.

Identity 파일/그룹/조직 매핑/사용자·부서 예외의 변경 stamp를 확인하고, 저장된 Identity catalog와 비교하여 관련 alias의 인덱스 이벤트를 갱신합니다. 정상 검색마다 users/endpoints 전체를 읽거나 Identity Map을 재생성하지 않습니다.

## 7. Cursor

Group 정렬은 bucket DESC + source/event/group_id이고 Event 정렬은 time DESC + event_id DESC입니다. OFFSET을 사용하지 않습니다. Cursor에는 검색 조건 fingerprint와 index revision을 포함하여 다른 검색/세대의 cursor를 재사용하지 못하게 합니다.

기본 Group 최대 100개, Preview 최대 5개, 상세 추가 최대 20개이며 페이지 경계 중복을 테스트했습니다. Index가 변경된 cursor에는 재조회를 안내하는 오류를 반환합니다.

## 8. RAW 저장소

`cache/index/timeline_raw.db`의 `timeline_raw(event_id PRIMARY KEY, raw_json)`에 저장합니다. 기본 검색 connection은 RAW DB를 attach하지 않습니다. RAW 단건 API와 전체 Excel export만 RAW를 읽습니다. Export는 두 DB를 하나의 readonly JOIN/transaction으로 읽어 증분 갱신과 동시에 실행해도 검색 행과 RAW의 시점이 어긋나지 않도록 합니다.

쓰기에서는 SQLite ATTACH와 DELETE journal의 super-journal을 사용하여 검색 DB와 RAW DB 변경을 한 transaction으로 묶습니다. 조회 중 원본 JSON/JSONL을 재탐색하는 RAW fallback은 없습니다.

## 9. SPA 상태

새 라이브러리 없이 모듈 단위 session 상태와 구독을 사용합니다. 검색 입력/Source/마지막 실제 Query, Group/Preview/상세 페이지/cursor/count, 펼친 Group, 측정 높이 및 scroll 위치를 보존합니다. 화면 밖에서 count가 완료되어도 session에 반영합니다. 브라우저 전체 새로고침 후 보존은 범위에 포함하지 않았습니다.

실제 Chromium에서 페이지 이동 후 입력·결과·scroll 복원, 자동 재검색 없음, virtualized Group DOM 수, Preview 즉시 표시, 20건 추가 및 RAW 단건 요청을 검증했습니다.

## 10. DLP 표시 예외

Exception Management → 이벤트 표시 예외에서 이름/Source(DLP)/Field(File Path)/matching/value/screens/설명/enabled를 관리합니다. 기존 class 및 modal/form/table/button을 재사용하며 새 CSS 테마를 추가하지 않았습니다.

지원: Exact, Contains, Path Prefix, Wildcard. Windows 경로는 slash, 중복 separator, 대소문자를 정규화합니다. Path Prefix는 디렉터리 경계를 검사하여 `xwechat_files_other`와 혼동하지 않습니다.

공통 엔진은 Timeline의 기존 File source를 DLP로 인식합니다. 등록/수정/비활성화/삭제 시 경로 인덱스의 관련 후보를 재평가하고 visible 및 집계를 변경합니다. Sensitive Files에서는 최신 visible 후보를 다시 선정합니다. Outbound Mail과 Sensitive Sites에는 적용하지 않습니다.

`env/exceptions/event_display_exceptions.json`에 규칙을 저장하며 기존 예외 저장의 atomic write/backup 패턴을 사용합니다. 원본 DLP JSONL/RAW Cache는 삭제·변경하지 않습니다.

## 11. xwechat_files 처리 결과

현재 개발 workspace에는 운영 DLP JSONL이 0개이므로 운영의 실제 제외 건수는 확인할 수 없습니다. 개인 경로의 rule을 코드/기본 설정에 하드코딩하지 않았습니다.

합성 xwechat_files 이벤트에서 네 matching 방식의 제외, 목록/FTS/Event·Group count 반영, 비활성화/삭제 후 복원, 유사 이름 경로 미제외, 원본 RAW 보존을 검증했습니다. Sensitive Files에서는 제외된 최신 파일 대신 이전 visible 후보가 유지되는 경우도 확인했습니다.

## 12. Migration

버전 확인 후 기존 timeline_events를 transaction 안에서 임시 이름으로 변경하고 새 검색 구조/RAW를 생성합니다. 구형 raw_json은 별도 RAW DB로 옮기며, RAW가 없던 형식은 migration 시에만 Cache에서 한 번 복구를 시도합니다. 행 수 검증 후 기존 테이블을 제거하고 버전을 올립니다.

예외 발생 시 두 DB transaction을 rollback합니다. 강제 migration 실패 후 기존 테이블과 RAW가 그대로 남고 다음 시도에서 정상 변환되는 테스트를 통과했습니다. 정상 조회에는 구형 검색 구현이나 원본 Cache fallback이 남지 않습니다.

## 13. 성능 로그 및 EXPLAIN

DEBUG `smu.timeline.performance`에 prepare/index/group/preview/count/RAW/identity/serialization/total 시간, 반환 Group/Preview 수, payload byte 및 검색 connection의 query 수를 기록합니다. Schema/Identity stamp 사전 확인 SQL은 이 검색 query 수와 별도입니다. 검색어/RAW 원문을 성능 로그에 기록하지 않습니다.

실제 SQLite 3.53.1의 EXPLAIN에서 아래 사용을 확인했습니다. 상세 plan은 benchmark JSON에 포함됩니다.

- 정확한 값: `sqlite_autoindex_timeline_values_1 (value=?)`.
- 부분 문자열: `timeline_value_fts VIRTUAL TABLE INDEX ... M1`.
- 이벤트 연결: `timeline_event_values` PRIMARY KEY / 역방향 `idx_timeline_value_events`.
- Group 상세/Preview: `idx_timeline_group_time`.
- Source 필터: `idx_timeline_source_time`.

## 14. 100K / 500K / 1M 측정

실행: `.venv/bin/python scripts/benchmark_timeline.py`

합성 이벤트, 100 사용자 / 1,000 Hostname, 반복 Group, 짧은 RAW 조건의 로컬 측정입니다. 운영 실제 데이터와 동시 실행 부하에 따라 달라집니다. 각 규모를 독립 DB에 실제 적재했으며 타임아웃을 늘리지 않았습니다.

| Events | 전체 적재 | 기본 첫 페이지 | Group 조회 | Payload | 검색 SQL | 반환 |
|---:|---:|---:|---:|---:|---:|---|
| 100,000 | 18.0초 | 13.2ms | 1.2ms 내외 | 212,397 bytes | 4 | 100 Group / 500 Preview |
| 500,000 | 103.1초 | 9.5ms | 1.0ms 내외 | 212,269 bytes | 4 | 100 Group / 500 Preview |
| 1,000,000 | 221.2초 | 11.8ms | 1.6ms | 212,676 bytes | 4 | 100 Group / 500 Preview |

추가 검색의 전체 list 처리 시간:

| Events | `mal` | 사용자 + `인사` | `101.1` + Source | `HOST1` 부분 검색 |
|---:|---:|---:|---:|---:|
| 100,000 | 41.8ms | 72.2ms | 65.5ms | 499.9ms |
| 500,000 | 17.2ms | 442.4ms | 337.7ms | 2,961.8ms |
| 1,000,000 | 20.5ms | 900.9ms | 521.7ms | 5,167.7ms |

`HOST1`은 HOST10/HOST100 등 다수 Hostname과 매칭되는 넓은 부분 검색입니다. 이 경우 후보 처리 시간이 여전히 크며 모든 검색이 수십 ms라고 주장하지 않습니다. 기본 응답 크기·Preview 수·RAW 미조회는 규모와 관계없이 제한됩니다. Group/상세 cursor, Field/FTS, AND/Source/부분 검색의 기능 테스트도 별도로 실행했습니다.

## 15. 회귀 검증 및 Firewall 결과

전체 로컬 테스트: **1,359 passed / 3 skipped / 1 failed**. 남은 실패는 작업 이전부터 있던 `tests/test_settings_service.py::test_scheduler_runs_every_target_then_index`의 `ScheduledIndex.mode` 누락입니다. Scheduler 정책을 임의로 바꾸어 우회하지 않았습니다.

최종 전체 실행 이후 Export의 readonly JOIN 보완 및 동시 실행 테스트는 관련 31개 테스트를 다시 실행하여 통과했습니다. Count의 화면 밖 완료 후 복원, Sensitive Sites 미영향 및 Export/증분 쓰기 동시 실행 테스트도 추가했습니다. Timeline export의 기존 10개 테스트(전체 결과, 7개 sheet, 스타일/암호화 작업 경로 포함)는 통과했습니다. TypeScript typecheck, frontend production build, Python compileall, git diff whitespace 검사를 통과했습니다. 추가 Python/npm dependency는 없습니다. 배포 Python의 SQLite에는 FTS5/trigram 및 MATERIALIZED CTE 지원이 필요합니다.

Firewall:

- Scheduler와 일일 Firewall 설정은 동일 SchedulerCheckbox component, 기존 scheduler-enable class를 사용합니다. Chromium에서 두 native checkbox의 크기/border/radius/accent/appearance 계산값 일치를 확인했습니다.
- Configuration Diff는 성공한 persisted generation만 읽습니다. Firewall Rule/NAT/Route/Interface/Alias/AWS SG·Rule에 ADDED/REMOVED/MODIFIED와 필드 before/after를 제공합니다. Route에 원본 ID가 없으면 destination/netmask/family 및 occurrence로 식별합니다. 같은 prefix의 병렬 route는 Snapshot 순서에 의존하는 한계가 있습니다.
- Path hints는 원본의 Zone/Destination/Service/Route 필드만 전달하며 정확한 영향도를 추정하지 않습니다.
- causeSummary는 실제 최초 BLOCK/UNKNOWN Step의 Firewall/Zone/서비스/매칭 정책/알려진 정책 순서와 reason을 사용합니다. 존재하지 않는 Rule ID나 실제 probe 성공을 만들어내지 않습니다. 다중 서비스/주소의 mixed summary도 개별 PASS 원인을 그대로 재사용하지 않습니다.

실제 운영 AWS/Firewall/DLP API를 호출하지 않았으며 commit/push는 수행하지 않았습니다.
