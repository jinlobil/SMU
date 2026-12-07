# SMU 통합 최종 수정 결과 — 2026-12-04

운영의 `database is locked`는 이전 수정에서 검색 중 Migration을 수행하고 쓰기 connection마다 `journal_mode=DELETE`로 변경한 구조가 원인이었습니다. 초기화/Migration을 Startup으로 옮기고, 두 DB의 WAL 및 프로세스 간 단일 writer를 적용했습니다. 예외 Modal은 페이지의 clipping/transform 영향에서 분리하고 Footer를 Body 스크롤 밖에 고정했습니다.

## 1. 변경 파일

Backend:

- `backend/app.py`: Startup 초기화 → Watchdog/Scheduler 시작 순서, 초기화 대기 503, 표시 예외 저장/삭제 writer guard.
- `backend/services/timeline_store.py`: Schema 5, WAL 초기화, readonly readiness, RAW 선행 commit, 검색 범위/SQL plan 보완, Migration 및 full rebuild FTS 정리.
- `backend/services/timeline_lock.py`: 공통 thread/process writer lock, Windows msvcrt/Linux flock, 5초 제한.
- `backend/services/timeline.py`: 명시적인 initialize 진입점.
- `backend/services/indexing.py`: Index 작업에서 Identity/Rule 변경분 반영.
- `backend/services/index_maintenance.py`: Timeline VACUUM도 동일 writer guard 사용, connection 확실히 close.
- `backend/services/settings.py`: Scheduler 자동 시작을 Startup에서 지연할 수 있는 호환 옵션. Interval/Targets/일일 실행 정책 유지.
- `backend/services/event_display_exceptions.py`: 표시 예외 반영 중 Timeline Migration을 실행하지 않도록 분리.

Frontend:

- `frontend/src/components/EventDisplayExceptions.tsx`: body Portal 및 dialog semantics, 오류 메시지를 Body에 표시.
- `frontend/src/pages/ExceptionManagementPage.tsx`: 기존 사용자/부서 Modal도 같은 Portal/공통 레이아웃 사용.
- `frontend/src/pages/TimelinePage.tsx`: Scroll 복원 직후 불필요한 자동 page fetch 방지.
- `frontend/src/styles.css`: 기존 exception-modal의 Header/Body/Footer 배치만 수정. 새 색상/테마/Button 디자인 없음.

검증:

- `tests/test_timeline_concurrency.py`, `tests/test_timeline_startup.py`, `tests/test_timeline_event_set_parity.py` 추가.
- `tests/test_timeline_cursor_store.py`, `tests/test_timeline_endpoints.py`, `tests/test_timeline_export.py`, `tests/test_timeline_service.py`, `tests/test_timeline_ui_browser.py` 수정.
- `scripts/benchmark_timeline.py`: 실제 100K/500K/1M 적재, 상세/RAW/증분/재시작/WAL 확인 추가.
- 본 문서, benchmark JSON, Event Set 비교 JSON 및 모달 검증 이미지.

## 2. 기존/신규 Timeline 구조

기존 PR #355에 구현된 Group 100 / Preview 5 / 상세 20 / RAW 별도 DB 구조를 유지합니다. 이번에는 그 구조의 운영 문제를 보완했습니다.

- 이전: 검색 → ensure → Migration/Identity 재반영 → 쓰기 connection에서 journal 변경 가능.
- 현재: Startup/Indexer 초기화 → Migration/정규화 완료 → API 제공. 검색은 Schema/Rule 적용 상태 확인과 readonly SQL만 수행.
- 미초기화/구형 Schema 요청은 Migration을 시작하지 않고 `TIMELINE_NOT_READY`, HTTP 503으로 안내합니다.
- Count는 계속 별도 Job이며 실패해도 현재 결과를 지우지 않습니다.

## 3. DB / Table / Index Schema

`cache/index/timeline_index.db`, `PRAGMA user_version=5`:

- `timeline_events`: 기존 20개 정규화/참조/상태 필드 유지. RAW JSON 없음.
- `timeline_values`, `timeline_event_values`: 중복 제거 값 및 이벤트 연결. kind는 identity/text/path.
- `timeline_value_fts`: FTS5 trigram.
- `timeline_identity_aliases(name_key, alias, encoded)`: 사용자 이름 → 기존 Alias 집합. PK(name_key,alias).
- `timeline_groups`, `timeline_summary`: 기존 Group 및 날짜/Source 집계 유지.
- `timeline_paths`, `timeline_metadata`: 경로 역참조, revision/Identity/Rule stamp 유지.
- 기존 source/time, group/time, source_file, value/event 연결 인덱스 유지.

`timeline_raw.db`: `timeline_raw(event_id PRIMARY KEY, raw_json)` 유지. 두 DB 모두 WAL입니다. `timeline_index.writer.lock`은 DB가 아닌 로컬 조정용 잠금 파일입니다.

## 4. FTS 구조

정확한 값은 값 사전의 B-tree에서 찾고 FTS 부분 일치 결과와 UNION합니다. 이벤트의 identity/text/path 연결을 분리합니다. 키워드 검색 때문에 Identity Alias나 진단 경로가 의도치 않게 일반 검색 필드로 확장되지 않도록 했습니다.

기존 SQL에서 검색되던 필드 사이의 문구도 유지하기 위해, 필드 결합 값을 인덱싱 시점에 저장합니다. 조회 중 여러 컬럼을 결합하여 `%LIKE%` Full Scan하는 코드는 없습니다. 같은 값은 사전에서 중복 제거합니다.

## 5. Partial Search

기존 UTF-8 byte의 `x` + hex 인코딩과 trigram phrase 방식을 유지합니다. ASCII 한 글자, 한글 두 글자, `mal`, `101.1`, Hostname 일부 등을 지원합니다.

넓은 FTS 결과에서 이벤트마다 value_id 후보 전체를 PK로 반복 탐색하는 plan을 피했습니다. `event_id/kind` prefix로 해당 이벤트의 적은 연결만 읽고 FTS 결과 집합에 포함되는지 확인합니다. EXPLAIN 회귀 테스트로 3번째 value_id까지 반복 PK seek하는 plan이 재도입되지 않게 검사합니다.

## 6. Identity 정규화

Identity Map은 Startup/Migration/Index 갱신 시에만 생성합니다. 검색은 저장된 alias table을 사용합니다. 기존 `_search_filter`의 사용자 이름 → Alias 확장과 AND/Source 조건을 기준으로 비교했습니다.

users/endpoints/groups 및 사용자/부서 예외 변경 시 영향을 받는 indexed alias의 정규화 값을 갱신합니다. 검색 요청 안에서 Identity 재정규화 write를 수행하지 않습니다. Scheduler/Fetcher 증분 작업의 기준정보 반영 흐름에 연결했습니다.

## 7. Cursor Pagination

기존 cursor 계약을 유지합니다.

- Group: 최대 100개, bucket/source/event/group_id keyset.
- Preview: 최대 5개, RAW 없음.
- Group 상세: time/event_id cursor로 추가 20개.
- Query fingerprint/revision 검증으로 다른 검색이나 변경된 인덱스의 cursor를 잘못 이어 붙이지 않습니다.
- 120 Group / 6,600 Event를 끝까지 순회하여 중복/누락을 확인했습니다.

## 8. Virtualization

기존 카드 class와 가변 높이 Group virtualization을 유지합니다. Viewport와 overscan 범위의 Group만 렌더링합니다. 펼친 상세의 측정 높이를 session에 보존합니다. 상태 복원 중 발생하는 scroll event는 새 fetch의 사용자 의도로 취급하지 않습니다.

## 9. RAW Store

일반 List/Count/상세는 RAW DB를 읽지 않습니다. RAW 버튼은 event_id PK 한 건만 조회합니다.

WAL에서는 두 DB의 commit을 하나의 atomic commit으로 가정하면 안 되므로 쓰기 순서를 명확히 했습니다.

1. RAW는 내용에 대응하는 ID로 보존하고 기존 값을 덮어쓰거나 삭제하지 않습니다.
2. RAW commit을 완료합니다.
3. 그 ID를 참조하는 Search transaction을 commit합니다.

Main commit 실패 시 사용되지 않는 RAW가 남을 수 있지만, 기존 Search/RAW는 보존되고 존재하지 않는 RAW를 참조하는 새 Search는 공개되지 않습니다. 이전 RAW를 보존하므로 기존 검색/Export reader도 안전합니다. Export는 Search snapshot을 먼저 pin한 뒤 RAW를 JOIN합니다. 자동 RAW 정리/rotation은 추가하지 않았습니다.

## 10. Incremental Index

기존 파일/날짜 범위 단위 증분 패턴을 유지합니다. 변경 파일의 이벤트/연결/해당 Group/날짜/Source만 갱신합니다. 전체 집계는 초기 생성·Migration·명시적 full rebuild 때만 수행합니다.

수동 full rebuild/Migration에서는 사용되지 않는 값 사전과 FTS도 실제 재생성합니다. 정상 증분 작업에서 전체 FTS/Group을 재생성하지 않습니다.

## 11. Migration

Backend lifespan에서 `await asyncio.to_thread(timeline_service.initialize)`를 완료한 뒤 Worker/Scheduler를 시작하고 API를 제공합니다. 일반 조회는 migrate/initialize/원본 Cache scan을 호출하지 않습니다.

- 전용 writer 범위와 `BEGIN IMMEDIATE` 안에서 기존 테이블을 임시 이름으로 유지합니다.
- 새 구조에 데이터를 옮기고 행 수를 검증한 뒤 교체합니다.
- 실패하면 Search transaction을 rollback하여 기존 Schema/Data를 보존합니다.
- v4 split RAW는 기존 RAW DB에서 직접 읽으며 Cache를 재탐색하지 않습니다. 기존 event_id/paths/email/principal도 보존합니다.
- 더 오래된 raw_json 없는 형식만 Migration 시 한 번 Cache 복구를 시도합니다.

외부 파일 rename/swap 대신 SQLite transaction 안의 테이블 교체를 택했습니다. Windows에서 기존 reader handle을 무효화하지 않고 실패 rollback이 가능한 방식입니다. 최초 업그레이드에는 재인덱싱 시간이 필요하며, 이를 HTTP 검색 요청으로 미루지 않습니다.

## 12. Journal / Lock / Connection

- Journal Mode 설정은 초기화 단계에만 있으며, 이미 WAL이면 다시 변경하지 않습니다.
- 일반 connection에 `journal_mode=DELETE/WAL` mutation 없음.
- 정상 Read는 readonly URI + query_only + read transaction.
- Migration/증분/Identity/표시 예외/VACUUM은 공통 writer lock 사용.
- RLock과 OS file lock을 함께 사용하여 서로 다른 프로세스도 조정합니다.
- SQLite busy timeout은 5초로 보조 설정하며 기존 30초를 늘리지 않았습니다.
- setup 실패를 포함하여 try/finally에서 Main/RAW connection을 모두 닫습니다.
- Scheduler는 Timeline 준비 후 start합니다. 기존 소비자는 기본 autostart=True이므로 인터페이스를 유지합니다.

검증: Reader가 열린 상태의 증분 쓰기, Count/Search/RAW 동시 요청, legacy reader 종료 대기, 프로세스 3개의 동시 초기화, 재시작, Main commit 실패 후 기존 RAW 유지, 요청 중 Migration 금지. 실제 Windows 운영은 별도 확인이 필요하며 로컬 OS 분기는 Linux에서 실행했습니다.

## 13. Timeline 상태 유지

기존 모듈 session/구독 구조를 재사용합니다. 사용자/키워드/Source/결과/Preview/Group·상세 cursor/Count/펼침/측정 높이/scroll을 유지합니다. 화면 밖 Count 완료도 보존합니다.

복귀 시 scroll 복원이 infinite fetch로 오인되지 않도록 구분했습니다. 새 검색으로 결과를 교체하는 것은 조회 버튼 동작입니다. 이후 사용자가 스크롤하면 기존 Query의 다음 페이지를 추가합니다.

## 14. DLP Event Exception

기존 별도 Rule type, CRUD, Exact/Contains/Path Prefix/Wildcard, Windows 경로 정규화 및 적용 화면 선택을 유지했습니다. 사용자/부서 예외와 의미를 섞지 않습니다.

path 전용 인덱스 연결을 따로 두어 Contains 매칭도 일반 Keyword 범위를 바꾸지 않습니다. 저장/삭제는 Timeline writer와 조정하며, Rule 반영 대기 상태에서는 unfiltered 결과를 노출하는 대신 503으로 안내합니다. 이 상태 확인은 readonly이며 재반영 write를 검색 안에서 수행하지 않습니다.

## 15. 과거 Event 제외 / 복원

규칙의 이전/이후 경로에 해당하는 후보만 재평가하고 visible, Group, Summary를 갱신합니다. 숨김 레코드 및 RAW는 보존합니다. 비활성화/삭제 시 기존 후보를 다시 visible로 돌립니다. Sensitive Files는 최신 visible 후보를 재선정합니다. 원본 JSONL/Cache를 삭제하지 않으며 전체 Timeline rebuild를 기본 동작으로 사용하지 않습니다.

기존 DLP 예외 네 matching 방식, 경로 경계, RAW 보존, 비활성화/삭제 복원, 기존 Outbound Mail/Sensitive Sites 미영향 테스트를 유지했습니다.

## 16. Exception Modal

기존 SMU modal/card/form/button 스타일을 그대로 사용했습니다.

- document.body Portal로 페이지 transform/overflow clipping에서 분리.
- Container에 viewport 기준 max-height 및 flex column.
- Header/Footer는 flex-shrink 0, Body만 min-height 0 / overflow-y auto.
- Footer 우측 정렬, 버튼 텍스트 nowrap, 좁은 화면에서는 footer wrap.
- 기존 checkbox의 16px 크기 재사용.

Chromium에서 1440×900, 1280×720, 800×500, 390×640, 640×360, 320×240을 검증했습니다. 640×360은 1280×720 화면의 200% zoom에 해당하는 유효 CSS viewport 검증이며 실제 OS별 브라우저 확대 동작 자체를 자동화한 것은 아닙니다. Body를 끝까지 스크롤해도 Footer 위치와 저장·취소 버튼이 유지되고 텍스트가 잘리지 않습니다.

[640×360 검증 이미지](assets/exception-modal-640x360.png)

## 17. 실제 xwechat_files 처리 결과

로컬에 운영 DLP JSONL이 없어 운영 사용자/경로의 실제 제외 건수를 확인하지 못했습니다. 개인 경로를 기본 Rule이나 코드에 하드코딩하지 않았습니다. 합성 파일 경로로 과거 이벤트 제외/복원과 Count/FTS 반영을 검증했습니다. 원본 DLP 정책이나 수집 원본은 변경하지 않았습니다.

## 18. 기존 vs 신규 Event Set

독립 reference는 최적화 전 `6e829db`의 `_search_filter` SQL 의미를 기준으로 합니다. 필드 결합 LIKE/사용자 Alias/AND/Source 조건으로 전체 reference 집합을 구하고 새 Group/상세 cursor를 모두 순회한 집합과 비교했습니다. 과거 UI의 Group당 100개 전송 제한을 전체 결과 제한으로 간주하지 않았습니다.

6개 Source, 6,600 Event, 120 Group에서 사용자명/User ID/Hostname/IP/Email/키워드/사용자+키워드/부분문자열/Source/필드 경계 문구/전체 조회 12개 조건 모두:

`Missing Event=0`, `Unexpected Event=0`.

추가 1개 표시 예외 테스트에서는 차이가 정확히 의도한 DLP 경로의 제외 Event뿐임을 확인했습니다. 운영 사용자 원본 데이터의 집합 비교를 수행했다고 주장하지 않습니다.

[검색 집합 비교 수치](timeline-event-set-comparison-20261204.json)

## 19. 100K / 500K / 1M 성능

실행: `.venv/bin/python scripts/benchmark_timeline.py`

별도 임시 DB에 각 규모를 실제 적재했습니다. 아래는 합성 데이터/로컬 측정이며 다른 테스트와 공유한 CPU/I/O의 영향을 포함합니다. 일반 운영 데이터와 같은 성능을 보장하는 수치는 아닙니다.

| Events | 전체 적재 | 기본 첫 페이지 | Group 조회 | Preview | Payload | 검색 SQL |
|---:|---:|---:|---:|---:|---:|---:|
| 100,000 | 27.5초 | 11.5ms | 1.7ms | 500 | 212,416 bytes | 4 |
| 500,000 | 152.3초 | 11.3ms | 2.1ms | 500 | 212,649 bytes | 4 |
| 1,000,000 | 407.3초 | 27.2ms | 8.1ms | 500 | 212,710 bytes | 4 |

| Events | mal | 사용자 + 인사 | IP 일부 + Source | HOST1 부분 | HOST777 |
|---:|---:|---:|---:|---:|---:|
| 100000 | 83.4ms | 276.3ms | 202.2ms | 275.5ms | 109.1ms |
| 500000 | 80.1ms | 1462.6ms | 306.2ms | 984.3ms | 450.6ms |
| 1000000 | 155.7ms | 3394.3ms | 505.0ms | 2590.2ms | 1568.2ms |

공통 확인: Group 최대 100, Preview 최대 5, RAW 미동봉, 상세 추가 20, cursor, RAW 단건, 증분 INSERT/REMOVE 후 총수, 초기화 후 재시작, 두 DB WAL 유지. SQL EXPLAIN에서 값 사전 B-tree/FTS virtual table/Group index 및 event_id-kind 연결 탐색을 확인했습니다.

DEBUG 성능 로그는 prepare/index/group/preview/count/RAW/identity/serialize/total, 반환 Group/Preview 수, payload byte, 검색 SQL 수 및 cursor_fetch_count를 유지합니다. Schema/Rule readiness 확인 SQL은 검색 connection의 query_count와 별도입니다. Identity의 조회 시 계산은 없어 정상 query의 identity_ms는 0입니다.

[상세 측정 및 EXPLAIN](timeline-final-benchmark-20261204.json)

## 20. Regression 결과 / 적용

최종 전체 로컬 테스트: **1,391 passed / 3 skipped / 1 failed**. 기존 실패는 `test_settings_service.py::test_scheduler_runs_every_target_then_index`의 테스트 더블 `ScheduledIndex.mode` 누락입니다. Interval이나 Scheduler 정책을 변경해 우회하지 않았습니다. 이후 Writer registry/VACUUM 조정 및 FTS 정리 보완은 관련 테스트를 다시 실행했습니다.

Timeline 사용자/키워드/AND/Source/Group/상세/RAW/Excel(7개 sheet), Sensitive Files, 기존 사용자·부서 예외, Firewall Path Analysis/Refresh/Diff/체크박스 및 브라우저 상태 테스트를 실행했습니다. Firewall의 기존 세 항목은 main에 이미 있으므로 재구현하지 않고 회귀 검증했습니다.

TypeScript typecheck, production build, Python compileall 및 diff 검사를 통과했습니다. Python/npm 의존성 추가는 없습니다. 운영 API 호출은 하지 않았습니다.

배포 시 Backend/Indexer 등 프로세스가 같은 수정본을 사용하도록 재시작해야 하며, 첫 시작의 Schema 5 초기화/Migration 완료 후 API가 준비됩니다. Frontend 변경은 production build에 포함해야 합니다. 이번 작업에서는 commit/push/PR 생성은 하지 않았습니다.
