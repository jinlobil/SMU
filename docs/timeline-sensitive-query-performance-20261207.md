# Timeline / Sensitive Files 조회 경로 개선 보고서

2026-12-07. 기준 main: `a646ba0` (PR #359 merge). 두 요청을 함께 반영했다. 구현은 현재 작업 브랜치에 있으며 아직 커밋·푸시하지 않았다.

## 검증 범위와 수치 출처

개발 환경에는 운영 `cache/index/timeline_index.db`, `app_cache.db`가 제공되지 않았다. 따라서 운영 PC에서 실제로 어떤 SQLite 오류가 났는지 단정하지 않는다. 코드에서 확인한 실행 경로와 재현한 실패 조건을 구분해 아래에 기록했다. 성능은 **합성 데이터**의 로컬 측정이다. 예시 이름 `황현준`도 가상의 directory/계정/호스트에 연결한 fixture이며 실제 사용자 데이터를 조회한 것이 아니다.

재개 이전 `/tmp` 원본 산출물은 환경 재시작으로 없어졌다. 대화에 남은 실제 tool 결과에서 Before, 500K/1M After, 브라우저 측정 및 Event Set 비교 수치를 복원했다. 재개 후 100K Timeline과 100K Sensitive 데이터는 현재 코드로 다시 측정했다. [수치 및 출처 JSON](benchmarks/query-performance-20261207.json)에 이를 구분했다. Backend와 브라우저는 서로 다른 실행이며 단일 실행의 OS cache/공유 CPU 부하를 통제한 통계 평균이 아니다. 운영 성능 보장이나 서로 다른 규모 사이의 비례 성능으로 해석하지 않는다.

## A. Timeline: 요청한 16개 항목

### 1–3. 기존 호출 순서와 병렬/순차 여부

기존 Frontend는 Group API를 await한 뒤 Group/Preview state를 갱신하고 `void count(...)`로 Count Job 하나를 시작했다. Count는 Group 요청과 **동시에 시작하지 않았지만**, Count를 await한 뒤 Group을 그리는 구조나 첫 렌더링 앞의 Promise.all barrier는 아니었다.

기존 Count Job은 전체 Event/Group Count와 현재 페이지의 Group별 Count를 같은 작업에서 처리했다. 페이지 추가 때도 Group별 Count 작업을 다시 등록했다. 내부 SQL은 순차 실행됐다.

수정 후 최초 검색은 Group API, Event Count Job, Group Count Job을 독립적으로 시작한다. Group+Preview 도착 즉시 렌더링하고 검색 버튼을 복원한다. Count는 각자 끝날 때 숫자만 갱신하며 결과 도착 순서가 뒤집혀도 보존한다. 추가 페이지는 새 전체 Count Job을 만들지 않는다. Count 완료/실패 및 화면 이동 후 복귀가 Group 재조회나 결과 초기화를 유발하지 않는다.

### 4–6. 실제 병목, Group Count와 Preview

Count가 첫 Group 응답을 직접 기다리게 하지는 않았다. 다만 기존 Group은 시간/source/event만으로 묶여 서로 다른 사용자가 섞였으므로 사용자 검색 시 저장된 전체 Group count를 사용할 수 없었다. API가 count=null을 보내 카드가 별도 Count Job을 기다렸다.

기존 Group별 Count는 하나의 GROUP BY SQL이었고, Preview 역시 UNION ALL을 사용하는 **한 번의 배치 SQL**이었다. SQL을 Group마다 100번 호출하는 N+1은 아니었다. 문제는 Preview의 각 분기에서 같은 Identity 후보 집합을 반복 평가하고, 기존 `(group_id, visible, time, event_id)` 인덱스에서 visible 조건을 제거한 뒤 정렬/제한을 효율적으로 수행하지 못한 점이었다. Count는 넓은 Source 이벤트 범위를 조회하며 Identity를 반복 판정했다.

수정한 Schema v6:

- Identity 입력이 같은 이벤트끼리 그룹화해 일반 Identity 검색의 Group count가 정확한 사전 집계값이 되게 했다. 원래 Event ID와 RAW reference는 유지한다. 서로 다른 Identity가 섞였던 Group은 분리되므로 전체 Group 수/ID는 바뀔 수 있다.
- `timeline_groups`의 count/start_time/latest_time/identity/current와 Identity value→Group 매핑을 indexing 시 구성한다.
- Identity 전용 value/FTS dictionary를 두어 일반 Keyword용 전체 value catalog를 사용자 검색에 재탐색하지 않는다. 직접 value lookup과 alias lookup을 우선 사용하며, 기존 substring 검색은 작은 Identity dictionary의 trigram 경로로 보존한다.
- `(group_id, time DESC, event_id DESC)` 인덱스로 Preview 6행(표시 5 + cursor 확인 1)을 seek한다. Group 선택에서 검증한 Identity를 각 Preview 분기에서 다시 해석하지 않는다.
- 일반 Identity 검색은 카드 count를 사전 집계에서 즉시 반환한다. **임의 Keyword/조회 시 표시 예외**는 미리 집계할 수 없으므로, 정확성을 위해 현재 페이지의 선택된 Group에 한정한 배치 집계 1개가 추가된다. Group별 SQL/Job을 만들거나 카드에 계산 중을 표시하지 않는다. 필터 없는 전체 count를 필터 결과 count로 위장하지 않는다.

### 7–8. Backend / Event Loop / SQLite

Search, Group detail, RAW는 FastAPI의 기존 동기 `def` route여서 AnyIO worker thread에서 SQLite를 실행했다. `async def` 안에서 긴 SQLite 작업을 직접 실행하던 구조는 아니었다. 이 정책을 유지한다. 전체 Count는 기존 JobManager의 별도 thread를 사용하고 새 Worker Architecture를 만들지 않았다.

요청별 읽기 전용 connection/transaction을 사용하며 global connection/cursor를 공유하지 않는다. Timeline WAL, writer lock, 5초 busy timeout, rollback/finally close 정책을 유지한다. reader는 writer lock을 잡지 않는다. 초기화/Schema v5→v6 migration은 기존 전용 Background Initialization Job에서 수행하며 FastAPI startup을 기다리게 하지 않는다. 마이그레이션 완료 전 Timeline만 준비 중 상태이고 health 및 다른 API는 사용 가능하다.

### 9–10. Strategy와 실제 SQL 수

일반적인 정확한 이름/ID/Email/Hostname/IP가 Identity field/dictionary와 일치하면 `strategy=identity`, substring이면 `partial_index`, 일반 Keyword는 `fts`로 기록한다. alias/field 검색과 부분 검색을 유지하기 위해 dictionary trigram 경로가 사용될 수 있지만 이벤트 전체를 LOWER/LIKE로 검색하지 않는다. IP가 peer/summary에만 있는 경우는 기존과 같이 Keyword 검색 대상이며, 존재하지 않는 Identity 관계를 만들어내지 않는다.

합성 `황현준`, 전체 Source, Keyword 없음, 첫 100 Group/Preview 500개 기준:

- 검색 데이터 SQL: Before 5 / After 5. 10개와 100개 Group에서 SQL 수가 같음을 테스트했다.
- After 첫 페이지의 connection setup/PRAGMA/BEGIN/준비 확인까지 포함한 실제 SQL: 12개.
- After 독립 Event/Group Count Job은 각각 9개(connection setup 포함). Count는 별도 요청/작업이며 Page의 12개와 혼동하지 않는다. 세 작업을 합하면 30개로 일정하다. 여기서 SQL 수는 애플리케이션의 상위 문장 기준이며 SQLite FTS가 내부 trace에 comment 형태로 표시하는 문장은 제외한다. 단순 statement 수 감소가 성능 개선의 원인은 아니다.
- `resolved_ids=5`는 이 fixture의 alias 집합 결과이지 운영 사용자의 고정 숫자가 아니다.

### 11–14. Before / After 실제 측정

100개 Group + 각 5개 Preview, 같은 생성 규칙과 조건. 단위 ms. Count 열은 backend count 메서드의 전체 wall time으로, Before의 공유 Event/Group SQL과 현재 페이지 Group Count를 포함한다. Before의 개별 Event/Group SQL 시간을 따로 측정한 것으로 주장하지 않는다.

| Event 수 | 첫 Backend 응답 Before | After | Backend Count Before | After |
|---:|---:|---:|---:|---:|
| 100,000 | 371.894 | 17.553 | 491.242 | 10.779 |
| 500,000 | 2579.267 | 23.200 | 3139.004 | 11.698 |
| 1,083,145 | 5712.037 | 34.938 | 8934.064 | 10.800 |

실제 Chromium / Uvicorn / 저장소 route 정의 및 build bundle, 1,083,145건:

| 조회 클릭 이후 | Before ms | After ms |
|---|---:|---:|
| 첫 Group DOM 및 다음 animation frame | 5303.5 | 127.1 |
| Event Count 화면 갱신 | 13268.7 | 381.0 |
| Group Count 화면 갱신 | 13268.7 | 383.0 |

Before는 Count 한 작업이 두 숫자를 같이 갱신했으므로 두 완료 시간이 같다. After는 독립 작업이다. backend SQL 자체 시간과 화면의 polling/render 시간을 분리했다. 별도의 ASGI middleware는 buffer 없이 실제 첫 body send(`first_response_sent`) 및 최종 payload byte 수를 기록한다. 브라우저는 검색 시작과 첫 Group render의 Performance mark/measure도 남긴다.

`identity_ms`, `group_query_ms`, `preview_query_ms`, `group_serialize_ms`, `first_response_ms`, `event_count_ms`, `group_count_ms`, data/all SQL count, payload_bytes를 기록한다. 서비스 내부 JSON 크기 추정과 ASGI 실제 전송 byte 로그의 범위를 구분한다.

### 15–16. 파일/회귀 및 배포

파일 목록과 전체 결과는 C절에 있다. 기존 독립 reference SQL과 모든 cursor/detail page의 Event Set을 이름/ID/Email/Hostname/IP Keyword/일반 Keyword/사용자+Keyword/부분 검색/Source filter에서 비교했다. 1M+ snapshot의 사용자 검색도 별도로 비교했다: expected=10,832, actual=10,832, Missing=0, Unexpected=0. 새 Group 구분으로 Group 수는 바뀔 수 있지만 이벤트 누락/추가는 허용하지 않았다.

최초 배포 시 v6 Background migration이 필요하다. 대용량에서는 시간이 걸리며 이 비용을 검색 시간에서 숨겨 측정한 것으로 주장하지 않는다. 최초 1M+ 합성 v5→v6 전환은 구현 중 한 실행에서 약 427.8초였고, 추가 dictionary 구성은 별도 짧은 단계다. 운영 시간 보장값이 아니다. Source Cache를 지우지 않으며 migration 실패/중단 시 transaction을 rollback한다.

## B. Sensitive Files: 요청한 15개 항목

### 1–5. Cache 직접 검색의 원인/DB·Schema/오류

기존 `query()`는 DB 미존재, table 미존재 또는 `_query_index()`의 `except sqlite3.Error: return None`이면 곧바로 모든 선택 Source의 원본을 읽었다. 파일명 분류/Identity/예외/Dedup/정렬 후 50건을 잘랐다. detail도 Index 조회 결과가 없으면 Cache 전체를 재검색할 수 있었다.

또한 Frontend dataSource의 초기값은 빈 문자열인데 sqlite-index가 아닌 모든 상태를 `캐시 직접 검색`으로 표시했다. 최초 loading 중에도 total=0이었다. 따라서 그 문구만으로 실제 fallback 실행을 확정할 수 없었다.

개발 workspace에 운영 DB가 없어 운영 장애를 index_missing/lock/schema 오류 중 하나로 단정할 수 없다. 새 코드는 다음을 구분해 재현/로그/응답한다: index_missing, table_missing, schema_mismatch, index_corrupt, database_locked, query_error, invalid_record. SQLite code/type과 Source를 기록하며 전체 exception/원문 JSON은 내보내지 않는다.

기존 app_cache.db에는 Sensitive 소유의 강제 numeric Schema version 규약이 없었다. user_version=0인 legacy라도 필요한 column shape가 맞으면 호환한다. 없는 version 불일치를 만들어 Migration이 필요하다고 하지 않는다. `GET /api/sensitive/{kind}/status`는 읽기 전용의 짧은 구조 확인이며, 실제 Source별 row/query 상태는 조회 응답의 sourceStatus로 구분한다. 빈 정상 인덱스는 0건일 수 있고, 인덱스 사용 불가는 total=null이다.

### 6–8. DLP / Sophos Outbound 실제 흐름과 장애 격리

정상 조회는 Index→filter/count/page다. 오류가 나도 **기본 요청은 Cache Scan을 하지 않는다**. sourceStatus, partial, readiness, mode와 원인을 반환한다. Source 한쪽의 잘못된 record/query 때문에 실패하면 Source별 Index query로 격리해 정상 Source의 결과와 Count는 유지한다. DB 파일 자체가 없거나 손상되면 같은 DB를 공유하는 두 Source 모두 사용 불가로 보고한다. 물리 DB 손상을 한 Source만의 오류라고 위장하지 않는다.

DLP와 Outbound는 기존 normal indexing 결과를 읽는다. Sophos xdr_xge_att_data→exact x_sophos_email_id→OUTBOUND 연결은 유지하며 조회 시 Sophos를 호출하지 않는다. Outbound가 비어 있다는 이유만으로 DLP까지 재분류하지 않는다.

일반 조회의 full row window/dedup 반복도 줄였다. 정상 full indexing에서 미필터 최신 표시 테이블의 완성 marker를 같은 transaction에 저장한다. 규칙이 없거나 해당 Source에 적용되지 않으면 그 표시 테이블을 바로 읽는다. 기존 marker 없는 인덱스나 적용 중인 표시 예외는 보존 후보 테이블의 SQL 호환 경로를 사용한다. 이 경로도 **Index 조회**이며 원본 Cache Scan이 아니다. 구 인덱스의 fast marker가 없으면 기존 `scope=app` 인덱싱 Job으로 빠른 materialized 경로를 만들 수 있다.

### 9–10. 표시 예외와 Source별 복구

규칙은 요청당 한 번 읽어 공통 Matcher를 재사용한다. 후보 경로가 저장된 인덱스에서는 전체 record JSON을 매번 파싱하지 않고 `sensitive_display_paths`와 동일 Matcher를 사용한다. 후보/필터/window 결과를 하나의 배치 SQL에서 total/categoryCounts/page가 공유하므로 동일 후보 평가를 세 번 반복하지 않는다. 경로 인덱스가 없는 legacy 형태는 JSON 호환 경로를 유지한다. 규칙 저장 때문에 인덱스를 재작성하거나 Job을 시작하지 않는다. 필터 후 최신 표시 후보를 고르고 동일 조건을 total/categoryCounts/list에 적용한다.

원본은 사용자가 `원본 데이터로 복구 조회`를 명시적으로 선택했을 때(`recovery=true`)만 실패한 Source에 한해 읽는다. 복구 중임을 화면/로그에 표시하고 첫 페이지만 제공한다. 복구 모드의 다음 페이지마다 전체 분류를 반복하지 않는다. 페이지 조회는 Index 재구축 후 사용한다. 복구 Source 하나의 원본 파싱이 실패해도 다른 Source 결과는 유지하며 recovery_failed를 기록한다.

정상 Index가 요청 사이에 복구됐다면 recovery=true 요청도 실제 Index mode로 보고한다. 요청 의도와 실제 fallback 실행을 혼동하지 않는다.

### Index 필드 감사

물리 테이블은 dedupe_key/source/category/event_time/search_text/record_json/source_file이며 후보 원본은 sensitive_display_records에 보존한다. API 필드는 JSON에서 꺼낸다.

| 요청 항목 | 실제 저장/출처 |
|---|---|
| source, event 식별 | source, 안정적인 후보 id; 원 시스템 event_id를 임의 생성하지 않음 |
| 파일명/경로 | name/path, legacy filename/display_filename 호환 |
| user/department/time | user/dept/time(event_time), 기존 resolver 결과 |
| category/keyword | category/keywords |
| Outbound 확장자/size/hash | extension/size/sha256, 실제 Data Lake 파일 metadata |
| mail ID | messageId/attachmentId, 원본 Sophos ID는 RAW에도 보존 |
| 원본에 없는 user_id 또는 DLP hash algorithm | 만들어 채우지 않음; 알려진 원본 값은 RAW에 유지 |

### 11–13. 조회 시간과 fallback 비교

합성 총 100K(DLP 80K + Sophos 첨부 20K), 첫 50개. Before는 기존 completed Index, After는 같은 생성 규칙의 정상 app indexing 완료 후 측정했다. 재개 전/후는 서로 다른 환경 실행이므로 부하 통제된 통계 개선율로 보지 않는다. 단위 ms.

| Source | 후보 수 | Index Before | Index After | 명시적 복구 After |
|---|---:|---:|---:|---:|
| DLP | 80,000 | 927.079 | 117.543 | 4594.752 |
| Outbound Mail | 20,000 | 411.261 | 129.890 | 1541.448 |
| DLP, Outbound Mail | 100,000 | 858.828 | 244.309 | 6142.743 |

표시 예외 1개가 활성화된 DLP 80K(비매칭 Contains 규칙)도 별도로 재측정했다. 이번 재개 중 추가 보완 전 4,041.193ms → 경로 인덱스/단일 배치 보완 후 1,050.389ms였고 total=80,000, 반환 50건으로 동일했다. 적용 중인 규칙은 여전히 후보 평가 비용이 필요하며 규칙 없는 fast path의 시간과 같다고 보장하지 않는다.

Before의 자동 Cache Scan은 DLP 5,555.585ms, Outbound 1,933.688ms였다. 정상 Index path에는 원본 scan/classification/identity 재구성 시간이 발생하지 않는다. 추가 scan timings은 명시적 복구를 측정한 값이며 새 정상 기본 경로가 아니다. scan 시간에는 기존 Transfer normalization이 포함되고, 분류/Identity/예외/Dedup/Python sort의 측정 구간을 분리한다. SQL 안에서 수행하는 정렬/후보 선택 비용은 index_query_ms에 포함되며 Python phase가 0이라고 SQL 작업까지 0이라는 뜻은 아니다.

화면은 최초 `인덱스 조회 중`, Count 미확정이면 `계산 중`/`확인 필요`다. 실제 응답 전 Cache mode나 총 0건을 확정하지 않는다. 재구축은 기존 `/api/jobs/index`의 `scope=app`을 사용하며 query/startup 안에서 동기 실행하지 않는다. 첫 생성도 CREATE와 record 반영을 같은 write transaction에 넣어 중간 빈 table을 완료된 인덱스로 노출하지 않는다. 정상 legacy 데이터가 있는 경우 재구축 중에는 기존 committed snapshot을 읽거나 잠금 상태를 빠르게 표시한다. Sensitive read busy timeout은 250ms, 준비 probe는 50ms다. writer timeout을 늘리는 방식은 사용하지 않았다.

### 14–15. 변경 파일 및 검증

아래 C절 참조. DLP-only / Outbound-only / 두 Source, 건강한 Index에서 Cache 접근 금지, missing/corrupt/schema/table/lock 재현, 한 Source 손상 시 부분 결과, recovery 실패 격리, Index와 Cache Event Set 일치, 표시 예외 query-only, 실제 FastAPI worker와 health 동시 응답, initial UI/독립 Count/모달 기존 동작을 검증했다.

## C. 변경 파일 및 최종 검증 기록

- backend/app.py
- backend/services/timeline.py
- backend/services/timeline_store.py
- backend/services/timeline_http.py (실제 응답 전송 timing)
- backend/services/sensitive.py
- backend/services/sensitive_display_index.py
- backend/services/indexing.py
- frontend/src/pages/TimelinePage.tsx
- frontend/src/pages/SensitivePage.tsx
- tests/test_query_performance_contracts.py
- tests/test_dlp_query_display_filter.py (기존 v5 fixture의 명시적 upgrade 경계)
- tests/test_sensitive_service.py (일반 pagination은 실제 Index, 복구 test는 명시적 선택)
- tests/test_timeline_ui_browser.py
- scripts/benchmark_query_performance.py
- scripts/benchmark_query_browser.py
- scripts/benchmark_sensitive_query.py
- docs/timeline-sensitive-query-performance-20261207.md
- docs/benchmarks/query-performance-20261207.json

검증:

- 재개 이전 전체: **1,453 passed / 3 skipped / 1 failed** (216.55초).
- 실패는 기존 main에서도 확인한 `test_scheduler_runs_every_target_then_index`의 test double `ScheduledIndex.mode` 누락이다. 이 작업에서 무관한 Scheduler 코드를 수정하지 않았다.
- 기존 독립 reference 및 새 계약/예외 재검증: 24개 parity 관련 테스트 통과. 1M+ Event Set 비교도 Missing=0 / Unexpected=0.
- 실제 Chromium UI: **13 passed** (39.24초). 두 Count 선행 시작/한 Count 실패/즉시 카드 숫자/초기 Sensitive 상태/명시적 복구 및 복구 pagination 제한 포함.
- 재개 후 최종 관련 회귀: **106 passed** (5.43초). 재개 후 보완한 recovery Source 실패 격리 포함.
- 현재 코드 최종 전체: **1,456 passed / 3 skipped / 1 failed** (197.59초). 실패는 위와 동일한 기존 Scheduler test double 오류이며 새 실패는 없다.
- TypeScript typecheck: 재개 후 통과. Production build: 재개 후 재실행 통과(기존 chunk 크기 경고만 있음). git diff --check 통과.
- 운영 API 호출 없음. 추가 Python/npm dependency 없음. Launcher/Watchdog/AWS/Excel layout은 수정하지 않았다.

재현 script는 `--code`로 Before worktree 또는 현재 code를 선택한다. Timeline은 `--phase before`로 synthetic v5 dataset을 만들고, v5 snapshot을 백업한 뒤 `--phase after`에서 같은 dataset을 upgrade/조회한다. 새 코드만 독립 측정하려면 `--phase after --build --sizes 100000`을 사용한다. Browser script는 각 code와 맞는 frontend dist 및 schema snapshot을 명시한다. Sensitive script는 `--phase before`, 후속 `--phase after`; cache를 새로 만들려면 `--build-data`를 사용할 수 있다. 모든 DB/Cache는 별도의 synthetic data directory에 생성한다. 운영 Cache를 benchmark 대상으로 지정하지 않는다.
