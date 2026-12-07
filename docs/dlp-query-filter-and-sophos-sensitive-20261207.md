# DLP 조회 시 표시 예외 및 Sophos Outbound 점검 (2026-12-07)

후속: 아래 첨부 schema 대기 사항은 Saved Query 확인 후 `xdr_xge_att_data` 수집으로 구현했다. 현재 구현은 [후속 보고서](sophos-outbound-attachment-data-20261207.md)를 참조한다. 아래 분석은 당시 확인 결과로 보존한다.

## 이벤트 표시 예외: 기존 구현 확인

`save_display_exception()`은 Timeline writer lock을 획득한 상태에서 설정 저장 후 `EventDisplayExceptionService.reconcile()` 완료를 기다렸다. 삭제 API도 같은 경로였다.

1. Timeline: paths 인덱스 등에서 영향받는 기존 이벤트를 찾고 `visible`을 UPDATE했다. 원본 Timeline 이벤트/RAW를 DELETE하지는 않았고 FTS도 이 경로에서는 재생성하지 않았다. 바뀐 Group 및 Summary Count는 동기적으로 재집계했다.
2. Sensitive Files: 보존 후보 테이블의 `visible`을 UPDATE하고 기존 표시 테이블 행을 DELETE/INSERT하여 최신 표시 후보를 다시 선택했다. 초기 후보 테이블이 없으면 기존 표시 테이블을 읽어 초기화하는 경로도 있었다.
3. Full/Incremental Reindex Job을 시작하는 구현은 아니었다. 별도 Background Job도 없었다. 다만 저장 요청 안에서 기존 레코드 재처리를 동기적으로 수행했다. 일반 Sensitive 조회에서도 reconcile을 호출했다.
4. 모달의 `반영 중...`은 저장 API 응답을 기다리는 상태였다. API의 Timeline writer lock 대기, 후보 검색/표시 갱신, Group/Summary 및 Sensitive materialization 완료 대기가 코드상 원인이다. 특히 migration writer가 오래 실행되면 저장도 같은 lock에서 기다릴 수 있었다. 운영별 소요 시간의 세부 분해는 당시 로그만으로 측정할 수 없다.

## 수정 후 저장과 조회

5. 저장/수정/삭제는 기존 설정 서비스 lock과 JSON atomic 저장만 사용한다. Timeline lock, 인덱스 SQL, Reindex, Job, reconcile 호출을 제거했다. 모달은 저장 성공 후 닫히고 다음 조회부터 적용된다는 문구를 표시한다. 저장 중 문구도 `저장 중...`이다.
6. Timeline: 요청 시작 시 규칙을 한 번 읽어 DisplayFilter를 구성한다. paths 인덱스를 이용한 NOT EXISTS 조건과 공통 Matcher를 Group membership, preview, detail pagination, Count, export query에 동일하게 적용한다. 현재 사용자/키워드/source 조건과 함께 필터링하며 RAW를 조회해서 판정하지 않는다. 규칙 version을 cursor query key에 포함해 규칙 변경 전 cursor의 혼합 사용을 거부한다.
7. Sensitive Files: 읽기 전용 connection에서 보존 후보 테이블을 읽고 공통 Matcher로 제외한 뒤 dedupe key별 최신 표시 후보를 선택한다. 기존 후보 테이블이 없는 과거 인덱스도 읽기 전용으로 조회한다. 조회 시 schema 생성이나 인덱스 migration/reconcile은 하지 않는다. 캐시 조회 fallback도 같은 Matcher를 사용한다.
8. Count: Timeline Event/Group Count와 각 Group의 Count는 동일 predicate를 적용한다. 전부 제외된 Group은 membership에서 사라진다. 필터가 적용되는 Group은 기존 정적 count를 정확한 값처럼 보여주지 않고 기존 Count 작업 결과를 사용한다. Sensitive total/categoryCounts/list에도 동일 필터 및 dedupe 조건을 적용한다. 정적 DB Group/Summary는 규칙 저장 때문에 갱신하지 않는다.
9. 과거 레코드도 즉시 숨겨진다. 과거 구현의 visible=0을 조회 조건으로 사용하지 않는다. 과거 Timeline Group catalog에서 빠진 그룹은 이벤트 인덱스 기반 읽기 query로 처리한다. 새 정상 full indexing에서 만들어진 완전한 catalog는 기존 빠른 경로를 사용한다. 이 구분을 위해 정상 indexing 시에만 metadata를 기록하며 규칙 저장/조회 시 복구 write를 하지 않는다.
10. 비활성화/삭제 다음 조회에서 과거 행이 즉시 보인다. Sensitive는 과거에 숨겨졌던 보존 후보도 읽으므로 최신 행이 제외되면 같은 파일의 이전 표시 가능 행을 선택하고, 해제하면 최신 행을 다시 선택한다. 규칙이 켜진 상태에서 일반 source indexing을 실행해도 모든 후보를 저장하므로 나중에 해제할 수 있다. 원본 데이터가 애초에 누락된 과거 인덱스의 행을 새로 만들어내는 기능은 아니다.

## Matching 및 성능

Exact / Contains / Path Prefix / Wildcard, 대소문자·Windows separator 정규화를 유지한다. 규칙을 요청당 한 번 읽고 정규화·regex compile한다. 이벤트별 설정 파일 I/O나 별도 장기 대형 메모리 캐시는 없다. 공통 Matcher는 DLP/File 매핑을 유지하며 추가 요청에 따라 Outbound Mail source도 명시적으로 선택할 수 있게 했다. 기존 DLP 규칙이 자동으로 메일에 적용되지는 않는다. 기존 모달의 select/style을 사용했다.

2만 Timeline 이벤트 로컬 샘플 측정: 규칙 없음 20,000건, 검색 374.81ms / Count 78.49ms; Contains 필터 적용 10,000건, 검색 333.35ms / Count 113.04ms. 이는 로컬 fixture의 단일 실행이며 운영 규모 성능 보장이나 보편적인 개선 비율은 아니다. 규칙이 많고 조회 대상이 넓으면 matching/filtered Count 비용이 증가한다.

## Sophos Outbound: 전수 확인 결과

1. 기존 Sensitive Files Current 수집원은 이미 `cache/sophos_outbound/YYYY-MM-DD.json`이었다. `_transfer_records('outbound')` → `TransferService._collect_outbound()`이며 Timeline도 같은 collector를 쓴다. 캐시가 비어도 MailScreen으로 fallback하지 않는다.
2. MailScreen parser 잔재: Sensitive의 `extract_attachment_names()`는 과거 MailScreen 문자열 형식 및 확장자 목록을 처리한다. 하지만 현재 Sophos Normalizer는 **attachment=None을 고정 저장**한다. 따라서 이 문자열 parser 이전에 이미 첨부 정보가 없으며, Legacy 디렉터리를 직접 읽기 때문에 안 나오는 문제가 아니다.
3. 현재 흐름: SophosClient XDR OUTBOUND query → 원본 `sophos_outbound_raw` → 공통 `normalize_outbound` → `sophos_outbound` → 공통 TransferService → Timeline/Sensitive/Report/Export/Indexing. 이 흐름은 유지했다. 실제 XDR SQL에는 첨부파일 필드가 없으므로 필드명을 추측하여 SQL이나 parser를 추가하지 않았다.
4. 실제 확인된 필드: timestamp/event_time/client_ip/direction/subject/envelope_sender/header_from/envelope_recipient/header_to/event_type/event_details/reason/reason_list/mime_message_id/x_sophos_email_id/message_size_kb. 이 중 header_from/header_to와 size는 SQL alias다. 현재 파일명·확장자·파일 크기 필드는 없다. message_size_kb는 메일 전체 크기이므로 첨부파일 크기로 쓰지 않는다.
5. 첨부 추출은 실제 응답 schema 확인 대기다. 사용자가 제공해야 할 최소 자료는 첨부가 포함된 Sophos Outbound 이벤트 한 건의 마스킹 JSON 또는 실제 필드 정의다. 첨부 없는 메일에 파일명/개수/확장자를 추정하지 않는다. **실제 첨부 3개 → Sensitive 3건 end-to-end는 아직 구현/검증 완료가 아니다.**
6. 기존 공통 Normalizer는 x_sophos_email_id로 여러 ACCEPTED/DELIVERY_ATTEMPT 이벤트를 한 메시지로 묶는다. MIME ID가 같다는 이유로 다른 Sophos ID를 합치지 않는다. 안정적 ID가 없는 데이터는 무리하게 병합하지 않는 기존 정책을 유지했다. 첨부 단위 dedup key는 실제 첨부 필드를 확인한 뒤 정해야 한다.
7. 사용자 mapping은 기존 `_enrich_outbound()`의 EmailSecurityService directory identity, Endpoint department context, ExceptionService.finalize 및 Sensitive의 기존 user mapping을 유지한다. 별도 hardcoded email/name mapping을 추가하지 않았다.
8. 방향은 명시된 direction을 strip/casefold하여 outbound만 허용한다. normalizer와 Current collector에서 명시적 inbound가 섞여도 제외한다. SQL에서 이미 OUTBOUND로 수집되어 direction을 저장하지 않았던 구 Current cache/fixture는 호환성을 유지한다. normalized message에는 OUTBOUND direction을 보존한다.
9. Indexing Source는 이미 sophos_outbound다. mailscreen source는 과거 파생 인덱스 정리/보존 metadata로만 인식하며 신규 Current 이벤트를 수집하지 않는다. Current Timeline/Sensitive 읽기에서 source_file이 cache/mailscreen 경로인 과거 파생 행도 제외하도록 보완했다. 원본이나 해당 인덱스 행은 이 조회 처리 때문에 삭제하지 않는다. 출처 metadata가 없는 행을 Legacy라고 추정하지 않는다.
10. 남겨 둔 Legacy: `TransferService._collect_outbound_legacy`, Refresh의 explicit legacy entry, `legacy_collectors` MailScreenClient, ENV/Integration 지원, 별도 구 desktop 코드. Timeline `legacy_raw_map`의 MailScreen 접근은 과거 RAW migration recovery용이다. `legacy_report.load_mailscreen_by_range`는 현 ReportService에서 Sophos canonical collector를 renderer 구 필드명으로 어댑트하는 이름이다. Dashboard/EventListIndex는 기존 Current source guard를 사용한다. 이 호환/보존 코드를 무작정 삭제하지 않았다.

## 변경 파일

- backend/app.py
- backend/services/event_display_exceptions.py
- backend/services/timeline_store.py
- backend/services/sensitive.py
- backend/services/sensitive_display_index.py
- backend/services/sophos_outbound.py
- backend/services/transfers.py
- frontend/src/components/EventDisplayExceptions.tsx
- tests/test_dlp_query_display_filter.py
- tests/test_sophos_outbound_flow.py
- tests/test_timeline_cursor_store.py
- tests/test_timeline_event_set_parity.py
- tests/test_timeline_ui_browser.py
- docs/dlp-query-filter-and-sophos-sensitive-20261207.md

## 검증

- DLP/Outbound/Sensitive/Timeline/startup/IndexService 관련 최종 회귀: **92 passed**.
- 저장/수정/비활성화/삭제 전후 세 DB의 SQL dump와 원본 JSONL이 동일함을 검증했다. Timeline writer lock과 Sensitive SQLite write transaction을 유지한 상태에서도 설정 API가 1초 이내 응답한다. 규칙 API에서 Index/Job 객체에 접근하면 테스트가 실패하도록 했다.
- Exact/Contains/Prefix/Wildcard, 복수 사용자 경로, 과거/신규 레코드, 전부 숨겨진 그룹, count, cursor 변경, legacy visible=0, 이전 Sensitive 후보 복원, source/screen 구분, request당 규칙 1회 읽기, cache scan 금지, export 일치, Legacy Current 제외 및 direction 대소문자를 검증했다.
- 실제 Sophos/AWS 운영 API는 호출하지 않았다. 첨부 필드 부재로 첨부 추출 기능 완료를 주장하지 않는다.
- 전체 로컬 테스트: **1,420 passed / 3 skipped / 1 failed** (231.01초). 실패는 이전 main에서도 확인한 `test_scheduler_runs_every_target_then_index` test double의 `ScheduledIndex.mode` 누락이다. 무관한 Scheduler 동작/테스트는 수정하지 않았다. 전체 실행 후 NULL 출처 처리와 출처를 Legacy로 추정하지 않는 테스트를 추가하여 위 관련 92개를 다시 검증했다.
- 실제 Chromium UI 테스트: **11 passed**. TypeScript 검사 / Vite production build 통과 (기존 bundle 크기 경고).
- `git diff --check` 통과. 추가 Python/Node dependency 없음.

실제 Sophos 첨부 schema 확인은 대기 중이다. 첨부파일 추출 미구현 사항은 PR 범위와 구분한다.
