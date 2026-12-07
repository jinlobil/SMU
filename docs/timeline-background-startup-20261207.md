# Timeline 초기화와 Backend 기동 분리 (2026-12-07)

## 1. 확인한 원인

기존 FastAPI lifespan에서 `await asyncio.to_thread(timeline_service.initialize)`를 끝낸 뒤에만 `yield`했다. 작업을 thread로 옮겨도 **완료를 await하면 ASGI startup은 끝나지 않는다**. Schema migration, RAW 이전, FTS 생성, identity 재매핑, 그룹/요약 생성이 완료될 때까지 Uvicorn은 요청을 받지 못했다. 제공한 Windows 로그의 `Waiting for application startup`과 Frontend proxy ECONNREFUSED가 이 경로와 일치한다.

운영 로그에는 세부 migration 단계가 없어 그중 어떤 단계가 6분 이상 걸렸는지는 확정할 수 없다. 이번 변경은 기동 차단을 제거하고 다음 운영 실행에서 실제 병목을 구별할 단계별 로그를 추가한다.

## 2. 기존 Startup 흐름

모듈 서비스 구성 → lifespan → Timeline initialize **완료 대기** → Watchdog/Scheduler 시작 → yield → Uvicorn 요청 수신.

## 3. 변경 Startup 흐름

모듈 서비스 구성 → lifespan → 짧은 read-only schema/파일/metadata 확인 → Timeline 상태 등록 → Watchdog/Scheduler 시작 → 초기화 작업 예약 → yield → Uvicorn 요청 수신. Timeline 준비는 별도 job thread에서 진행한다. 이미 최신 schema/metadata/WAL이면 추가 작업 없이 READY다.

Startup probe는 Cache 이벤트를 읽거나 FTS를 구성하지 않는다. SQLite probe busy timeout은 50ms다. 일반 Store connection의 busy timeout 5초는 늘리지 않았다. 운영 모듈 import·다른 서비스 자체의 소요 시간까지 50ms로 보장하는 의미는 아니다.

## 4. Migration 실행 위치

`TimelineInitialization._run()` → `TimelineStore.initialize()`에서 실행한다. 일반 검색/RAW/Count, Scheduler의 증분 indexing은 migration을 시작하지 않는다. 기존 명시적 관리용 full rebuild는 유지하며 동일 writer lock을 사용한다.

## 5. Initialization Job

기존 JobManager에 `timeline-initialization` 작업을 등록한다. coordinator lock과 active flag로 중복 요청을 같은 job으로 합친다. 작업 중 재시도 버튼/API를 눌러도 새 migration writer를 만들지 않는다. 성공 후 READY 요청은 새 작업을 만들지 않는다. 실패 후 명시적 retry만 새 작업을 만든다. 프로세스 재시작 시 schema를 다시 확인한다.

종료 시 취소 신호를 보내고 SQLite progress handler 및 처리 건수 callback이 이를 확인한다. 트랜잭션 rollback/finally close를 유지한다. 실제 프로세스 강제 종료 테스트에서도 미완료 migration이 재시작 후 복구되는 것을 확인했다.

## 6. 상태/API/UI

상태: INITIALIZING / MIGRATING / REINDEXING / READY / FAILED.

`GET /api/timeline/status`는 메모리 상태를 반환한다. `POST /api/jobs/timeline-initialize`는 초기화/명시적 재시도를 등록하며 202와 상태·job_id를 반환한다. 응답에 현재/목표 schema version, 실제 stage, 처리 건수, 알려진 전체 건수, 오류 단계/종류가 포함된다. 전체 건수를 모르는 Cache scan 등은 null이며 가짜 퍼센트를 만들지 않는다.

Timeline 화면은 기존 progress/status/button class를 사용한다. 준비 중 조회·Excel 요청을 막고 상태를 polling한다. FAILED에서는 재시도 버튼을 제공한다. 준비 완료가 기존 검색을 임의로 재실행하지 않는다. 기존 결과/session/navigation은 보존한다.

## 7. Health

`/api/health`의 기존 `data.status=ok`를 유지하고 독립된 `data.timeline` 상태를 추가한다. health에서 Timeline DB를 열거나 migration을 시작하지 않는다. Timeline 준비 실패를 Backend 전체 unhealthy로 바꾸지 않는다. Launcher/Watchdog 복구 정책은 변경하지 않았다.

## 8. Journal Mode

기존 Search/RAW WAL을 유지한다. WAL 설정은 initialization/full rebuild의 명시적 setup에서만 수행한다. 검색 connection마다 journal mode를 변경하지 않는다. RAW는 기존처럼 별도 connection으로 저장한다.

## 9. Connection / Lock

기존 process/thread 공용 TimelineWriterLock을 유지한다. writer는 직렬화하고 reader는 읽기 전용 connection/transaction을 사용한다. Search/RAW connection은 setup 실패·취소·예외에도 finally에서 닫고 write 실패 시 rollback한다. RAW commit 이후 Search reference를 publish하는 기존 순서를 유지한다. 초기화 오류는 Timeline FAILED로 격리하며 기존 source Cache를 삭제하지 않는다.

## 10. ensure()

`ensure()`는 readiness만 검사한다. coordinator가 READY가 아니면 TimelineUnavailable → Timeline API 503 `TIMELINE_NOT_READY`다. schema 미준비에서도 migrate/initialize를 호출하지 않는다. IndexService의 기존 initialize 호출을 readiness 검사로 바꿔 Scheduler가 독립 migration을 시작하지 않게 했다. 준비 전 indexing은 명시적 not-ready로 실패하고 manifest를 성공으로 publish하지 않는다.

## 11. 로그

Startup: probe 시간, 현재/목표 version, 준비 필요 사유, 작업 예약, backend startup continue/complete.

작업: journals / migration / schema / fts / cache_scan / identity / events / groups / summaries / validation / metadata / identity_remap / display_rules / commit / complete 단계, 실제 처리 건수/알려진 전체 건수, 경과 초. RAW·FTS는 이벤트 처리 pass에 포함되며 화면에도 함께 표시한다. 실패는 마지막 단계·exception type·SQLite error code를 공개 상태에 남기고 traceback은 서버 로그에 남긴다.

예:

```text
Timeline startup: current_version=0 target_version=5 migration_required=True reason=schema_version ...; backend startup will continue
Timeline startup: initialization job scheduled job_id=...
Timeline initialization: stage=events processed=1000 total=2000 elapsed_seconds=...
Timeline initialization: stage=groups processed=None total=None elapsed_seconds=...
Timeline initialization: complete elapsed_seconds=...
```

## 12. Migration 중 API 검증

실제 app.py route/lifespan 정의를 사용하고 운영 수집기는 test double로 교체했다. 초기화를 Event로 멈춘 상태에서 health/theme/dashboard/detection은 200, Timeline 검색/RAW만 503임을 확인했다. 8개 thread의 혼합 요청도 같은 결과다. 초기화 실패/SQLite 손상에서도 Backend API는 정상이다.

실제 TCP Uvicorn + Vite proxy 테스트에서 초기화 완료 전 `/api/health`, theme이 200이고 Timeline만 503, 완료 후 Timeline이 200이었다. 운영 AWS/Sophos 호출은 수행하지 않았다.

## 13. Lock / 중단 회귀

별도 connection으로 legacy DB의 BEGIN EXCLUSIVE를 유지해도 Backend startup은 1초 이내 완료되고 health/theme이 응답한다. lock 해제 뒤 초기화가 완료된다. 기존 Timeline Store/IndexService/endpoint 회귀 테스트도 통과했다. migration과 신규 reindex 각각 1,000건 시점에 subprocess를 강제 종료한 뒤 재시작하여 2,000건 복구 및 migration 임시 테이블 잔존 없음을 검증했다.

## 14. 측정/테스트

로컬 mock Uvicorn TCP 통합 테스트에서 **Timeline 작업을 멈춰 둔 상태의 서버 요청 수신 준비 시간: 0.046초**. 이는 Windows 운영 대용량 데이터 전체의 cold start 측정값이 아니라 테스트 fixture ASGI 앱의 값이다. startup probe와 초기화 세부 시간은 운영 로그에서 각각 확인할 수 있다.

- 관련 Python Store/IndexService/endpoint/startup 테스트: **48 passed**.
- SQLite 동시 reader/writer·journal/lock 회귀: **8 passed**.
- 실제 Chromium Timeline UI 회귀: **11 passed**.
- TypeScript typecheck / Vite production build: 통과 (기존 bundle 크기 경고).
- 전체 로컬 테스트 실행: **1,397 passed, 7 skipped, 1 failed** (215.05초). 실패는 기존 `tests/test_settings_service.py::test_scheduler_runs_every_target_then_index`의 test double `ScheduledIndex.mode` 누락에 의한 AttributeError로, 이전 main에서도 확인한 실패다. 해당 테스트/무관한 Scheduler 동작은 변경하지 않았다. 전체 실행 후 추가한 손상 DB/UI 상태 테스트와 최종 stage 진단 변경은 위 관련 48개 및 브라우저 11개 실행에서 다시 검증했다. 전체 테스트가 모두 통과했다고 보고하지 않는다.

## 15. 변경 파일

- `backend/app.py`
- `backend/services/timeline_initialization.py` (신규 coordinator)
- `backend/services/timeline_store.py`
- `backend/services/indexing.py`
- `frontend/src/pages/TimelinePage.tsx`
- `tests/test_timeline_initialization.py` (신규)
- `tests/test_timeline_startup.py`
- `tests/test_timeline_ui_browser.py`
- `docs/timeline-background-startup-20261207.md`

추가 dependency 없음. 운영 AWS/Sophos 호출 없이 로컬 검증만 수행했다.
