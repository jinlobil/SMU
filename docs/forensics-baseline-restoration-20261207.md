# Forensics 원복 및 View Filter 전환

기준: `6e829db30a45dba03857c1fa749eb68a1b0d5c43`. 최신 main에서 파일별로 복구했으며, 일괄 revert나 과거 커밋 checkout은 하지 않았다.

## 1. 기준 대비 유지한 변경

- Sophos Data Lake Outbound/첨부파일 수집·Cache·메일 연결을 유지했다. Refresh/Client/Transfer 계층은 이번 작업에서 변경하지 않았다.
- 민감정보 인덱스 조회 실패는 명시적 오류로 반환한다. 화면 조회 시 조용히 전체 Cache 분류로 넘어가지 않는다.
- 기존 v6 분리 RAW 인덱스를 읽는 경우 read-only ATTACH와 TEMP VIEW만 사용한다. 영속 스키마/행/메타데이터를 변경하지 않는다.
- 전체 Excel Export는 화면의 그룹당 100행 제한과 별도로 전체 매칭 행을 읽는다. 기준 파일의 중복 메서드 때문에 전체 Export가 100행으로 잘리던 부분만 바로잡았다.
- 요청별 read connection은 명시적으로 닫는다.

## 2. 제거한 구조

- `TimelineStore`, Timeline Initialization Job, startup migration/remap, identity_stamp/mtime 기반 remap, Group/Summary/identity FTS·집계 쓰기 경로.
- Sensitive Display Index 및 records/paths/metadata 생성·조회·materialization 경로.
- Sensitive `ROW_NUMBER`, `affected`, `visible_candidates`, 표시 예외에 따른 전체/카테고리 Count 재계산.
- 별도 Count Job, cursor/detail API, SQL 상시 tracing·성능 측정 미들웨어 및 폐기된 벤치마크 스크립트.
- 제거된 구조 전용 테스트는 기준 버전 테스트 및 현재 View Filter/재시작 회귀 테스트로 교체했다. Scheduler/설정 modal/viewport 관련 UI 테스트는 보존했다.

기존 DB에 위 과거 보조 테이블이 남아 있어도 읽거나 수정·삭제하지 않는다. 정상적인 명시적 Full Index는 원래 대표 테이블을 생성한다.

## 3. Sophos 첨부파일 선택 이식

`566b9bbc`의 `backend/services/sensitive.py` 파일별 첨부 생성/공개 메타데이터와 `backend/services/indexing.py`의 attachmentId dedupe key만 이식했다. Display Exception 연계는 가져오지 않았다.

`xdr_xge_att_data` → `x_sophos_email_id`의 OUTBOUND 이벤트 연결, 실제 filename/size/SHA256/extension/attachmentId/messageId/subject/sender/receiver 및 `cache/sophos_outbound_attachments/YYYY-MM-DD.json`은 현재 main의 Client/Refresh/Transfer 구현을 그대로 사용한다. 같은 이름의 다른 메일 첨부는 별도 attachmentId로 남는다. API는 Refresh에서만 호출한다.

## 4. 표시 예외

저장/삭제 API는 기존 JSON 파일만 수정한다. Backend의 미사용 matcher도 제거하여 설정 저장 기능만 남겼다. 새 `useDisplayExceptions`는 설정을 한 번 읽고, 현재 받은 행의 경로만 exact/contains/path_prefix/wildcard로 비교한다. Source/화면/Enabled 조건을 유지한다. 저장 알림 또는 화면 focus에서 규칙만 갱신하며, Timeline/Sensitive 결과 재조회·Count 요청은 하지 않는다.

숨겨진 행 대신 과거 후보를 가져오지 않는다. 원본 Group Count/Category Count/전체 Count/페이지 수는 그대로다. 예외 삭제 시 현재 로드된 원본 행은 즉시 다시 보인다. Outbound 첨부는 해당 파일 경로만 비교하고 sibling 첨부 RAW로 다른 파일을 숨기지 않는다. Excel은 원본 데이터를 유지한다.

## 5. 시작/재시작 및 기존 인덱스

Lifespan에서 Timeline 서비스를 호출하거나 초기화 Job을 생성하지 않는다. 정상 기존 인덱스는 작은 스키마 metadata 확인만으로 READY이며, users/endpoints/organizations/user_groups/예외 JSON의 mtime 변화는 인덱스 재처리를 유발하지 않는다.

**적용 시 주의:** v6 분리 RAW 인덱스는 즉시 조회·상세·RAW·Excel 읽기가 가능하지만 기준 버전 증분 writer의 스키마와 다르다. 이 DB에 대한 다음 증분 쓰기는 명시적으로 실패한다. Config의 기존 Timeline 전체 인덱싱을 사용자가 한 번 실행하면 기준 스키마가 생성되고 이후 증분 처리를 사용할 수 있다. 시작/조회 중 자동 변환이나 Full Index는 하지 않는다. 정상 구형 인덱스에는 이 작업이 필요 없다.

## 6. 작은 로컬 API 응답 확인

DLP 1개, Outbound 첨부 2개, Site 1개의 기능 fixture로 실제 FastAPI route/TestClient를 사용했다. Files의 전체/A/B Category × DLP/Outbound/동시 Source, 검색 포함 9회 HTTP 응답:

`5.436, 2.634, 2.598, 3.554, 2.044, 1.998, 2.245, 1.913, 1.935 ms`

이는 로컬 기능 fixture 수치이며 운영 Cache에서의 체감 성능을 입증하지 않는다. 운영 DB는 제공되지 않았고 운영 네트워크/API 호출은 하지 않았다. 100K/500K/1M 데이터·장시간 벤치마크는 실행하지 않았다.

## 7. 확인 결과

- Timeline/Sensitive/인덱싱/Export/Sophos 관련 로컬 테스트: 113 passed (1.21초).
- Chromium Timeline View Filter 숨김·복원·상세·RAW: 1 passed (2.31초).
- Chromium Sensitive Files View Filter 숨김·복원·원본 Count 유지·메일별 같은 이름 파일 구분: 1 passed (2.61초).
- 원본 DB 파일 hash가 예외 저장/삭제 및 조회 전후 동일함을 확인했다.
- Lifespan 2회 및 신규 TimelineService 2회로 startup 재구축/Job 생성 없음, 기존 Index READY, RAW 읽기 및 DB 불변을 확인했다.
- 실제 프런트엔드 matcher의 Source/Enabled/screen/4가지 matching 및 sibling 첨부 격리를 직접 실행했다.
- TypeScript typecheck 및 production build 통과. 전체 테스트 수집 1,378개는 오류 없이 완료했다. 전체 테스트·대규모 벤치마크는 재실행하지 않았다.

화면/메뉴/체크박스/상세/RAW/Excel은 기준 UI를 사용한다. Firewall/Detection/XDR/Email/Scheduler/Learner 코드는 원복 대상에 포함하지 않았다.
