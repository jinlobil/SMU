# Sophos Outbound 첨부파일 Data Lake 연동

## 확인한 원본 Query와 수정 원인

`Query/Queries.txt:1200`의 **Find Emails with Attachments (Data Lake)**는 `xdr_xge_att_data`에서 timestamp, client_ip, subject, envelope_sender, envelope_recipient, `name file_name`, size, `checksum checksum_sha256`를 선택한다. 같은 파일의 **Find Emails with a specific Attachment - SHA256 (Data Lake)** (`:1181`)에는 mime_message_id와 **x_sophos_email_id**도 명시되어 있다. 두 실제 정의를 대조해 필드명을 확정했다. Saved Query 원문은 수정하지 않았다.

기존 `xdr_xge_events`에 attachments 배열이 없는 것은 정상이다. 기존 Current 경로가 MailScreen을 직접 읽어서 빠진 것이 아니라, 첨부 테이블 수집이 없고 공통 Normalizer가 attachment=null을 저장하고 있었다. 이번 작업은 그 누락을 구현한다. 확인되지 않은 upstream attachments JSON 필드는 사용하지 않는다.

## 수집/저장 흐름

1. 기존 Outbound Refresh가 `xdr_xge_events`를 조회한다. SQL의 OUTBOUND 조건 및 로컬의 strip/casefold 방향 검사를 유지한다.
2. 같은 SophosClient와 기존 XDR query runner로 `xdr_xge_att_data`를 별도 조회한다. 저장소 Query에서 확인한 필드를 선택하고 KST 날짜 범위, pageSize=2000/cursor, 제한된 retry/backoff, bounded polling을 재사용한다. SQL에 임의 LIMIT이나 추정 필드를 추가하지 않는다.
3. normalize_outbound가 exact x_sophos_email_id로 첨부 행을 메시지에 연결한다. 명시적 OUTBOUND 이벤트가 없는 ID, 빈 ID, 빈 파일명은 파일 생성 대상이 아니다. MIME ID나 유사한 ID로 대체 연결하지 않는다.
4. 원본 메일 이벤트, 원본 첨부 행, 정규화 메시지 세 파일을 모두 staging한 후 원본 두 파일 → 정규화 파일 순서로 저장한다. 중간 API/정규화/serialization/replace 실패 시 이전 파일들을 유지/복원한다. 강제 전원 종료까지 포함한 세 파일 간 DB 수준 atomic transaction을 보장하는 것은 아니다.

캐시:

- `cache/sophos_outbound_raw/YYYY-MM-DD.json`: 기존 원본 메일 이벤트.
- `cache/sophos_outbound_attachments/YYYY-MM-DD.json`: 새 원본 첨부 Query 행.
- `cache/sophos_outbound/YYYY-MM-DD.json`: 기존 canonical 메시지 + 내부 `attachmentFiles` 목록, 기존 `attachment` 표시 문자열.

`attachmentFiles`는 SMU 내부 정규화 필드다. Sophos 응답에 해당 배열이 있다고 가정하지 않는다. Raw 첨부 캐시를 별도 메일 source로 indexing하지 않는다. 기존 normalized source 변경을 기존 Fetcher/Smart/Full indexing이 소비한다. Refresh 결과에 attachmentPath/attachmentRows/attachmentPages만 추가한다. 기존 path/rawPath/pages 등은 유지한다.

## 필드/표시 매핑

| Data Lake 필드 | 사용 |
|---|---|
| x_sophos_email_id | 메시지 exact join, 파일 identity |
| file_name (`name` alias) | 실제 파일명, path 표시, 확장자 추출 |
| size | 원본 size의 정수값; 누락/비정상이면 null, message_size_kb로 추정하지 않음 |
| checksum_sha256 (`checksum` alias) | 파일 SHA256, dedup identity |
| timestamp/client_ip | RAW 진단 metadata 보존 |
| subject/envelope_sender/envelope_recipient | 원본 첨부 metadata 보존 |
| mime_message_id | RAW 보존; fallback join에는 사용하지 않음 |
| 공통 canonical senderName/dept | 기존 Directory/Endpoint/Exception identity resolver 재사용 |
| 공통 canonical date/sendResult/subject | Timeline과 같은 메일 기준 시간/상태/제목 |

Sensitive Files에 attachmentId/messageId/subject/senderEmail/receiver/size/sha256/extension을 보존하며, RAW에는 해당 첨부와 관련 메일 원본이 있다. 기존 화면 디자인/컬럼을 바꾸지 않았다. 첨부파일명 문자열을 MailScreen 확장자 regex로 다시 해석하지 않는다. 실제 파일 3개면 파일 단위 3건이며, 기존 keyword 분류에 맞지 않는 Outbound 파일도 `미분류`로 보존한다. DLP 분류는 유지한다. 첨부가 없거나 이름이 없는 메일에는 파일명을 생성하지 않는다.

## 중복과 공통 Normalization

- 메일 이벤트는 기존처럼 x_sophos_email_id로 그룹화한다. ACCEPTED/DELIVERY_ATTEMPT 여러 건이 있어도 메시지 하나다.
- 첨부 key는 `(x_sophos_email_id, 실제 파일명, checksum, size)`다. 수신자별/시간별 동일 첨부 metadata 행은 하나로 합친다. 같은 이름이라도 checksum/size가 다르면 별개다.
- key의 SHA256로 안정적인 내부 attachmentId를 만든다. 같은 메일 재수집 시 append 중복이 생기지 않는다. 다른 메일의 같은 파일명은 다른 ID로 유지한다. 첨부 checksum이나 size가 없는 경우 값을 만들어내지 않는다. 동일 ID/이름/누락 metadata만으로 구분 불가능한 원본 행을 임의로 서로 다른 파일로 만들지 않는다.
- Sensitive file_records와 IndexService의 dedupe key도 같은 attachmentId를 사용하므로 기존 filename/user만의 latest key가 서로 다른 메일을 합치지 않는다.
- Timeline, Outbound list, Sensitive, Export는 동일 공통 Normalizer → TransferService를 이용한다. 조회/상세/Export에서 Sophos API를 호출하지 않는다.

## 이벤트 표시 예외와 Legacy

규칙 저장은 계속 설정 JSON만 갱신한다. Sensitive는 현재 파일의 path/첨부 metadata만 판정하므로 메일 RAW 안의 다른 첨부가 매칭됐다고 형제 파일 전체를 숨기지 않는다. Timeline 메일 이벤트는 기존 메시지 단위다. DLP/Outbound source 분리를 유지한다.

MailScreen 원본 및 명시적 Legacy 경로는 보존한다. Current가 Legacy로 fallback하지 않으며 첨부 데이터가 비어도 예전 MailScreen attach를 가져오지 않는다. 기존 인덱스의 source 경계도 유지한다.

## 기존 날짜 반영 및 운영 확인

첨부 테이블을 아직 수집하지 않은 과거 캐시만으로는 첨부를 만들 수 없다. 필요한 날짜에 기존 Outbound 최신화를 수행하고 기존 indexing을 반영하면 된다. 화면 조회 시 자동으로 재수집하거나 별도 Full Reindex를 시작하지 않는다. Tenant의 xdr_xge_att_data 조회 권한/보관 기간, 실제 cursor totals 및 KST 날짜 경계에서 이벤트·첨부의 도착 시각 차이는 운영에서 확인한다. 임의 lookback, MIME fallback 또는 다른 메일에 첨부 배분을 추가하지 않았다.

## 변경 파일

- backend/clients/sophos.py
- backend/services/refresh.py
- backend/services/sophos_outbound.py
- backend/services/sensitive.py
- backend/services/indexing.py
- backend/services/event_display_exceptions.py
- tests/test_sophos_outbound_flow.py
- tests/test_sophos_attachment_data.py
- docs/sophos-current-outbound.md
- docs/dlp-query-filter-and-sophos-sensitive-20261207.md (후속 안내)
- docs/sophos-outbound-attachment-data-20261207.md

## 테스트

Saved Query 필드 대조, 첨부 query KST 범위·cursor·429 retry·poll timeout, exact ID/방향 검증, inbound/orphan/missing ID/빈 이름 제외, 반복 이벤트·수신자 중복 제거, 3첨부→3파일, 다른 메시지의 같은 파일명 유지, identity/Timeline 시간 일치, RAW 상세/파일별 표시 예외, 재수집 중복 없음, 조회 시 API 금지, 3개 캐시 rollback을 검증했다. 운영 AWS/Sophos 호출은 수행하지 않았다.

- 관련 최종 테스트: **101 passed**.
- 전체 로컬 테스트: **1,432 passed / 3 skipped / 1 failed** (228.01초). 실패는 기존 main에서도 확인한 `test_scheduler_runs_every_target_then_index`의 test double `ScheduledIndex.mode` 누락이다. 무관한 Scheduler 코드는 수정하지 않았다. 전체 실행 후 size의 정수형 float 호환 처리와 8개 size 케이스를 추가하여 위 관련 101개를 다시 검증했다.
- 기존 Timeline/Export/DLP 표시 예외/Indexing 회귀도 전체 실행에 포함했다. UI 파일은 변경하지 않았다.
- `git diff --check` 통과. 추가 dependency 없음. 운영 API를 호출하지 않고 로컬/mock 테스트로 검증했다.
