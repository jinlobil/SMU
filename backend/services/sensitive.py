import ast
import hashlib
import json
import re
import sqlite3
import logging
import time
from contextlib import closing
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from backend.services.endpoints import load_json_list, normalize_key
from backend.services.transfers import TransferService
from backend.services.content import ContentService
from backend.services.event_display_exceptions import EventDisplayExceptionService,DisplayFilter


FILE_CATEGORIES = {
    "이직 / 취업": ["이력서", "resume", "자기소개서", "포트폴리오", "경력기술서", "입사지원"],
    "개인 증빙 / 금융": ["신분증", "주민등록", "운전면허", "여권", "통장사본", "계좌번호", "급여명세서", "연말정산"],
    "계약 / 법무": ["계약서", "사업자등록증", "채권", "변제계획서"],
    "메신저 수신 파일": ["kakaotalk", "카카오톡 받은 파일", "nateon", "wechat", "telegram", "discord"],
    "개인 사진 / 영상": ["개인사진", "가족사진", "웨딩사진", "증명사진", "셀카", "selfie", "여행사진"],
    "비용 / 정산": ["영수증", "비용정산", "법카", "receipt", "invoice"],
}
SITE_CATEGORIES = {
    "개인 클라우드 / 파일전송": ["drive.google.com", "dropbox.com", "onedrive.live.com", "wetransfer.com", "send-anywhere.com", "mega.nz"],
    "원격접속 / 파일전송 도구": ["teamviewer.com", "anydesk.com", "rustdesk.com", "winscp.net", "filezilla-project.org", "ngrok.com"],
    "금융 / 가상자산": ["kbstar.com", "shinhan.com", "wooribank.com", "upbit.com", "bithumb.com", "binance.com", "coinbase.com"],
    "채용 / 이직": ["saramin.co.kr", "jobkorea.co.kr", "wanted.co.kr", "linkedin.com", "jobplanet.co.kr"],
    "문서 변환 / PDF 도구": ["ilovepdf.com", "smallpdf.com", "pdf24.org", "convertio.co", "cloudconvert.com"],
    "SNS / 커뮤니티": ["instagram.com", "facebook.com", "x.com", "twitter.com", "tiktok.com", "discord.com", "telegram.org"],
}
URL_PATTERN = re.compile(r"(?:https?://)?(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})(?:[/\w?&=.%+#:@~-]*)?", re.IGNORECASE)
MAILSCREEN_ATTACHMENT_EXTENSIONS = (
    "docx", "doc", "xlsx", "xls", "pptx", "ppt", "jpeg", "jpg", "pdf", "txt", "csv",
    "png", "heic", "gif", "bmp", "zip", "7z", "rar", "alz", "egg", "ai", "psd", "mp4",
    "mov", "avi", "eml", "msg",
)


def normalized_identity(value: Any) -> str:
    """Normalize values used by the desktop sensitive-data dedupe rules."""
    return " ".join(str(value or "").split()).casefold()


def extract_attachment_names(value: Any) -> list[str]:
    """Port the desktop MailScreen attachment parser; an empty field is not a file."""
    text = str(value or "").strip()
    if not text or text.casefold() == "none":
        return []
    extensions = "|".join(re.escape(extension) for extension in MAILSCREEN_ATTACHMENT_EXTENSIONS)
    pattern = re.compile(rf"([^,;|\n]+?\.(?:{extensions}))(?:\s*\([^)]*\))*", re.IGNORECASE)
    names: list[str] = []
    for match in pattern.finditer(text):
        name = re.sub(r"\s*\(\s*[\d,.]+\s*(?:B|K|KB|M|MB|G|GB|T|TB)\s*\)\s*$", "", match.group(1), flags=re.IGNORECASE).strip(" ,;|")
        if name and name not in names:
            names.append(name)
    return names


def legacy_specs(project_root: Path, variable_name: str, fallback: dict[str, list[str]]) -> dict[str, list[str]]:
    source_path = project_root / "uimain_window.py"
    if not source_path.exists():
        return fallback

    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    result = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == variable_name for target in node.targets):
            try:
                result = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                continue
    if not isinstance(result, list):
        return fallback

    specs: dict[str, list[str]] = {}
    for item in result:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        category, keywords = item
        if isinstance(keywords, list):
            specs[str(category)] = [str(keyword) for keyword in keywords]
    return specs or fallback


log=logging.getLogger('smu.sensitive.performance')


class SensitiveIndexUnavailable(RuntimeError):
    def __init__(self,reason,exc=None):
        super().__init__('Sensitive 인덱스를 사용할 수 없습니다: '+reason)
        self.reason=reason;self.error_type=type(exc).__name__ if exc else None
        self.sqlite_code=getattr(exc,'sqlite_errorcode',None)


def index_error(exc):
    code=getattr(exc,'sqlite_errorcode',0) or 0
    if code&255 in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED):return SensitiveIndexUnavailable('database_locked',exc)
    if code&255 in (sqlite3.SQLITE_CORRUPT,sqlite3.SQLITE_NOTADB):return SensitiveIndexUnavailable('index_corrupt',exc)
    return SensitiveIndexUnavailable('query_error',exc)


class SensitiveService:
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.transfers = TransferService(project_root)
        self.content = ContentService(project_root)

    @property
    def file_categories(self) -> dict[str, list[str]]:
        return self.content.specs("files")

    @property
    def site_categories(self) -> dict[str, list[str]]:
        return self.content.specs("sites")

    @property
    def index_path(self) -> Path:
        return self.project_root / "cache" / "index" / "app_cache.db"

    def _display_query(self,connection,kind,sources,matcher=None):
        """Read existing candidates, filter, then choose the latest visible duplicate."""
        table="sensitive_files_index" if kind=="files" else "sensitive_sites_index"
        if matcher is None:matcher=DisplayFilter(EventDisplayExceptionService(self.project_root).list(),'sensitive')
        targets={rule[-1] for rule in matcher.rules}
        def excluded(source,text):
            if ('DLP' if source=='File' else source) not in targets:return False
            before=time.perf_counter()
            try:return matcher.record_excluded(source,json.loads(text))
            finally:matcher.elapsed_ms=getattr(matcher,'elapsed_ms',0.0)+(time.perf_counter()-before)*1000
        connection.create_function('display_record_excluded',2,excluded,deterministic=True)
        def excluded_path(path,source):
            if ('DLP' if source=='File' else source) not in targets:return False
            before=time.perf_counter()
            try:return matcher.matches_path(path,source)
            finally:matcher.elapsed_ms=getattr(matcher,'elapsed_ms',0.0)+(time.perf_counter()-before)*1000
        connection.create_function('display_path_excluded',2,excluded_path,deterministic=True)
        has_candidates=connection.execute("SELECT 1 FROM sqlite_master WHERE name='sensitive_display_records'").fetchone()
        initialized=connection.execute("SELECT 1 FROM sqlite_master WHERE name='sensitive_display_metadata'").fetchone()
        if initialized:initialized=connection.execute("SELECT 1 FROM sensitive_display_metadata WHERE key='initialized'").fetchone()
        applicable=bool(matcher) and (sources is None or any(rule[-1] in {'DLP' if source=='File' else source for source in sources} for rule in matcher.rules))
        guard=" AND NOT display_record_excluded(source,record_json)" if kind=='files' and applicable else ''
        current=" AND (source<>'Outbound Mail' OR instr('/'||lower(replace(COALESCE(source_file,''),char(92),'/')),'/cache/mailscreen/')=0)"
        # A legacy index may have had its entire representative table removed by
        # the old persisted display filter. Recover only that empty catalog from
        # preserved indexed records; normal reads never window all candidates.
        if has_candidates and initialized and not connection.execute('SELECT 1 FROM '+table+' LIMIT 1').fetchone():
            source_guard='' if sources is None else ' AND source IN ('+','.join('?' for _ in sources)+')' if sources else ' AND 0'
            return f"WITH visible_candidates AS (SELECT r.*,ROW_NUMBER() OVER (PARTITION BY dedupe_key ORDER BY event_time DESC,record_id DESC) display_rank FROM sensitive_display_records r WHERE table_name=?{source_guard}{current}{guard}), display_rows AS (SELECT dedupe_key,source,json_extract(record_json,'$.category') category,event_time,lower(record_json) search_text,record_json FROM visible_candidates WHERE display_rank=1) ",'display_rows',[table,*sorted(sources or ())]
        # The materialized index is the normal read path, including older indexes
        # without a completion marker. Only keys hidden by active display rules
        # need their preserved alternatives considered at query time.
        if has_candidates and initialized and guard:
            source_guard='' if sources is None else ' AND source IN ('+','.join('?' for _ in sources)+')' if sources else ' AND 0'
            if connection.execute("SELECT 1 FROM sqlite_master WHERE name='sensitive_display_paths'").fetchone():
                hidden="EXISTS (SELECT 1 FROM sensitive_display_paths p WHERE p.table_name=r.table_name AND p.record_id=r.record_id AND display_path_excluded(p.path,r.source))"
            else:
                hidden="display_record_excluded(r.source,r.record_json)"
            query=f"WITH affected AS (SELECT DISTINCT r.dedupe_key FROM sensitive_display_records r WHERE table_name=?{source_guard}{current} AND {hidden}), visible_candidates AS (SELECT r.*,ROW_NUMBER() OVER (PARTITION BY dedupe_key ORDER BY event_time DESC,record_id DESC) display_rank FROM sensitive_display_records r WHERE table_name=?{source_guard}{current} AND dedupe_key IN (SELECT dedupe_key FROM affected) AND NOT {hidden}), display_rows AS (SELECT dedupe_key,source,category,event_time,search_text,record_json FROM {table} WHERE dedupe_key NOT IN (SELECT dedupe_key FROM affected){current} UNION ALL SELECT dedupe_key,source,json_extract(record_json,'$.category'),event_time,lower(record_json),record_json FROM visible_candidates WHERE display_rank=1) "
            return query,'display_rows',[table,*sorted(sources or ()),table,*sorted(sources or ())]
        # Read legacy indexes as they are; never migrate or write during a query.
        columns={row[1] for row in connection.execute('PRAGMA table_info('+table+')')}
        if 'source_file' not in columns:current=current.replace('source_file',"COALESCE(json_extract(record_json,'$.sourceFile'),'')")
        return f"WITH display_rows AS (SELECT * FROM {table} WHERE 1=1{current}{guard}) ",'display_rows',[]

    def _query_index(self, kind: str, category: str, keyword: str, sources: set[str], offset: int, limit: int, display_filter=None) -> dict[str, Any] | None:
        if not self.index_path.exists():
            raise SensitiveIndexUnavailable('index_missing')
        table = "sensitive_files_index" if kind == "files" else "sensitive_sites_index" if kind == "sites" else ""
        if not table:
            raise ValueError(f"Unsupported sensitive kind: {kind}")
        clauses = []
        params: list[Any] = []
        if sources:
            clauses.append(f"source IN ({','.join('?' for _ in sources)})")
            params.extend(sorted(sources))
        else:
            clauses.append("0 = 1")
        if category and category != "전체":
            clauses.append("category = ?")
            params.append(category)
        if keyword.strip():
            clauses.append("search_text LIKE ?")
            params.append(f"%{keyword.strip().lower()}%")
        where = " AND ".join(clauses) if clauses else "1 = 1"
        count_clauses = [clause for clause in clauses if clause != "category = ?"]
        count_params = list(params)
        if category and category != "전체":
            category_index = count_params.index(category)
            count_params.pop(category_index)
        count_where = " AND ".join(count_clauses) if count_clauses else "1 = 1"
        try:
            with closing(sqlite3.connect(self.index_path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.25)) as connection:
                connection.execute('PRAGMA query_only=ON');connection.execute('PRAGMA busy_timeout=250');connection.execute('BEGIN')
                table_exists = connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
                ).fetchone()
                if not table_exists:raise SensitiveIndexUnavailable('table_missing')
                columns={row[1] for row in connection.execute('PRAGMA table_info('+table+')')}
                if not {'dedupe_key','source','category','event_time','search_text','record_json'}<=columns:raise SensitiveIndexUnavailable('schema_mismatch')
                prefix,table,filter_params=self._display_query(connection,kind,sources,display_filter)
                if 'ROW_NUMBER()' in prefix:
                    # One statement shares filtering/dedup across counts and the page.
                    combined=connection.execute(prefix+f"SELECT 'total',NULL,CAST(COUNT(*) AS TEXT) FROM {table} WHERE {where} UNION ALL SELECT 'category',category,CAST(COUNT(*) AS TEXT) FROM {table} WHERE {count_where} GROUP BY category UNION ALL SELECT 'row',dedupe_key,record_json FROM (SELECT dedupe_key,record_json FROM {table} WHERE {where} ORDER BY event_time DESC,dedupe_key LIMIT ? OFFSET ?)",[*filter_params,*params,*count_params,*params,limit,offset]).fetchall()
                    total=next(int(value) for tag,_key,value in combined if tag=='total')
                    count_rows=[(key,int(value)) for tag,key,value in combined if tag=='category']
                    rows=[(key,value) for tag,key,value in combined if tag=='row']
                else:
                    total = int(connection.execute(prefix+f"SELECT COUNT(*) FROM {table} WHERE {where}", [*filter_params,*params]).fetchone()[0])
                    count_rows = connection.execute(
                        prefix+f"SELECT category, COUNT(*) FROM {table} WHERE {count_where} GROUP BY category",
                        [*filter_params,*count_params],
                    ).fetchall()
                    rows = connection.execute(
                        prefix+f"SELECT dedupe_key, record_json FROM {table} WHERE {where} ORDER BY event_time DESC,dedupe_key LIMIT ? OFFSET ?",
                        [*filter_params,*params, limit, offset],
                    ).fetchall()
        except sqlite3.Error as exc:raise index_error(exc) from None
        items = []
        for record_id, raw_json in rows:
            try:
                record = json.loads(raw_json)
            except (TypeError, json.JSONDecodeError) as exc:raise SensitiveIndexUnavailable('invalid_record',exc) from None
            if not isinstance(record,dict):raise SensitiveIndexUnavailable('invalid_record')
            raw = record.get("row") if isinstance(record.get("row"), dict) else record
            prefix = f"{kind[:-1]}-"
            stored_id = str(record.get("id") or record_id)
            item = {
                "id": stored_id if stored_id.startswith(prefix) else f"{prefix}{stored_id}",
                "source": str(record.get("source", "None")),
                "category": str(record.get("category", "None")),
                "keywords": record.get("keywords", []),
                "user": str(record.get("user", "None")),
                "dept": str(record.get("dept", "미분류")),
                # The desktop index uses event_time/display_filename/filename,
                # while the web index stores time/name/path.  Read both so an
                # index rebuilt by either application has the same API shape.
                "time": str(record.get("time") or record.get("event_time") or ""),
                "event": str(record.get("event", "None")),
                "raw": raw,
            }
            if kind == "files":
                item.update(
                    name=str(record.get("name") or record.get("display_filename") or record.get("filename") or "None"),
                    path=str(record.get("path") or record.get("filename") or "None"),
                )
            else:
                item.update(site=str(record.get("site", "None")), url=str(record.get("url") or record.get("destination") or "None"))
            if kind=='files' and item['source']=='Outbound Mail':
                item.update({key:record[key] for key in ('attachmentId','messageId','subject','senderEmail','receiver','size','sha256','extension') if key in record})
            items.append(item)
        return {
            "items": [{key: value for key, value in item.items() if key != "raw"} for item in items],
            "total": total,
            "offset": offset,
            "limit": limit,
            "categoryCounts": {str(name): int(count) for name, count in count_rows},
            "source": "sqlite-index",
        }

    def _index_detail(self, kind: str, record_id: str, sources=None) -> dict[str, Any] | None:
        if not self.index_path.exists():
            raise SensitiveIndexUnavailable('index_missing')
        table = "sensitive_files_index" if kind == "files" else "sensitive_sites_index" if kind == "sites" else ""
        if not table:
            raise ValueError(f"Unsupported sensitive kind: {kind}")
        prefix = f"{kind[:-1]}-"
        stripped_key = record_id[len(prefix):] if record_id.startswith(prefix) else record_id
        # Older desktop indexes store a bare dedupe key.  Early web indexes
        # stored the public, prefixed ID.  Accept both during migration.
        keys = tuple(dict.fromkeys((record_id, stripped_key)))
        try:
            with closing(sqlite3.connect(self.index_path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.25)) as connection:
                connection.execute('PRAGMA query_only=ON');connection.execute('PRAGMA busy_timeout=250');connection.execute('BEGIN')
                prefix,table,filter_params=self._display_query(connection,kind,sources)
                row = connection.execute(
                    prefix+f"SELECT record_json FROM {table} WHERE dedupe_key IN ({','.join('?' for _ in keys)}) "
                    "OR json_extract(record_json, '$.id') = ? LIMIT 1",
                    (*filter_params,*keys, record_id),
                ).fetchone()
        except sqlite3.Error as exc:raise index_error(exc) from None
        if not row:
            return None
        try:
            record = json.loads(row[0])
        except (TypeError, json.JSONDecodeError):
            return None
        return {"id": record_id, "raw": record.get("row", record), **record}

    @staticmethod
    def classify(text: str, specs: dict[str, list[str]]) -> tuple[str, list[str]] | None:
        lowered = text.lower()
        for category, keywords in specs.items():
            hits = sorted({keyword for keyword in keywords if keyword.lower() in lowered}, key=str.lower)
            if hits:
                return category, hits
        return None

    @staticmethod
    def bounds(records: list[Path]) -> tuple[date, date] | None:
        dates = []
        for path in records:
            match = re.search(r"\d{4}-\d{2}-\d{2}", path.name)
            if match:
                try:
                    dates.append(date.fromisoformat(match.group()))
                except ValueError:
                    pass
        return (min(dates), max(dates)) if dates else None

    def _transfer_records(self, kind: str, start: date | None = None, end: date | None = None, progress=None):
        directory = self.transfers.dlp_dir if kind == "dlp" else self.transfers.outbound_dir
        paths = list(directory.glob("*")) if directory.exists() else []
        bounds = (start, end) if start is not None and end is not None else self.bounds(paths)
        if bounds is None:
            return []
        collector = self.transfers._collect_dlp if kind == "dlp" else self.transfers._collect_outbound
        return collector(*bounds, progress=progress)[0]

    def _user_name_index(self) -> dict[str, str]:
        """Build the legacy-style login/e-mail/person ID to display-name map."""
        index: dict[str, str] = {}

        def add(name: Any, *aliases: Any) -> None:
            display = str(name or "").strip()
            if not display or normalized_identity(display) == "none":
                return
            for alias in (display, *aliases):
                text = str(alias or "").strip()
                variants = (text, text.split("\\")[-1], text.split("@", 1)[0])
                for variant in variants:
                    key = normalize_key(variant)
                    if key and (key not in index or re.search(r"[가-힣]", display)):
                        index[key] = display

        for endpoint in load_json_list(self.project_root / "cache" / "endpoints.json"):
            person = endpoint.get("associatedPerson") if isinstance(endpoint.get("associatedPerson"), dict) else {}
            add(person.get("name"), person.get("id"), person.get("viaLogin"))
        for user in load_json_list(self.project_root / "cache" / "users.json"):
            add(user.get("name"), user.get("id"), user.get("userId"), user.get("exchangeLogin"), user.get("email"))
        for department in load_json_list(self.project_root / "cache" / "user_groups.json"):
            users = department.get("users", [])
            if not isinstance(users, list):
                continue
            for user in users:
                if isinstance(user, dict):
                    add(user.get("name"), user.get("id"), user.get("userId"), user.get("email"), user.get("login"))
        return index

    @staticmethod
    def _display_user(index: dict[str, str], fallback: Any, *aliases: Any) -> str:
        for value in (fallback, *aliases):
            text = str(value or "").strip()
            for variant in (text, text.split("\\")[-1], text.split("@", 1)[0]):
                mapped = index.get(normalize_key(variant))
                if mapped:
                    return mapped
        return str(fallback or next((alias for alias in aliases if alias), "None"))

    def file_records(self, sources: set[str], start: date | None = None, end: date | None = None, progress=None, retain_all=False, metrics=None) -> list[dict[str, Any]]:
        candidates=[]
        matcher=DisplayFilter(EventDisplayExceptionService(self.project_root).list(),"sensitive")
        latest: dict[tuple[str, ...], dict[str, Any]] = {}
        identity_started=time.perf_counter();user_names = self._user_name_index()
        if metrics is not None:metrics['identity_ms']+=(time.perf_counter()-identity_started)*1000
        for source, kind in (("DLP", "dlp"), ("Outbound Mail", "outbound")):
            if source not in sources:
                continue
            scan_started=time.perf_counter()
            records = self._transfer_records(kind) if start is None and end is None and progress is None else self._transfer_records(kind, start, end, progress)
            if metrics is not None:metrics['dlp_scan_ms' if kind=='dlp' else 'outbound_scan_ms']+=(time.perf_counter()-scan_started)*1000
            if progress: progress(f"민감 파일 · {source} 원본 {len(records):,}건 분류 중")
            for record_index, (record_id, raw, row) in enumerate(records, 1):
                files=raw.get('attachmentFiles')
                if kind=='dlp':values=[(row['source'],None)]
                elif isinstance(files,list):values=[(file['file_name'],file) for file in files if isinstance(file,dict) and file.get('file_name')]
                elif raw.get('_messageKey'):values=[]  # Old Sophos cache had no attachment table data.
                else:values=[(name,None) for name in extract_attachment_names(row['attachment'])]
                for value,attachment in values:
                    # Missing real filenames never become synthetic Sensitive records.
                    if not str(value or "").strip() or normalized_identity(value) == "none":
                        continue
                    scan_text = f"{value} {raw}" if kind == "dlp" else f"{value} {row['subject']}"
                    classification_started=time.perf_counter() if metrics is not None else 0
                    classified = self.classify(scan_text, self.file_categories)
                    if metrics is not None:metrics["classification_ms"]+=(time.perf_counter()-classification_started)*1000
                    if not classified and attachment is not None:classified=('미분류',[])
                    if not classified:
                        continue
                    category, hits = classified
                    name = str(value).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
                    identity_started=time.perf_counter() if metrics is not None else 0
                    raw_aliases = (raw.get("client_name"),) if kind == "dlp" else (row.get("senderEmail"), raw.get("sender_email"), raw.get("sender_user_id"), raw.get("sender"))
                    fallback_user = row["username"] if kind == "dlp" else row["senderName"]
                    user = self._display_user(user_names, fallback_user, *raw_aliases)
                    final = self.transfers.exception_service.finalize(principal=row.get("principal", ""), hostname=row.get("computer", ""), email=row.get("senderEmail", ""), user_name=user, department=row["dept"])
                    if metrics is not None:metrics["identity_ms"]+=(time.perf_counter()-identity_started)*1000
                    item = {"id": f"file-{record_id}-{hashlib.sha1(name.encode()).hexdigest()[:8]}", "source": source, "sourceFile": row.get("_sourceFile", ""), "name": name, "category": category, "keywords": hits, "user": final["user"], "dept": final["dept"], "time": row["time"] if kind == "dlp" else row["date"], "path": value, "event": row["event"] if kind == "dlp" else row["sendResult"], "raw": raw}
                    if attachment is not None:
                        item.update(id='file-'+attachment['attachmentId'],attachmentId=attachment['attachmentId'],
                            messageId=attachment['x_sophos_email_id'],subject=row['subject'],senderEmail=row['senderEmail'],
                            receiver=row['receiver'],size=attachment.get('size'),sha256=attachment.get('checksum_sha256'),
                            extension=Path(name).suffix.lstrip('.').lower(),raw={'attachment':attachment,'mail':raw})
                    candidates.append(item)
                    exception_started=time.perf_counter() if metrics is not None else 0
                    excluded=not (retain_all or getattr(self,"retain_index_candidates",False)) and matcher.record_excluded(source,item)
                    if metrics is not None:metrics["exception_filter_ms"]+=(time.perf_counter()-exception_started)*1000
                    if excluded:continue
                    dedup_started=time.perf_counter() if metrics is not None else 0
                    key = (source,attachment["attachmentId"]) if attachment is not None else (normalized_identity(source), normalized_identity(name), normalized_identity(item["dept"]), normalized_identity(item["user"]))
                    if key not in latest or str(item["time"]) > str(latest[key]["time"]):
                        latest[key] = item
                    if metrics is not None:metrics["dedup_ms"]+=(time.perf_counter()-dedup_started)*1000
                if progress and record_index % 10000 == 0: progress(f"민감 파일 · {source} {record_index:,}/{len(records):,}건 처리 · 후보 {len(latest):,}건")
            if progress: progress(f"민감 파일 · {source} 분류 완료 · 후보 {len(latest):,}건")
        return candidates if retain_all or getattr(self,"retain_index_candidates",False) else list(latest.values())

    def site_records(self, start: date | None = None, end: date | None = None, progress=None) -> list[dict[str, Any]]:
        latest: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        user_names = self._user_name_index()
        records = self._transfer_records("dlp") if start is None and end is None and progress is None else self._transfer_records("dlp", start, end, progress)
        if progress: progress(f"민감 사이트 · DLP 원본 {len(records):,}건에서 URL 추출 중")
        for record_index, (record_id, raw, row) in enumerate(records, 1):
            text = " ".join([row["destination"], row["destinationDetail"], str(raw)])
            hosts = {match.group(1).lower().strip(".") for match in URL_PATTERN.finditer(text)}
            for host in hosts:
                classified = self.classify(host, self.site_categories)
                if not classified:
                    continue
                category, hits = classified
                user = self._display_user(user_names, row["username"], raw.get("client_name"))
                final = self.transfers.exception_service.finalize(principal=row.get("principal", ""), hostname=row["computer"], user_name=user, department=row["dept"])
                item = {"id": f"site-{record_id}-{hashlib.sha1(host.encode()).hexdigest()[:8]}", "source": "DLP", "sourceFile": row.get("_sourceFile", ""), "site": host, "url": row["destination"], "category": category, "keywords": hits, "user": final["user"], "dept": final["dept"], "time": row["time"], "machine": row["computer"], "event": row["event"], "raw": raw}
                # Match the desktop behavior: one latest row per
                # source/site/department/user rather than one row per event.
                key = ("dlp", normalized_identity(host), normalized_identity(item["dept"]), normalized_identity(item["user"]))
                if key not in latest or str(item["time"]) > str(latest[key]["time"]):
                    latest[key] = item
            if progress and record_index % 10000 == 0: progress(f"민감 사이트 · DLP {record_index:,}/{len(records):,}건 처리 · 후보 {len(latest):,}건")
        if progress: progress(f"민감 사이트 분류 완료 · 후보 {len(latest):,}건")
        return list(latest.values())

    def _cache_query(self, kind: str, category: str, keyword: str, sources: set[str], offset: int, limit: int, metrics=None) -> dict[str, Any]:
        records = self.file_records(sources,metrics=metrics) if kind == "files" else self.site_records() if kind == "sites" else None
        if records is None:
            raise ValueError(f"Unsupported sensitive kind: {kind}")
        search = keyword.strip().lower()
        if search:records=[record for record in records if search in json.dumps(record,ensure_ascii=False).lower()]
        counts=Counter(record['category'] for record in records)
        if category and category!='전체':records=[record for record in records if record['category']==category]
        sort_started=time.perf_counter()
        records.sort(key=lambda record: record["time"], reverse=True)
        if metrics is not None:metrics["sort_ms"]+=(time.perf_counter()-sort_started)*1000
        total = len(records)
        public = [{key: value for key, value in record.items() if key != "raw"} for record in records[offset:offset + limit]]
        return {"items": public, "total": total, "offset": offset, "limit": limit, "categoryCounts": dict(counts), "source": "cache-scan"}

    def readiness(self,kind):
        if kind not in {'files','sites'}:raise ValueError('Unsupported sensitive kind')
        if not self.index_path.exists():return {'status':'INITIALIZING','reason':'index_missing','schema_version':None}
        try:
            with closing(sqlite3.connect(self.index_path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.05)) as db:
                db.execute('PRAGMA busy_timeout=50');db.execute('PRAGMA query_only=ON')
                version=db.execute('PRAGMA user_version').fetchone()[0]
                table='sensitive_'+kind+'_index'
                columns={row[1] for row in db.execute('PRAGMA table_info('+table+')')}
                if not columns:return {'status':'INITIALIZING','reason':'table_missing','schema_version':version}
                if not {'dedupe_key','source','category','event_time','search_text','record_json'}<=columns:return {'status':'FAILED','reason':'schema_mismatch','schema_version':version}
                return {'status':'READY','reason':None,'schema_version':version}
        except sqlite3.Error as exc:
            error=index_error(exc);return {'status':'INITIALIZING' if error.reason=='database_locked' else 'FAILED','reason':error.reason,'sqlite_error_code':error.sqlite_code}

    def query(self,kind,category,keyword,sources,offset,limit,allow_fallback=False):
        started=time.perf_counter()
        if kind not in {'files','sites'}:raise ValueError('Unsupported sensitive kind')
        sources=set(sources)
        if allow_fallback and offset:raise ValueError('복구 조회는 첫 페이지만 제공합니다. 인덱스를 재구축해 페이지를 조회하세요.')
        display_filter=DisplayFilter(EventDisplayExceptionService(self.project_root).list(),'sensitive')
        scan_metrics={key:0.0 for key in ('dlp_scan_ms','outbound_scan_ms','classification_ms','identity_ms','exception_filter_ms','dedup_ms','sort_ms')}
        status={source:{'status':'READY','mode':'index'} for source in sources};parts=[]
        try:
            result=self._query_index(kind,category,keyword,sources,offset,limit,display_filter=display_filter)
        except SensitiveIndexUnavailable as error:
            log.warning('[SensitiveFiles] index_query_failed=true reason=%s sources=%s exception_type=%s sqlite_error_code=%s fallback=%s',error.reason,','.join(sorted(sources)),error.error_type,error.sqlite_code,'explicit_recovery' if allow_fallback else 'disabled')
            for source in sorted(sources):
                try:
                    if error.reason in {'index_missing','table_missing','index_corrupt','database_locked','schema_mismatch'}:raise error
                    part=self._query_index(kind,category,keyword,{source},0,offset+limit,display_filter=display_filter)
                    parts.append(part)
                except SensitiveIndexUnavailable as source_error:
                    status[source]={'status':'INITIALIZING' if source_error.reason in {'index_missing','table_missing','database_locked'} else 'FAILED','mode':'unavailable','reason':source_error.reason}
                    log.warning('[SensitiveFiles] source=%s reason=%s mode=%s sqlite_error_code=%s',source,source_error.reason,'fallback' if allow_fallback else 'unavailable',source_error.sqlite_code)
                    if allow_fallback:
                        before=time.perf_counter()
                        try:
                            part=self._cache_query(kind,category,keyword,{source},0,limit,scan_metrics);parts.append(part)
                            status[source]['mode']='fallback'
                            log.info('[SensitiveFiles] source=%s mode=fallback reason=%s scan_classify_identity_exception_dedup_sort_ms=%.3f record_count=%s',source,source_error.reason,(time.perf_counter()-before)*1000,part['total'])
                        except Exception as recovery_error:
                            status[source].update(status='FAILED',mode='unavailable',reason='recovery_failed')
                            log.warning('[SensitiveFiles] source=%s mode=unavailable reason=recovery_failed exception_type=%s',source,type(recovery_error).__name__)
            items=[item for part in parts for item in part['items']];items.sort(key=lambda item:item['time'],reverse=True)
            category_counts=Counter()
            for part in parts:category_counts.update(part['categoryCounts'])
            result={'items':items[offset:offset+limit],'total':sum(part['total'] for part in parts) if parts else None,'categoryCounts':dict(category_counts),'offset':offset,'limit':limit,'source':'cache-scan' if allow_fallback else 'sqlite-index' if parts else 'index-unavailable','partial':any(item['mode']=='unavailable' for item in status.values())}
        actual_fallback=any(item['mode']=='fallback' for item in status.values())
        if result['source']=='cache-scan' and not actual_fallback:result['source']='sqlite-index' if parts else 'index-unavailable'
        result['sourceStatus']=status;result['recovery']=actual_fallback;result['readiness']={'status':'READY' if all(value['status']=='READY' for value in status.values()) else 'FAILED','reason':next((value.get('reason') for value in status.values() if value['status']!='READY'),None)}
        result['metrics']={**scan_metrics,'exception_filter_ms':getattr(display_filter,'elapsed_ms',0.0)+scan_metrics['exception_filter_ms'],'mode':'fallback' if actual_fallback else 'index' if result['source']=='sqlite-index' else 'unavailable','index_query_ms':(time.perf_counter()-started)*1000 if not actual_fallback else None,'total_ms':(time.perf_counter()-started)*1000,'record_count':result['total'],'result_count':len(result['items'])}
        log.info('[SensitiveFiles] sources=%s metrics=%s',','.join(sorted(sources)),result['metrics'])
        return result

    def detail(self, kind: str, record_id: str, sources: set[str]) -> dict[str, Any] | None:
        if kind not in {'files','sites'}:raise ValueError('Unsupported sensitive kind')
        return self._index_detail(kind,record_id,sources)
