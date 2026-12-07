import hashlib
import json
import re
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Callable

from backend.services.endpoints import EndpointService, endpoint_principal, load_json_list, normalize_key
from backend.services.event_list_index import EventListIndex
from backend.services.dlp_fields import normalize_dlp_row


EVENT_NAMES = {"Content Threat Detected": "탐지됨", "Content Threat Blocked": "차단"}
EMAIL_PATTERN = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.IGNORECASE)


def load_jsonl(path: Path, progress=None) -> list[dict[str, Any]]:
    if not path.exists(): return []
    output = []
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip(): continue
            value = json.loads(line)
            if isinstance(value, dict): output.append(value)
            if progress and line_number % 50000 == 0: progress(f"{path.name} 원본 {line_number:,}줄 읽는 중")
    return output


class TransferService:
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.endpoint_service = EndpointService(project_root)
        self.dlp_dir = project_root / "cache" / "dlp"
        self.outbound_dir = project_root / "cache" / "sophos_outbound"
        self.outbound_legacy_dir = project_root / "cache" / "mailscreen"
        self.outbound_raw_dir = project_root / "cache" / "sophos_outbound_raw"
        self.exception_service = self.endpoint_service.exception_service
        self.event_index = EventListIndex(project_root)

    @staticmethod
    def _id(kind: str, path: Path, index: int) -> str:
        return hashlib.sha256(f"{kind}:{path.name}:{index}".encode()).hexdigest()[:24]

    @staticmethod
    def _dates(start: date, end: date):
        current = start
        while current <= end:
            yield current
            current += timedelta(days=1)

    def _identities(self) -> dict[str, dict[str, str]]:
        context = self.endpoint_service._department_context()
        identities = {}
        for index, item in enumerate(load_json_list(self.endpoint_service.endpoints_path)):
            row = self.endpoint_service._row(item, context, f"endpoint-{index}")
            person = item.get("associatedPerson") if isinstance(item.get("associatedPerson"), dict) else {}
            identities[normalize_key(item.get("hostname"))] = {**row, "principal": endpoint_principal(person, item.get("hostname"))}
        return identities

    def _collect_dlp(self, start: date, end: date, progress=None):
        records = []; files = []; identities = self._identities()
        for day in self._dates(start, end):
            path = self.dlp_dir / f"{day.isoformat()}.jsonl"
            if not path.exists(): continue
            if progress: progress(f"DLP 원본 읽는 중 · {path.name}")
            files.append(path.name)
            for index, raw in enumerate(load_jsonl(path, progress)):
                raw = normalize_dlp_row(raw)
                machine = str(raw.get("machine_name") or "None"); identity = identities.get(normalize_key(machine), {})
                record_id = self._id("dlp", path, index)
                principal = identity.get("principal", ""); fallback_user = identity.get("user") or str(raw.get("client_name") or "None")
                final = self.exception_service.finalize(principal=principal, hostname=machine, user_name=fallback_user, department=identity.get("dept", "미분류"))
                row = {"id": record_id, "_sourceFile": str(path.resolve()), "event": EVENT_NAMES.get(str(raw.get("event_name") or raw.get("event_id") or "None"), str(raw.get("event_name") or raw.get("event_id") or "None")), "time": str(raw.get("eventtimelocal") or "None"), "computer": machine, "principal": principal, "dept": final["dept"], "sourceIp": str(raw.get("ip") or "None"), "username": final["user"], "source": str(raw.get("filename") or "None"), "destination": str(raw.get("destination") or "None"), "destinationType": str(raw.get("destination_type") or "None"), "destinationDetail": str(raw.get("destination_details") or raw.get("item_details") or raw.get("destinationDetails") or "None"), "fileSize": str(raw["filesize"]) if raw.get("filesize") is not None else "None", "fileHash": str(raw.get("filehash") or "None")}
                records.append((record_id, raw, row))
        return records, files

    def _collect_outbound_legacy(self, start: date, end: date, progress=None):
        records = []; files = []
        for day in self._dates(start, end):
            path = self.outbound_legacy_dir / f"mailscreen_mail_{day.isoformat()}.json"
            if not path.exists(): continue
            if progress: progress(f"Outbound Mail 원본 읽는 중 · {path.name}")
            files.append(path.name); payload = json.loads(path.read_text(encoding="utf-8")); items = payload.get("items", []) if isinstance(payload, dict) else payload
            if not isinstance(items, list): continue
            for index, raw in enumerate(item for item in items if isinstance(item, dict)):
                sender = str(raw.get("sender_email") or raw.get("sender") or "None"); match = EMAIL_PATTERN.search(" ".join([sender, str(raw.get("sender_detail") or "")]))
                record_id = self._id("outbound", path, index)
                sender_email = str(raw.get("sender_email") or (match.group(0) if match else sender)); sender_name = str(raw.get("sender_name") or ("None" if "@" in sender else sender)); base_dept = str(raw.get("sender_dept") or raw.get("dept") or "None")
                final = self.exception_service.finalize(email=sender_email, user_name=sender_name, department=base_dept)
                row = {"id": record_id, "_sourceFile": str(path.resolve()), "date": str(raw.get("date") or "None"), "mailProcess": str(raw.get("mail_process") or "None"), "sendResult": str(raw.get("send_result") or "None"), "subject": str(raw.get("subject") or "None"), "senderEmail": sender_email, "senderName": final["user"], "dept": final["dept"], "receiver": str(raw.get("receiver") or "None"), "size": str(raw.get("size") or "None"), "policy": str(raw.get("policy") or "None"), "attachment": str(raw.get("attach") or "None")}
                records.append((record_id, raw, row))
        return records, files

    def _enrich_outbound(self, items):
        from backend.services.email_security import EmailSecurityService
        identities = EmailSecurityService(self.project_root)._directory_identity()
        _org, departments, _exceptions = self.endpoint_service._department_context()
        output = []
        for item in items:
            sender = str(item.get('senderEmail') or 'None')
            identity = identities.get(normalize_key(sender), {})
            department = identity.get('dept') or item.get('dept') or '미분류'
            if department == '미분류': department = departments.get(normalize_key(sender), {}).get('dept', department)
            final = self.exception_service.finalize(principal=identity.get('principal', ''), email=sender,
                user_name=identity.get('user') or item.get('senderName'), department=department)
            output.append({**item, 'senderName': final['user'], 'dept': final['dept']})
        return output

    def _collect_outbound(self, start: date, end: date, progress=None):
        from backend.services.sophos_outbound import CANONICAL_FIELDS, message_groups
        records, files = [], []
        for day in self._dates(start, end):
            path = self.outbound_dir / f'{day.isoformat()}.json'
            if not path.exists(): continue
            if progress: progress(f'Outbound Mail 원본 읽는 중 · {path.name}')
            files.append(path.name)
            items = self._enrich_outbound(load_json_list(path))
            raw_path = self.outbound_raw_dir / path.name
            events = load_json_list(raw_path)
            groups = message_groups(events)
            for index, item in enumerate(items):
                if 'direction' in item and str(item['direction']).strip().casefold()!='outbound':continue
                key = item.get('_messageKey')
                record_id = hashlib.sha256(f'outbound-sophos:{path.name}:{key}'.encode()).hexdigest()[:24] if key else self._id('outbound-sophos', path, index)
                row = {field: str(item[field]) if item.get(field) is not None and item[field] != '' else 'None' for field in CANONICAL_FIELDS}
                row.update(id=record_id, _sourceFile=str(path.resolve()))
                indexes = groups.get(key, []) if key else item.get('_rawIndexes', [])
                related = [events[i] for i in indexes if type(i) is int and 0 <= i < len(events)]
                raw = {**item, 'events': related}
                records.append((record_id, raw, row))
        return records, files

    def list_records(self, kind: str, start: date, end: date, conditions: list[dict[str, str]], page: int, page_size: int, sort: str, direction: str) -> dict[str, Any]:
        configs: dict[str, tuple[Callable, set[str]]] = {"dlp": (self._collect_dlp, {"event", "time", "computer", "dept", "sourceIp", "username", "source", "destination", "destinationType", "destinationDetail", "fileSize", "fileHash"}), "outbound": (self._collect_outbound, {"date", "mailProcess", "sendResult", "subject", "senderEmail", "senderName", "dept", "receiver", "size", "policy", "attachment"})}
        if kind not in configs or start > end or direction not in {"asc", "desc"}: raise ValueError("Invalid transfer query")
        collector, fields = configs[kind]
        if sort not in fields: raise ValueError(f"Unsupported sort field: {sort}")
        indexed = self.event_index.require_records(kind, start, end, conditions, page, page_size, sort, direction, fields)
        return indexed

    def get_record(self, kind: str, record_id: str, start: date, end: date) -> dict[str, Any] | None:
        collector = self._collect_dlp if kind == "dlp" else self._collect_outbound if kind == "outbound" else None
        if collector is None: return None
        for candidate, raw, summary in collector(start, end)[0]:
            if candidate == record_id: return {"summary": summary, "raw": raw}
        return None
