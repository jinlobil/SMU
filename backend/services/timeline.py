import re
import json
from collections import defaultdict
from datetime import date
from pathlib import Path
from typing import Any

from backend.services.detections import DetectionService
from backend.services.email_security import EmailSecurityService
from backend.services.endpoints import EndpointService, endpoint_principal, load_json_list, normalize_key
from backend.services.exceptions import ExceptionService
from backend.services.firewall_detections import FirewallDetectionService
from backend.services.transfers import TransferService


ALL_SOURCES = {"Detection", "XDR", "Firewall", "Email", "Outbound Mail", "File"}
DATE_PATTERN = re.compile(r"(\d{4}-\d{2}-\d{2})")


class TimelineService:
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.detections = DetectionService(project_root)
        self.email = EmailSecurityService(project_root)
        self.firewall = FirewallDetectionService(project_root)
        self.transfers = TransferService(project_root)
        self.endpoints = EndpointService(project_root)
        self.exception_service = ExceptionService(project_root)

    def _identities(self) -> tuple[dict[str, dict[str, str]], dict[str, set[str]]]:
        by_alias: dict[str, dict[str, str]] = {}
        aliases_by_name: dict[str, set[str]] = defaultdict(set)

        def add(name: Any, dept: Any, *aliases: Any) -> None:
            display = str(name or "").strip()
            if not display or display.lower() == "none":
                return
            entry = {"user": display, "dept": str(dept or "미분류")}
            display_key = normalize_key(display)
            for value in (display, *aliases):
                text = str(value or "").strip()
                for variant in (text, text.split("\\")[-1], text.split("@", 1)[0]):
                    key = normalize_key(variant)
                    if key:
                        by_alias[key] = entry
                        aliases_by_name[display_key].add(key)

        context = self.endpoints._department_context()
        for index, endpoint in enumerate(load_json_list(self.project_root / "cache/endpoints.json")):
            row = self.endpoints._row(endpoint, context, f"timeline-endpoint-{index}")
            person = endpoint.get("associatedPerson") if isinstance(endpoint.get("associatedPerson"), dict) else {}
            add(row.get("user"), row.get("dept"), row.get("userId"), endpoint_principal(person, row.get("hostname")), row.get("hostname"))
        for user in load_json_list(self.project_root / "cache/users.json"):
            directory = context[1].get(normalize_key(user.get("email"))) or context[1].get(normalize_key(user.get("exchangeLogin"))) or {}
            add(user.get("name"), user.get("dept") or user.get("department") or directory.get("dept"), user.get("id"), user.get("userId"), user.get("exchangeLogin"), user.get("email"))
        return by_alias, aliases_by_name

    @staticmethod
    def _identity_candidates(event: dict[str, str]) -> list[str]:
        values = [event.get("user", ""), event.get("userId", ""), event.get("asset", "")]
        return [variant for value in values for variant in (value, value.split("\\")[-1], value.split("@", 1)[0])]

    def _apply_identity(self, event: dict[str, str], identities: dict[str, dict[str, str]]) -> dict[str, str]:
        output = event
        for candidate in self._identity_candidates(event):
            identity = identities.get(normalize_key(candidate))
            if identity:
                output = {**event, "user": identity["user"], "dept": event["dept"] if event["dept"] not in {"", "None", "미분류"} else identity["dept"]}
                break
        final = self.exception_service.finalize(principal=output.get("principal"), hostname=output.get("asset"), email=output.get("email"), user_name=output.get("user"), department=output.get("dept"))
        return {**output, "user": final["user"], "dept": final["dept"]}

    @property
    def index_path(self) -> Path:
        return self.project_root / "cache" / "index" / "timeline_index.db"

    @property
    def store(self):
        from backend.services.timeline_store import TimelineStore
        if not hasattr(self,'_store'):self._store=TimelineStore(self.project_root,self)
        return self._store

    def initialize(self):self.store.initialize()

    def ensure_index(self):self.store.ensure()

    def _read_connection(self):return self.store.connection()

    def _indexed_search(self,user,keyword,sources,offset=0,limit=100,cursor=None):
        if offset:raise ValueError('Timeline은 Cursor Pagination을 사용합니다.')
        return self.store.page(user,keyword,sources,cursor,limit)

    def indexed_events(self,user,keyword,sources):return self.search_all(user,keyword,sources)

    def legacy_raw_map(self):
        # One migration-time recovery only. Normal list/detail/RAW reads never call collectors.
        bounds=self.date_bounds()
        legacy_dates=[]
        for path in (self.project_root/'cache/mailscreen').glob('*.json'):
            match=DATE_PATTERN.search(path.name)
            if match:
                try:legacy_dates.append(date.fromisoformat(match.group(1)))
                except ValueError:pass
        if bounds:legacy_dates.extend(bounds)
        if not legacy_dates:return {}
        bounds=(min(legacy_dates),max(legacy_dates))
        events=self.events_between(*bounds,set(ALL_SOURCES))
        events.extend(self.event('Outbound Mail',row,raw) for _id,raw,row in self.transfers._collect_outbound_legacy(*bounds)[0])
        return {self._event_key(event):event.get('raw',{}) for event in events}

    def date_bounds(self) -> tuple[date, date] | None:
        dates = []
        for directory in (self.project_root / "cache/detections", self.project_root / "cache/emails", self.project_root / "cache/sophos_outbound", self.project_root / "cache/dlp"):
            if not directory.exists(): continue
            for path in directory.iterdir():
                match = DATE_PATTERN.search(path.name)
                if match:
                    try: dates.append(date.fromisoformat(match.group(1)))
                    except ValueError: pass
        return (min(dates), max(dates)) if dates else None

    @staticmethod
    def event(source: str, row: dict[str, str], raw: dict[str, Any] | None = None) -> dict[str, Any]:
        if source == "Detection": result = {"time": row["time"], "source": source, "principal": row.get("principal", ""), "user": row["username"], "userId": "None", "dept": row["dept"], "asset": row["hostname"], "event": row["rule"], "direction": "Host", "peer": row["privateIp"], "summary": row["file"], "indicator": row["sha256"] if row["sha256"] != "None" else row["publicIp"]}
        elif source == "XDR": result = {"time": row["time"], "source": source, "principal": row.get("principal", ""), "email": row["mailbox"], "user": row["user"], "userId": row["userId"], "dept": row["dept"], "asset": row["mailbox"], "event": row["rule"], "direction": f"{row['from']} → {row['to']}", "peer": row["senderIp"], "summary": row["subject"], "indicator": row["iocSha256"] if row["iocSha256"] != "None" else row["ioc"]}
        elif source == "Firewall": result = {"time": row["time"], "source": source, "principal": row.get("principal", ""), "user": row.get("user", "None"), "userId": "None", "dept": row.get("dept", "미분류"), "asset": row.get("hostname", row.get("deviceName", "None")), "event": row.get("rule", "None"), "direction": f"{row.get('sourceIp', 'None')}:{row.get('sourcePort', 'None')} → {row.get('destinationIp', 'None')}:{row.get('destinationPort', 'None')}", "peer": row.get("destinationIp", "None"), "summary": row.get("url", "None"), "indicator": row.get("threat", "None")}
        elif source == "Email": result = {"time": row["received"], "source": source, "principal": row.get("principal", ""), "email": row["to"], "user": row.get("user", row["to"]), "userId": row.get("userId", row["to"].split("@", 1)[0]), "dept": row.get("dept", "미분류"), "asset": row["to"], "event": row["reason"], "direction": f"{row['from']} → {row['to']}", "peer": row["senderIp"], "summary": row["subject"], "indicator": row["senderIp"]}
        elif source == "Outbound Mail": result = {"time": row["date"], "source": source, "email": row["senderEmail"], "user": row["senderName"], "userId": row["senderEmail"].split("@", 1)[0], "dept": row["dept"], "asset": row["senderEmail"], "event": row["sendResult"], "direction": f"{row['senderEmail']} → {row['receiver']}", "peer": row["receiver"], "summary": row["subject"], "indicator": row["attachment"]}
        else: result = {"time": row["time"], "source": source, "principal": row.get("principal", ""), "user": row["username"], "userId": row["username"], "dept": row["dept"], "asset": row["computer"], "event": row["event"], "direction": f"{row['source']} → {row['destination']}", "peer": row["sourceIp"], "summary": row["destinationDetail"], "indicator": row["fileHash"]}
        return {**result, "sourceFile": row.get("_sourceFile", ""), "raw": raw or {}}

    def all_events(self, sources: set[str], progress=None) -> list[dict[str, str]]:
        bounds = self.date_bounds()
        if bounds is None: return []
        return self.events_between(bounds[0], bounds[1], sources, progress)

    def events_between(self, start: date, end: date, sources: set[str], progress=None) -> list[dict[str, str]]:
        output = []
        if "Detection" in sources:
            rows = self.detections._events(start, end)[0]; output.extend(self.event("Detection", row, raw) for _id, raw, row in rows)
            if progress: progress(f"통합 타임라인 · Detection {len(rows):,}건 변환 완료")
        if "XDR" in sources:
            rows = self.email._collect_xdr(start, end)[0]; output.extend(self.event("XDR", row, raw) for _id, raw, row in rows)
            if progress: progress(f"통합 타임라인 · Email XDR {len(rows):,}건 변환 완료")
        if "Firewall" in sources:
            rows = self.firewall._collect(start, end)[0]; output.extend(self.event("Firewall", row, raw) for _id, raw, row in rows)
            if progress: progress(f"통합 타임라인 · Firewall {len(rows):,}건 변환 완료")
        if "Email" in sources:
            rows = self.email._collect_inbound(start, end)[0]; output.extend(self.event("Email", row, raw) for _id, raw, row in rows)
            if progress: progress(f"통합 타임라인 · Inbound Mail {len(rows):,}건 변환 완료")
        if "Outbound Mail" in sources:
            rows = self.transfers._collect_outbound(start, end)[0]; output.extend(self.event("Outbound Mail", row, raw) for _id, raw, row in rows)
            if progress: progress(f"통합 타임라인 · Outbound Mail {len(rows):,}건 변환 완료")
        if "File" in sources:
            rows = self.transfers._collect_dlp(start, end)[0]; output.extend(self.event("File", row, raw) for _id, raw, row in rows)
            if progress: progress(f"통합 타임라인 · DLP File {len(rows):,}건 변환 완료")
        if progress: progress(f"통합 타임라인 · 사용자/부서 정보 최종 반영 중 · 총 {len(output):,}건")
        identities, _aliases = self._identities()
        finalized = []
        for index, event in enumerate(output, 1):
            finalized.append({**self._apply_identity(event, identities),"identityBase":{"user":event.get("user",""),"dept":event.get("dept","")}})
            if progress and index % 25000 == 0: progress(f"통합 타임라인 · 사용자/부서 반영 {index:,}/{len(output):,}건")
        return finalized

    def search(self,user,keyword,sources,offset=0,limit=100,cursor=None):
        invalid=sources-ALL_SOURCES
        if invalid:raise ValueError(f"Unsupported timeline source: {sorted(invalid)}")
        return self._indexed_search(user,keyword,sources,offset,limit,cursor)

    def counts(self,user,keyword,sources,groups=(),include_totals=True,count_kind="all"):return self.store.counts(user,keyword,sources,groups,include_totals,count_kind)

    def group_events(self,group,user,keyword,sources,cursor=None):return self.store.group_page(group,user,keyword,sources,cursor)

    def raw_event(self,event_id):return self.store.raw(event_id)

    def search_all(self,user,keyword,sources):
        invalid=sources-ALL_SOURCES
        if invalid:raise ValueError(f"Unsupported timeline source: {sorted(invalid)}")
        return list(self.store.export_events(user,keyword,sources))

    @staticmethod
    def _event_key(event: dict[str, Any]) -> tuple[str, ...]:
        """Stable cache/index join key used to hydrate legacy index rows."""
        return tuple(str(event.get(field, "")) for field in
                     ("time", "source", "userId", "asset", "event", "direction", "summary", "indicator"))
