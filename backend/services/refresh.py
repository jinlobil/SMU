import json
import os
from pathlib import Path
from datetime import date, datetime, time, timedelta, timezone
from typing import Callable

from backend.clients.sophos import SophosClient, SophosOutboundError
from backend.services.endpoints import load_key_value_file


class RefreshService:
    def __init__(self, project_root: Path, client_factory=SophosClient, aws_factory=None, ssm_factory=None):
        self.project_root = project_root
        self.cache_dir = project_root / "cache"
        self.env_dir = project_root / "env"
        self.client_factory = client_factory
        self.aws_factory = aws_factory
        self.ssm_factory = ssm_factory

    def save_json_atomic(self, path: Path, payload: object) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporary, path)

    def refresh_endpoints(self, progress: Callable[[str], None]) -> dict:
        progress("Sophos 인증 중")
        rows = self.client_factory(self.env_dir / "Sophos_env.txt").fetch_endpoints()
        progress(f"Endpoint {len(rows)}개 저장 중")
        self.save_json_atomic(self.cache_dir / "endpoints.json", rows)
        return {"rows": len(rows)}

    def refresh_organizations(self, progress: Callable[[str], None]) -> dict:
        progress("Sophos 인증 및 조직 조회 중")
        names = load_key_value_file(self.env_dir / "User_group_env.txt")
        groups, users = self.client_factory(self.env_dir / "Sophos_env.txt").fetch_organizations(names)
        progress(f"조직 {len(groups)}개, 사용자 {len(users)}명 저장 중")
        self.save_json_atomic(self.cache_dir / "user_groups.json", groups)
        self.save_json_atomic(self.cache_dir / "users.json", users)
        return {"groups": len(groups), "users": len(users)}

    def refresh_users(self, progress: Callable[[str], None]) -> dict:
        progress("Sophos 인증 및 사용자 조회 중")
        client = self.client_factory(self.env_dir / "Sophos_env.txt")
        client.authenticate()
        users = client.fetch_users()
        self.save_json_atomic(self.cache_dir / "users.json", users)
        return {"users": len(users)}

    def refresh_aws(self, progress: Callable[[str], None]) -> dict:
        from backend.services.aws_assets import AwsCollector
        from backend.services.ssm_inventory import SsmInventoryCollector, cache_lock, cache_write_lock
        progress("AWS Credential 확인 중")
        payload = AwsCollector(self.project_root, self.aws_factory).collect(progress)
        lease = cache_lock(self.project_root)
        try:
            inventory = None
            if lease is not None:
                previous = self._aws_cache()
                inventory = SsmInventoryCollector(self.project_root, self.ssm_factory).collect(
                    payload.get("instances", []), previous.get("ssm_inventory"), progress=progress)
            else:
                progress("SSM 수집 실행 중 · AWS EC2 Cache만 최신화")
            with cache_write_lock(self.project_root):
                if inventory is None:
                    inventory = self._aws_cache().get("ssm_inventory") or {}
                payload["ssm_inventory"] = inventory
                progress("AWS 전체 조회 완료 · Raw Cache 저장 중")
                self.save_json_atomic(self.cache_dir / "aws.json", payload)
            return {"counts": payload["metadata"]["counts"], "region": payload["metadata"]["region"], "ssm": inventory.get("status", "running")}
        finally:
            if lease is not None: lease.close()

    def _aws_cache(self):
        try:
            payload = json.loads((self.cache_dir / "aws.json").read_text(encoding="utf-8"))
            return payload if isinstance(payload, dict) else {}
        except (OSError, ValueError):
            return {}

    def refresh_ssm_inventory(self, progress):
        from backend.services.ssm_inventory import SsmInventoryCollector, cache_write_lock
        payload = self._aws_cache()
        if "instances" not in payload: raise ValueError("AWS Cache를 먼저 최신화하세요.")
        inventory = SsmInventoryCollector(self.project_root, self.ssm_factory).collect(
            payload["instances"], payload.get("ssm_inventory"), force=True, progress=progress)
        with cache_write_lock(self.project_root):
            latest = self._aws_cache()
            latest["ssm_inventory"] = inventory
            self.save_json_atomic(self.cache_dir / "aws.json", latest)
        return {"ssm": inventory["status"]}

    def refresh_dlp(self, day: date, progress: Callable[[str], None]) -> dict:
        from backend.clients.legacy_collectors import DlpClient
        progress(f"DLP {day.isoformat()} 인증 및 수집 중")
        return DlpClient(progress_cb=progress).refresh_dlp_day(day.isoformat())

    def refresh_dlp_range(self, start: date, end: date, progress: Callable[[str], None]) -> dict:
        results = []; failures = []
        current = start
        while current <= end:
            progress(f"DLP 기간 수집 {current.isoformat()} ({(current-start).days+1}/{(end-start).days+1})")
            try:
                results.append(self.refresh_dlp(current, progress))
            except Exception as exc:
                failures.append(f"{current.isoformat()}: {type(exc).__name__}: {exc}")
                progress(f"DLP {current.isoformat()} 실패 · 다음 날짜 계속")
            current += timedelta(days=1)
        if failures:
            raise RuntimeError("DLP 기간 수집 일부 실패: " + " | ".join(failures))
        return {"days": results, "rows": sum(int(item.get("count", 0)) for item in results)}

    def refresh_outbound_legacy(self, day: date, progress: Callable[[str], None]) -> dict:
        from backend.clients.legacy_collectors import MailScreenClient
        progress(f"Outbound Mail {day.isoformat()} 인증 및 수집 중")
        return MailScreenClient(progress_cb=progress).refresh_mail_day(day.isoformat())

    def refresh_outbound(self, day: date, progress: Callable[[str], None]) -> dict:
        from system_monitor.collector import acquire_singleton
        lease = acquire_singleton(self.project_root / 'runtime' / f'sophos-outbound-{day.isoformat()}.lock')
        if lease is None: raise RuntimeError('Sophos Outbound date refresh already running')
        try: return self._refresh_outbound_day(day, progress)
        finally: lease.close()

    def _refresh_outbound_day(self, day: date, progress: Callable[[str], None]) -> dict:
        from backend.services.sophos_outbound import normalize_outbound
        stage = 'collection'
        try:
            client=self.client_factory(self.env_dir / 'Sophos_env.txt')
            collected = client.fetch_outbound_emails(day, progress)
            events = collected['items']
            stage = 'attachment collection'
            attachment_data=client.fetch_outbound_attachments(day, progress)
            attachments=attachment_data['items']
            stage = 'normalization'
            from backend.services.transfers import TransferService
            rows = TransferService(self.project_root)._enrich_outbound(normalize_outbound(events,attachments))
            progress(f'Outbound {len(rows):,}건 정규화 중')
        except SophosOutboundError:
            raise
        except Exception as exc:
            # Never surface upstream response bodies, URLs, token or secret values.
            raise RuntimeError(f'Sophos Outbound {stage} failed ({type(exc).__name__})') from None
        path = self.cache_dir / 'sophos_outbound' / f'{day.isoformat()}.json'
        raw_path = self.cache_dir / 'sophos_outbound_raw' / f'{day.isoformat()}.json'
        attachment_path=self.cache_dir/'sophos_outbound_attachments'/f'{day.isoformat()}.json'
        # Stage all complete files before any becomes visible. Keep old bytes
        # for rollback if a local replace fails; normalized cache is committed last.
        import uuid
        staged = []
        previous = {}
        replaced = []
        try:
            for target, payload in ((raw_path, events), (attachment_path, attachments), (path, rows)):
                target.parent.mkdir(parents=True, exist_ok=True)
                previous[target] = target.read_bytes() if target.exists() else None
                temporary = target.with_name(target.name + '.' + uuid.uuid4().hex + '.tmp')
                staged.append((target, temporary))
                temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
            for target, temporary in staged:
                os.replace(temporary, target); replaced.append(target)
        except Exception:
            for target in reversed(replaced):
                old = previous[target]
                if old is None: target.unlink(missing_ok=True)
                else:
                    restore = target.with_name(target.name + '.restore.tmp')
                    restore.write_bytes(old); os.replace(restore, target)
            raise RuntimeError('Sophos Outbound cache save failed') from None
        finally:
            for _target, temporary in staged: temporary.unlink(missing_ok=True)
        progress(f'Outbound {len(rows):,}건 저장 완료')
        return {'date': day.isoformat(), 'rows': len(rows), 'count': len(rows), 'rawRows': len(events),
                'normalizedRows': len(rows), 'pages': collected['pages'], 'path': str(path), 'rawPath': str(raw_path), 'attachmentPath':str(attachment_path),
                'attachmentRows':len(attachments), 'attachmentPages':attachment_data['pages']}

    def refresh_outbound_range(self, start: date, end: date, progress: Callable[[str], None]) -> dict:
        results = []; failures = []
        current = start
        while current <= end:
            progress(f"Outbound Mail 기간 수집 {current.isoformat()} ({(current-start).days+1}/{(end-start).days+1})")
            try:
                results.append(self.refresh_outbound(current, progress))
            except Exception as exc:
                failures.append(f"{current.isoformat()}: {type(exc).__name__}: {exc}")
                progress(f"Outbound Mail {current.isoformat()} 실패 · 다음 날짜 계속")
            current += timedelta(days=1)
        if failures:
            raise RuntimeError("Outbound Mail 기간 수집 일부 실패: " + " | ".join(failures))
        return {"days": results, "rows": sum(int(item.get("count", 0)) for item in results)}

    @staticmethod
    def utc_range(start: date, end: date) -> tuple[str, str]:
        kst = timezone(timedelta(hours=9))
        start_dt = datetime.combine(start, time.min, tzinfo=kst).astimezone(timezone.utc)
        end_dt = datetime.combine(end, time(23, 59, 59), tzinfo=kst).astimezone(timezone.utc)
        return start_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"), end_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    @staticmethod
    def kst_day(value: object) -> str:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
        return parsed.astimezone(timezone(timedelta(hours=9))).date().isoformat()

    def save_daily(self, directory: Path, rows: list[dict], time_field: str) -> dict[str, int]:
        buckets: dict[str, list[dict]] = {}
        for row in rows:
            try: day = self.kst_day(row.get(time_field))
            except (ValueError, TypeError): continue
            buckets.setdefault(day, []).append(row)
        for day, items in buckets.items(): self.save_json_atomic(directory / f"{day}.json", items)
        return {day: len(items) for day, items in buckets.items()}

    def refresh_detections(self, start: date, end: date, progress: Callable[[str], None]) -> dict:
        from_ts, to_ts = self.utc_range(start, end); client = self.client_factory(self.env_dir / "Sophos_env.txt")
        progress("Sophos Detection 인증 및 쿼리 생성 중"); rows = client.fetch_detections(from_ts, to_ts, progress)
        progress(f"Detection {len(rows)}개 일별 저장 중"); days = self.save_daily(self.cache_dir / "detections", rows, "time")
        return {"rows": len(rows), "days": days}

    def refresh_inbound(self, start: date, end: date, progress: Callable[[str], None]) -> dict:
        from_ts, to_ts = self.utc_range(start, end); client = self.client_factory(self.env_dir / "Sophos_env.txt")
        progress("Sophos Inbound Mail 인증 중"); rows = client.fetch_inbound_emails(from_ts, to_ts, progress)
        progress(f"Inbound Mail {len(rows)}개 일별 저장 중"); days = self.save_daily(self.cache_dir / "emails", rows, "receivedAt")
        return {"rows": len(rows), "days": days}
