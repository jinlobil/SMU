import json, logging, os, re, threading, time, uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_THEME = {
    "Primary_Blue": "#ff4d8d", "Primary_Blue_Dark": "#7c3aed",
    "Accent_Soft": "#ff75b1", "Accent_Bright": "#ff7aad", "Accent_Secondary_Soft": "#c45cff",
    "UI_Background": "#120b20", "UI_Background_Deep": "#10091d", "UI_Background_Mid": "#1b0e2d",
    "UI_Background_Glow": "#34205b", "UI_Surface": "#211238", "UI_Surface_Raised": "#28153f",
    "UI_Surface_Secondary": "#1b0e2d", "UI_Surface_Toolbar": "#241239",
    "UI_Input_Background": "#170c29", "UI_Modal_Background": "#211238", "UI_Raw_Background": "#0c1c31",
    "Card_Border": "#4c2864", "Border_Soft": "#56306c", "Border_Strong": "#653582",
    "Border_Action": "#94406f", "Border_Danger": "#ff4d6d", "Border_Table_Row": "#3d2252",
    "Card_Title_Text": "#ffb347", "Text_Primary": "#f4eefa", "Text_Bright": "#ffffff",
    "Text_Secondary": "#cdb9da", "Text_Muted": "#ad96bf", "Text_Subtle": "#927ca4",
    "Text_Table_Accent": "#ff5bb0", "Text_Entity": "#ffb347", "Text_Department": "#b68cff",
    "Table_Header_Background": "#2c1746", "Table_Header_Text": "#e4d4f2",
    "Table_Selection_Background": "#3b1c55", "Table_Selection_Text": "#ffffff",
    "Table_Row_Hover": "#321b48", "Control_Hover_Background": "#351b4d", "Focus_Color": "#ff4d8d",
    "Status_Success_Text": "#41e6a1", "Status_Success_Bright": "#59efad",
    "Status_Warning_Text": "#ffb347", "Status_Warning_Bright": "#ffcc74",
    "Status_Fail_Text": "#ff5f79", "Status_Fail_Bright": "#ff899c",
    "Sidebar_Background_Start": "#200f36", "Sidebar_Background_End": "#11091f",
    "Sidebar_Text": "#c6afd8", "Sidebar_Text_Muted": "#aa91bf", "Sidebar_Hover_Background": "#32194c",
    "Sidebar_Selected_Text": "#ffb7d0", "Sidebar_Selected_Background": "#34194e",
    "Modal_Overlay": "#051224", "Glow_Accent": "#ff4d8d", "Glow_Secondary": "#7c3aed",
    "Threat_trend_Detection": "#ff4d8d", "Threat_trend_Detection_XDR": "#ff8a3d",
    "Threat_trend_Email": "#30d5c8", "Threat_trend_Outbound_Mail": "#c45cff",
    "Threat_trend_File": "#ffd166",
}
HEX=re.compile(r"^#[0-9a-fA-F]{6}$")
class ThemeService:
 def __init__(self,root:Path):self.path=root/"env/Color_env.txt"
 def load(self):
  result=dict(DEFAULT_THEME)
  if self.path.exists():
   for line in self.path.read_text(encoding="utf-8").splitlines():
    if "=" in line and not line.lstrip().startswith("#"):
     k,v=line.split("=",1)
     if k.strip() in result and HEX.fullmatch(v.strip()):result[k.strip()]=v.strip()
  legacy_blue={"#0863e2","#054fb8","#075fc9","#007fc7","#0088e2","#0568e5"}
  for key in ("Primary_Blue","Primary_Blue_Dark","Card_Title_Text","Table_Header_Text","Table_Selection_Text"):
   if result[key].lower() in legacy_blue:result[key]=DEFAULT_THEME[key]
  return result
 def save(self,data):
  result=dict(DEFAULT_THEME)
  for key in result:
   value=str(data.get(key,result[key]))
   if not HEX.fullmatch(value):raise ValueError(f"Invalid color: {key}")
   result[key]=value
  self.path.parent.mkdir(parents=True,exist_ok=True);tmp=self.path.with_suffix(".tmp");tmp.write_text("# UI Color Settings\n"+"\n".join(f"{k}={v}" for k,v in result.items())+"\n",encoding="utf-8");os.replace(tmp,self.path);return result


class ThemePresetService:
    """Stores complete user theme snapshots separately from the applied theme."""

    def __init__(self, root: Path):
        self.path = root / "env/theme_presets.json"
        self.lock = threading.Lock()

    def load(self) -> list[dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        presets = []
        for item in data if isinstance(data, list) else []:
            if isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("theme"), dict):
                presets.append({"name": item["name"], "theme": self._normalize(item["theme"])})
        return presets

    @staticmethod
    def _normalize(data: dict[str, Any]) -> dict[str, str]:
        result = dict(DEFAULT_THEME)
        for key in result:
            value = str(data.get(key, result[key]))
            if not HEX.fullmatch(value):
                raise ValueError(f"Invalid color: {key}")
            result[key] = value
        return result

    def save(self, name: str, theme: dict[str, Any]) -> list[dict[str, Any]]:
        name = str(name).strip()
        if not name or len(name) > 60 or any(char in name for char in "\\/\r\n\t"):
            raise ValueError("Invalid preset name")
        normalized = self._normalize(theme)
        with self.lock:
            presets = [item for item in self.load() if item["name"].casefold() != name.casefold()]
            presets.append({"name": name, "theme": normalized})
            presets.sort(key=lambda item: item["name"].casefold())
            self._write(presets)
        return presets

    def delete(self, name: str) -> list[dict[str, Any]]:
        with self.lock:
            presets = [item for item in self.load() if item["name"] != name]
            self._write(presets)
        return presets

    def _write(self, presets: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(presets, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)
class SchedulerService:
    TARGETS = {"detections", "inbound", "dlp", "outbound", "endpoints", "organizations", "users", "aws", "learner", "firewall_configuration"}
    LEGACY_DETECTION_TARGETS = {"xdr", "firewall"}

    def __init__(self, root: Path, refresh_service, index_service=None, *, firewall_configuration_refresh=None, firewall_configuration_info=None, autostart=True):
        self.path = root / "runtime/scheduler.json"
        self.refresh = refresh_service
        self.firewall_configuration_refresh = firewall_configuration_refresh
        self.firewall_configuration_info = firewall_configuration_info
        self.index = index_service
        self.lock = threading.Lock()
        self.run_lock = threading.Lock()
        self.wake = threading.Event()
        self.log = logging.getLogger("smu.web.scheduler")
        self.state = {
            "enabled": False, "interval": 10, "targets": ["detections", "inbound"],
            "lastRun": None, "lastResult": "-", "nextRun": None, "running": False,
            "targetStatus": {},
            "firewallConfiguration": {"enabled":True,"time":"03:00","timezone":"Asia/Seoul","lastAttemptDate":None,"lastSuccessAt":None},
            "phase": "idle", "currentTarget": None, "currentMessage": "대기 중",
        }
        self._startup_catchup=True
        self._next_run_at: float | None = None
        self._load()
        if self.state["enabled"]:
            self._schedule_next()
        self._thread = None
        if autostart:self.start()

    def start(self):
        with self.lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread=threading.Thread(target=self._loop,daemon=True,name="smu-scheduler")
                self._thread.start()

    def _load(self):
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("scheduler state must be an object")
            targets = loaded.get("targets", self.state["targets"])
            if not isinstance(targets, list):
                raise ValueError("scheduler targets must be a list")
            interval = max(1, min(1440, int(loaded.get("interval", self.state["interval"]))))
            normalized = {key: loaded[key] for key in self.state if key in loaded}
            normalized.update(enabled=loaded.get("enabled") is True, interval=interval)
            daily=normalized.get('firewallConfiguration',{})
            normalized['firewallConfiguration']={**self.state['firewallConfiguration'],**(daily if isinstance(daily,dict) else {})}
            if not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',str(normalized['firewallConfiguration'].get('time',''))):normalized['firewallConfiguration']['time']='03:00'
            normalized['firewallConfiguration']['timezone']='Asia/Seoul'
            self.state.update(normalized)
            targets = list(targets)
            if any(target in self.LEGACY_DETECTION_TARGETS for target in targets) and "detections" not in targets:
                targets.insert(0, "detections")
            self.state["targets"] = list(dict.fromkeys(target for target in targets if target in self.TARGETS))
            if not isinstance(self.state.get("targetStatus"), dict):
                self.state["targetStatus"] = {}
            self.state["running"] = False
            self.state["phase"] = "idle"
            self.state["currentTarget"] = None
            self.log.info("Scheduler restored enabled=%s interval=%s targets=%s", self.state["enabled"], interval, self.state["targets"])
        except FileNotFoundError:
            self.log.info("Scheduler state does not exist; defaults will be used path=%s", self.path)
        except Exception as exc:
            self.log.error("Scheduler state restore failed path=%s error=%s: %s", self.path, type(exc).__name__, exc)

    def _persist_locked(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f"{self.path.name}.{uuid.uuid4().hex}.tmp")
        temporary.write_text(json.dumps(self.state, ensure_ascii=False, indent=2), encoding="utf-8")
        for attempt in range(20):
            try:
                os.replace(temporary, self.path)
                return
            except PermissionError:
                if attempt < 19:
                    time.sleep(0.1)
        self.log.error("Scheduler state file remained locked after retries: %s", self.path)
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass

    @staticmethod
    def _display_time(timestamp: float) -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))

    @staticmethod
    def _now():
        return datetime.now(timezone(timedelta(hours=9),'Asia/Seoul'))

    def _daily_due_at(self):
        daily=self.state['firewallConfiguration'];now=self._now()
        if not daily['enabled'] or 'firewall_configuration' not in self.state['targets']:return None
        hour,minute=map(int,daily['time'].split(':'))
        when=now.replace(hour=hour,minute=minute,second=0,microsecond=0)
        if self._firewall_succeeded_today(now) or daily.get('lastAttemptDate')==now.date().isoformat() and not self._startup_catchup:when+=timedelta(days=1)
        return max(now.timestamp(),when.timestamp())

    def _firewall_succeeded_today(self,now):
        value=self.firewall_configuration_info().get('configuration',{}).get('refreshedAt') if self.firewall_configuration_info else self.state['firewallConfiguration'].get('lastSuccessAt')
        try:
            stamp=datetime.fromisoformat(value)
            return stamp.tzinfo is not None and stamp.astimezone(now.tzinfo).date()==now.date()
        except (ValueError,TypeError):return False

    def _schedule_next(self,preserve_normal=False):
        with self.lock:
            normal=any(target!='firewall_configuration' for target in self.state['targets'])
            if not preserve_normal or self._next_run_at is None:
                self._next_run_at=time.time()+int(self.state['interval'])*60 if normal else None
            values=[value for value in (self._next_run_at,self._daily_due_at()) if value is not None]
            self.state['nextRun']=self._display_time(min(values)) if values else None
            self._persist_locked()

    def get(self):
        with self.lock:return json.loads(json.dumps(self.state))

    def save(self,data):
        interval=max(1,min(1440,int(data.get('interval',10))))
        requested=list(data.get('targets',[]))
        if any(target in self.LEGACY_DETECTION_TARGETS for target in requested) and 'detections' not in requested:requested.insert(0,'detections')
        targets=list(dict.fromkeys(target for target in requested if target in self.TARGETS))
        daily=data.get('firewallConfiguration')
        if daily is not None and (not isinstance(daily,dict) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',str(daily.get('time','03:00')))):raise ValueError('Firewall daily time must be HH:MM')
        enabled=bool(data.get('enabled'))
        with self.lock:
            if daily is not None:self.state['firewallConfiguration'].update(enabled=daily.get('enabled',True) is True,time=daily.get('time','03:00'))
            self.state.update(enabled=enabled,interval=interval,targets=targets)
            if not enabled:self._next_run_at=None;self.state['nextRun']=None
            self._persist_locked()
        if enabled:self._schedule_next()
        self.wake.set()
        return self.get()

    def _claim_firewall_daily(self):
        with self.lock:
            now=self._now();daily=self.state['firewallConfiguration'];hour,minute=map(int,daily['time'].split(':'))
            if not daily['enabled'] or self._firewall_succeeded_today(now) or (now.hour,now.minute)<(hour,minute) or daily.get('lastAttemptDate')==now.date().isoformat() and not self._startup_catchup:return False
            self._startup_catchup=False
            daily['lastAttemptDate']=now.date().isoformat()
            self._persist_locked()
            return True

    def _refresh_target(self, target: str, start: date, today: date):
        progress = lambda message: self._update_progress("collecting", target, message)
        if target in {"detections", "xdr", "firewall"}:
            return self.refresh.refresh_detections(start, today, progress)
        if target == "inbound":
            return self.refresh.refresh_inbound(start, today, progress)
        if target == "dlp":
            return self.refresh.refresh_dlp_range(start, today, progress)
        if target == "outbound":
            return self.refresh.refresh_outbound_range(start, today, progress)
        if target == "endpoints":
            return self.refresh.refresh_endpoints(progress)
        if target == "organizations":
            return self.refresh.refresh_organizations(progress)
        if target == "aws":
            return self.refresh.refresh_aws(progress)
        return self.refresh.refresh_users(progress)

    def _update_progress(self, phase: str, target: str, message: str):
        self.log.info("scheduler phase=%s target=%s %s", phase, target, message)
        with self.lock:
            self.state.update(phase=phase, currentTarget=target, currentMessage=str(message))
            self._persist_locked()

    def _run_cycle(self,firewall_only=False):
        if not self.run_lock.acquire(blocking=False):
            self.log.warning("Scheduler cycle skipped because another cycle is running")
            return
        messages = []
        try:
            with self.lock:
                self.state["running"] = True
                self.state["lastResult"] = "수집 작업 실행 중"
                self.state.update(phase="collecting", currentTarget=None, currentMessage="수집 작업 준비 중")
                self._persist_locked()
            targets = ["firewall_configuration"] if firewall_only else self.get()["targets"]
            learner_selected = "learner" in targets
            collection_targets = [target for target in targets if target not in {"learner","firewall_configuration"}]
            upstream_ok = True
            if "firewall_configuration" in targets and self._claim_firewall_daily():
                try:
                    self._update_progress("collecting","firewall_configuration","Firewall Configuration 최신화")
                    if self.firewall_configuration_refresh is None:raise RuntimeError("collector_unavailable")
                    outcome=self.firewall_configuration_refresh()
                    success=not any(item.get('refresh_status')=='failed' for item in outcome.get('firewalls',{}).values())
                    state="SUCCESS" if success else "FAIL"
                except Exception:
                    state="FAIL"
                messages.append("firewall_configuration:"+("OK" if state=="SUCCESS" else "FAIL"))
                with self.lock:
                    if state=='SUCCESS':self.state['firewallConfiguration']['lastSuccessAt']=self._now().isoformat()
                    self.state['targetStatus']['firewall_configuration']={'time':self._display_time(time.time()),'status':state,'message':'Configuration Snapshot Refresh'}
                    self._persist_locked()
            if collection_targets and self.index is not None and hasattr(self.index, "start_fetch_job"):
                try:
                    self.log.info("Scheduler dispatching Fetcher targets=%s chain_index=true", collection_targets)
                    fetch_job = self.index.start_fetch_job(collection_targets, None, None, chain_index=True)
                    self.log.info("Scheduler Fetcher accepted job_id=%s", fetch_job.get("id"))
                    result = self.index.wait_for_fetch_job(fetch_job, lambda message: self._update_progress("collecting" if "FETCHING" in message or "수집" in message else "indexing", "fetcher", message), wait_for_index=True)
                    for target in collection_targets:
                        target_result = result.get(target) or {"status": "FAIL", "error": "결과 없음"}
                        state = target_result.get("status", "FAIL"); detail = target_result.get("error", "")
                        upstream_ok = upstream_ok and state == "SUCCESS"
                        messages.append(f"{target}:{'OK' if state == 'SUCCESS' else 'FAIL ' + detail}")
                        with self.lock:
                            self.state["targetStatus"][target] = {"time": self._display_time(time.time()), "status": state, "message": detail}
                            self._persist_locked()
                    if any(target != "aws" for target in collection_targets):
                        messages.append("index:OK")
                except Exception as exc:
                    self.log.exception("Scheduled Fetcher/Indexer chain failed")
                    messages.append(f"fetch/index:FAIL {type(exc).__name__}: {exc}")
                    upstream_ok = False
                    timestamp = self._display_time(time.time())
                    with self.lock:
                        for target in collection_targets:
                            self.state["targetStatus"][target] = {"time": timestamp, "status": "FAIL", "message": str(exc)}
                        self._persist_locked()
            elif collection_targets:
                upstream_ok = False
                messages.append("fetch/index:FAIL dispatcher unavailable")
                timestamp = self._display_time(time.time())
                with self.lock:
                    for target in collection_targets:
                        self.state["targetStatus"][target] = {"time": timestamp, "status": "FAIL", "message": "Fetcher dispatcher unavailable"}
                    self._persist_locked()
            if learner_selected:
                timestamp = self._display_time(time.time())
                if not upstream_ok:
                    messages.append("learner:SKIPPED upstream_index_failed")
                    status, detail = "SKIPPED", "upstream_index_failed"
                elif self.index is None or not hasattr(self.index, "start_learner_job"):
                    messages.append("learner:FAIL unavailable")
                    status, detail = "FAIL", "Learner unavailable"
                else:
                    try:
                        self._update_progress("learner", "learner", "최신 인덱스 기반 Incremental 분석 준비 중")
                        learner_job = self.index.start_learner_job(mode="incremental")
                        self.index.wait_for_learner_job(learner_job, lambda message: self._update_progress("learner", "learner", message))
                        messages.append("learner:OK"); status, detail = "SUCCESS", "Incremental 분석 완료"
                    except Exception as exc:
                        self.log.exception("Scheduled Learner final phase failed")
                        messages.append(f"learner:FAIL {type(exc).__name__}: {exc}"); status, detail = "FAIL", str(exc)
                with self.lock:
                    self.state["targetStatus"]["learner"] = {"time": timestamp, "status": status, "message": detail}
                    self._persist_locked()
            elif not collection_targets and "firewall_configuration" not in targets:
                messages.append("선택된 수집 대상 없음")
        except Exception as exc:
            self.log.exception("Scheduler cycle failed before completion")
            messages.append(f"scheduler:FAIL {type(exc).__name__}: {exc}")
        finally:
            with self.lock:
                self.state["lastRun"] = self._display_time(time.time())
                self.state["lastResult"] = " / ".join(messages) or "선택된 수집 대상 없음"
                self.state["running"] = False
                failed = any("FAIL" in message for message in messages)
                self.state.update(phase="failed" if failed else "idle", currentTarget=None, currentMessage="실패" if failed else "완료")
                self._persist_locked()
            self.run_lock.release()
            if self.get()["enabled"]:
                self._schedule_next(preserve_normal=firewall_only)

    def run_now(self, data=None):
        if data is not None:
            self.save(data)
        if self.run_lock.locked():
            return {**self.get(), "accepted": False}
        threading.Thread(target=self._run_cycle, daemon=True, name="smu-scheduler-manual").start()
        return {**self.get(), "accepted": True}

    def _loop(self):
        while True:
            with self.lock:
                enabled=self.state['enabled']
                daily=self._daily_due_at() if enabled else None
                times=[value for value in (self._next_run_at,daily) if value is not None] if enabled else []
            if not times:
                self.wake.wait();self.wake.clear();continue
            if self.wake.wait(max(0,min(times)-time.time())):
                self.wake.clear();continue
            firewall_only=daily is not None and (self._next_run_at is None or time.time()<self._next_run_at)
            if self.run_lock.locked():
                self.wake.wait(1);self.wake.clear();continue
            self._run_cycle(firewall_only=firewall_only)
