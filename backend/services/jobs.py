import logging
import copy
import threading
import traceback
import uuid
from datetime import datetime, timezone
from typing import Callable


log = logging.getLogger("smu.jobs")
job_events = logging.getLogger("smu.job.events")


class JobBusyError(RuntimeError):
    pass


class JobManager:
    def __init__(self):
        self._jobs: dict[str, dict] = {}
        self._lock = threading.Lock()
        self._workers=set()

    def create(self, job_type: str, task: Callable[[Callable[[str], None]], dict], *, timeout_seconds: float | None = None) -> dict:
        job_id = str(uuid.uuid4())
        job = {"id": job_id, "type": job_type, "status": "queued", "message": "대기 중", "result": None, "error": None, "createdAt": self._now(), "finishedAt": None}
        if job_type=='firewall-path-analysis':
            job['progress']={'status':'queued','operation':'path_analysis','stage':'STARTING','message':'대기 중','current':0,'total':0,'updated_at':self._now()}
        with self._lock:
            if job_type=='firewall-path-analysis' and len(self._workers)>=2:
                raise JobBusyError('Firewall path analysis is busy')
            self._jobs[job_id] = job
            if job_type=='firewall-path-analysis':self._workers.add(job_id)
            created=copy.deepcopy(job)
        timer=None
        if timeout_seconds is not None:
            timer=threading.Timer(timeout_seconds,self._timeout,args=(job_id,))
            timer.daemon=True
            timer.start()
        try:threading.Thread(target=self._run, args=(job_id, task, timer), daemon=True, name=f"smu-job-{job_id[:8]}").start()
        except Exception:
            if timer is not None:timer.cancel()
            with self._lock:
                self._workers.discard(job_id)
                self._jobs[job_id].update(status='failed',finishedAt=self._now())
            raise
        return created

    def get(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return copy.deepcopy(job) if job else None

    def update_message(self, job_id: str, message: str) -> None:
        with self._lock:
            if self._jobs[job_id]['status'] in {'completed','failed'}:return
            if isinstance(message,dict):
                self._jobs[job_id]['progress']=dict(message)
                message=message.get('message','')
            self._jobs[job_id]["message"] = message

    def _timeout(self,job_id):
        with self._lock:
            job=self._jobs.get(job_id)
            if not job or job['status'] in {'completed','failed'}:return
            progress={**job.get('progress',{}),'status':'failed','stage':'FAILED','message':'작업 제한 시간 초과','updated_at':self._now()}
            job.update(status='failed',message='작업 제한 시간 초과',progress=progress,error={'message':'작업 제한 시간 초과'},finishedAt=self._now())

    def _run(self, job_id: str, task: Callable[[Callable[[str], None]], dict], timer=None) -> None:
        job_events.info("Job started job_id=%s type=%s", job_id, self._jobs[job_id]["type"])
        with self._lock:
            if self._jobs[job_id]["status"]=="failed":
                self._workers.discard(job_id)
                if timer is not None:timer.cancel()
                return
            self._jobs[job_id]["status"] = "running"
            self._jobs[job_id]["message"] = "작업 시작"
        try:
            result = task(lambda message: self.update_message(job_id, message))
            with self._lock:
                if self._jobs[job_id]['status']!='failed':self._jobs[job_id].update(status="completed", message="완료", result=result, finishedAt=self._now())
            job_events.info("Job completed job_id=%s type=%s", job_id, self._jobs[job_id]["type"])
        except Exception as exc:
            log.exception("Background job failed job_id=%s type=%s", job_id, self._jobs[job_id]["type"])
            with self._lock:
                job=self._jobs[job_id]
                if job['status']!='failed':
                    job.update(status="failed", message="실패", error={"message": f"{type(exc).__name__}: {exc}", "traceback": traceback.format_exc()}, finishedAt=self._now())
                    if job.get('progress'):job['progress'].update(status='failed',stage='FAILED',message='작업 실패',updated_at=self._now())
            job_events.warning("Job failed job_id=%s type=%s", job_id, self._jobs[job_id]["type"])
        finally:
            if timer is not None:timer.cancel()
            with self._lock:
                self._workers.discard(job_id)
                # Only the new large Path jobs have this retention policy.
                finished=[(identifier,item) for identifier,item in self._jobs.items()
                    if identifier not in self._workers and item['type']=='firewall-path-analysis' and item['status'] in {'completed','failed'}]
                for identifier,_ in sorted(finished,key=lambda pair:pair[1].get('finishedAt') or pair[1]['createdAt'])[:-8]:
                    self._jobs.pop(identifier,None)

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()
