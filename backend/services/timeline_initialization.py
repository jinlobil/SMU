"""Timeline preparation is an isolated job, never an application startup barrier."""
import copy
import logging
import sqlite3
import threading
import time
from datetime import datetime,timezone

from backend.services.timeline_lock import TimelineUnavailable
from backend.services.timeline_store import VERSION

log=logging.getLogger('smu.timeline.initialization')


class TimelineInitialization:
    def __init__(self,service,jobs):
        self.service=service;self.store=service.store;self.jobs=jobs
        self.lock=threading.RLock();self.cancelled=threading.Event();self.finished=threading.Event()
        self.state={'status':'INITIALIZING','stage':'not_checked','processed':None,'total':None,'job_id':None,'current_version':None,'target_version':VERSION,'message':'Timeline 인덱스를 확인합니다.','error':None}
        self._active=False;self._mode='INITIALIZING';self._prepared=False
        self.store.initialization_status=lambda:self.snapshot()['status']

    def snapshot(self):
        with self.lock:return copy.deepcopy(self.state)

    def prepare(self):
        """Bounded readonly probe only; no Cache scan, DDL, locks, or migration."""
        started=time.perf_counter();log.info('Timeline startup: begin; checking schema')
        try:probe=self.store.probe()
        except Exception as exc:
            probe={'ready':False,'current_version':None,'reason':'probe_failed','exception_type':type(exc).__name__}
        with self.lock:
            self._prepared=True;self.state.update(current_version=probe.get('current_version'),stage='checked',error=None)
            if probe.get('ready'):
                self.state.update(status='READY',stage='complete',message='Timeline 인덱스 준비 완료')
            else:
                self._mode='MIGRATING' if probe.get('current_version') is not None and probe.get('has_events') and probe['current_version']!=VERSION else 'REINDEXING' if not probe.get('has_events') else 'INITIALIZING'
                self.state.update(status='INITIALIZING',message='Timeline 인덱스를 백그라운드에서 준비합니다.')
        log.info('Timeline startup: current_version=%s target_version=%s migration_required=%s reason=%s probe_ms=%.1f; backend startup will continue',probe.get('current_version'),VERSION,not probe.get('ready'),probe.get('reason'),(time.perf_counter()-started)*1000)
        return self.snapshot()

    def start(self):
        with self.lock:
            if self._active:return self.snapshot()
            if not self._prepared:self.prepare()
            if self.state['status']=='READY':return self.snapshot()
            self._active=True;self.cancelled.clear();self.finished.clear()
            self.state.update(status='INITIALIZING',stage='scheduled',error=None,message='Timeline 초기화 작업 대기 중')
            try:
                job=self.jobs.create('timeline-initialization',self._run)
                self.state['job_id']=job['id']
                log.info('Timeline startup: initialization job scheduled job_id=%s',job['id'])
            except Exception as exc:
                self._active=False;self.finished.set();self.state.update(status='FAILED',stage='scheduled',error={'exception_type':type(exc).__name__},message='Timeline 초기화 작업을 시작하지 못했습니다.')
                log.exception('Timeline initialization failed: stage=scheduled')
            return self.snapshot()

    def _progress(self,progress):
        if self.cancelled.is_set():raise TimelineUnavailable('Timeline 초기화가 중단되었습니다. 다음 실행 시 다시 준비합니다.')
        with self.lock:
            old=self.state['stage'];self.state.update(progress)
            if progress['stage']=='migration':self._mode='MIGRATING'
            elif progress['stage']=='cache_scan':self._mode='REINDEXING'
            if progress['stage']=='events':self.state.update(events_processed=progress.get('processed'),events_total=progress.get('total'))
            self.state['status']=self._mode
            self.state['updated_at']=datetime.now(timezone.utc).isoformat()
            job_progress={**self.state,'current':self.state.get('processed')}
        if old!=progress['stage'] or (progress.get('processed') is not None and progress['processed']%10000==0):
            log.info('Timeline initialization: stage=%s processed=%s total=%s elapsed_seconds=%.3f',progress['stage'],progress.get('processed'),progress.get('total'),time.perf_counter()-self._started)
        self._job_progress(job_progress)

    def _run(self,progress):
        self._job_progress=progress;self._started=time.perf_counter()
        try:
            self.store.initialize(progress=self._progress,cancelled=self.cancelled)
            with self.lock:self.state.update(status='READY',stage='complete',message='Timeline 인덱스 준비 완료',current_version=VERSION,error=None,processed=self.state.get('events_processed'),total=self.state.get('events_total'))
            progress({**self.snapshot(),'current':self.state.get('processed')})
            log.info('Timeline initialization: complete elapsed_seconds=%.3f',time.perf_counter()-self._started)
            return self.snapshot()
        except Exception as exc:
            with self.lock:
                stage=self.state['stage'];self.state.update(status='FAILED',message='Timeline 인덱스 준비에 실패했습니다. 다른 메뉴는 계속 사용할 수 있습니다.',error={'stage':stage,'exception_type':type(exc).__name__,'sqlite_errorcode':getattr(exc,'sqlite_errorcode',None)})
            progress({**self.snapshot(),'current':self.state.get('processed')})
            log.exception('Timeline initialization failed: stage=%s',stage)
            raise TimelineUnavailable('Timeline initialization failed: stage='+stage) from None
        finally:
            with self.lock:self._active=False
            self.finished.set()

    def close(self):
        self.cancelled.set()
        self.finished.wait(.2) if self._active else None
