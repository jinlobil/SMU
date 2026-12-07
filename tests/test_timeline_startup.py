"""Verify the real lifespan's ordering without starting operating API workers."""
import ast,asyncio,logging
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
import pytest
from fastapi import FastAPI


def test_backend_starts_before_slow_timeline_initialization(tmp_path):
 from test_timeline_initialization import app_fixture,wait
 from fastapi.testclient import TestClient
 import threading,time
 app,manager,jobs,events=app_fixture(tmp_path)
 release=threading.Event();entered=threading.Event();original=manager.store.initialize
 def slow(**kwargs):entered.set();assert release.wait(5);return original(**kwargs)
 manager.store.initialize=slow
 started=time.perf_counter()
 with TestClient(app) as client:
  assert time.perf_counter()-started<1 and entered.wait(1)
  assert client.get('/api/health').status_code==200
  assert events[:2]==['workers_start','scheduler_start']
  release.set();wait(manager)


def test_failed_timeline_job_does_not_stop_backend_startup(tmp_path):
 from test_timeline_initialization import app_fixture,wait
 from fastapi.testclient import TestClient
 app,manager,jobs,events=app_fixture(tmp_path)
 manager.store.initialize=lambda **kwargs:(_ for _ in ()).throw(RuntimeError('migration failed'))
 with TestClient(app) as client:
  wait(manager,'FAILED')
  assert client.get('/api/health').status_code==200
  assert events[:2]==['workers_start','scheduler_start']


def test_scheduler_start_is_explicit_and_idempotent_during_backend_boot(tmp_path,monkeypatch):
 from backend.services.settings import SchedulerService
 import threading
 started=[]
 class Thread:
  def __init__(self,**kwargs):self.alive=False
  def is_alive(self):return self.alive
  def start(self):self.alive=True;started.append('scheduler')
 monkeypatch.setattr(threading,'Thread',Thread)
 scheduler=SchedulerService(tmp_path,None,autostart=False)
 assert started==[]
 scheduler.start();scheduler.start()
 assert started==['scheduler']
