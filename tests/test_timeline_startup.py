"""Verify the real lifespan's ordering without starting operating API workers."""
import ast,asyncio,logging
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
import pytest
from fastapi import FastAPI


def startup(events,fail=False):
 def initialize():
  events.append('initialize')
  if fail:raise RuntimeError('migration failed')
 tree=ast.parse((Path(__file__).resolve().parents[1]/'backend/app.py').read_text())
 module=ast.Module(body=[node for node in tree.body if isinstance(node,ast.AsyncFunctionDef) and node.name=='lifespan'],type_ignores=[])
 import time
 scope=dict(asyncio=asyncio,asynccontextmanager=asynccontextmanager,FastAPI=FastAPI,time=time,startup_log=logging.getLogger(__name__),timeline_service=SimpleNamespace(initialize=initialize),scheduler_service=SimpleNamespace(start=lambda:events.append('scheduler_start')),watchdog_manager=SimpleNamespace(start=lambda:events.append('workers_start'),stop=SimpleNamespace(set=lambda:events.append('workers_stop'))),install_windows_disconnect_handler=lambda loop:loop.get_exception_handler())
 exec(compile(module,'backend/app.py','exec'),scope)
 return scope['lifespan']


def test_migration_finishes_before_api_and_worker_start():
 events=[];lifespan=startup(events)
 async def run():
  async with lifespan(None):events.append('api_ready')
 asyncio.run(run())
 assert events==['initialize','workers_start','scheduler_start','api_ready','workers_stop']


def test_failed_migration_does_not_start_workers_or_serve_api():
 events=[];lifespan=startup(events,True)
 async def run():
  async with lifespan(None):events.append('api_ready')
 with pytest.raises(RuntimeError):asyncio.run(run())
 assert events==['initialize','workers_stop']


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
