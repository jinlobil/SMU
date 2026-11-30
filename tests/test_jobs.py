import threading

from backend.services.jobs import JobManager


def test_job_manager_completes_and_reports_result() -> None:
    manager = JobManager()
    finished = threading.Event()

    def task(progress):
        progress("working")
        finished.set()
        return {"rows": 3}

    created = manager.create("test", task)
    assert finished.wait(2)
    for _ in range(100):
        job = manager.get(created["id"])
        if job and job["status"] == "completed":
            break
        finished.wait(0.01)

    assert job["status"] == "completed"
    assert job["result"] == {"rows": 3}


def test_job_manager_persists_failure_details() -> None:
    manager = JobManager()

    def task(_progress):
        raise RuntimeError("expected failure")

    created = manager.create("test-failure", task)
    for _ in range(100):
        job = manager.get(created["id"])
        if job and job["status"] == "failed":
            break
        threading.Event().wait(0.01)

    assert job["status"] == "failed"
    assert "expected failure" in job["error"]["message"]


def test_creation_response_is_a_small_queued_snapshot_even_for_fast_tasks():
    manager=JobManager()
    created=manager.create('test-fast',lambda _: {'rows':list(range(100))})
    assert created['status']=='queued'
    assert created['result'] is None


def test_large_path_jobs_limit_concurrency_and_completed_history():
    import time
    import pytest
    from backend.services.jobs import JobBusyError
    manager=JobManager();release=threading.Event()
    def hold(_):release.wait(2);return {'done':True}
    first=manager.create('firewall-path-analysis',hold)
    second=manager.create('firewall-path-analysis',hold)
    try:
        with pytest.raises(JobBusyError):manager.create('firewall-path-analysis',hold)
    finally:release.set()
    for identifier in (first['id'],second['id']):
        deadline=time.monotonic()+2
        while manager.get(identifier)['status'] not in {'completed','failed'} and time.monotonic()<deadline:time.sleep(.005)
    for _ in range(10):
        created=manager.create('firewall-path-analysis',lambda _: {'done':True})
        deadline=time.monotonic()+2
        while manager.get(created['id'])['status']!='completed' and time.monotonic()<deadline:time.sleep(.005)
    deadline=time.monotonic()+2
    while len(manager._jobs)>8 and time.monotonic()<deadline:time.sleep(.005)
    assert len(manager._jobs)==8
    assert manager.get(first['id']) is None and manager.get(created['id'])['status']=='completed'
