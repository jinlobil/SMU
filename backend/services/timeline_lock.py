"""One reentrant writer per Timeline store across threads and OS processes."""
import os
import threading
import time
from pathlib import Path


class TimelineUnavailable(RuntimeError):
    """Index initialization/maintenance is required; never migrate in a query."""


class TimelineWriterLock:
    def __init__(self, path: Path):
        self.path = path
        self.process_id = os.getpid()
        self.thread_lock = threading.RLock()
        self.depth = 0
        self.handle = None

    def __enter__(self):
        if self.process_id != os.getpid():
            if self.handle is not None:self.handle.close()
            self.thread_lock=threading.RLock();self.depth=0;self.handle=None;self.process_id=os.getpid()
        self.thread_lock.acquire()
        try:
            if not self.depth:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.handle = self.path.open('a+b')
                if self.path.stat().st_size == 0:
                    self.handle.write(b'\0'); self.handle.flush()
                deadline = time.monotonic() + 5
                while True:
                    try:
                        self.handle.seek(0)
                        if os.name == 'nt':
                            import msvcrt
                            msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(self.handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimelineUnavailable('Timeline 인덱스 작업이 진행 중입니다. 잠시 후 다시 시도하세요.')
                        time.sleep(.025)
            self.depth += 1
            return self
        except BaseException:
            if self.handle is not None and not self.depth:
                self.handle.close(); self.handle = None
            self.thread_lock.release()
            raise

    def __exit__(self, *_):
        try:
            self.depth -= 1
            if not self.depth:
                try:
                    self.handle.seek(0)
                    if os.name == 'nt':
                        import msvcrt
                        msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(self.handle, fcntl.LOCK_UN)
                finally:
                    self.handle.close(); self.handle = None
        finally:
            self.thread_lock.release()


_registry = {}
_registry_lock = threading.Lock()


def writer_lock(path):
    path=Path(path).resolve()
    with _registry_lock:
        return _registry.setdefault(str(path),TimelineWriterLock(path))
