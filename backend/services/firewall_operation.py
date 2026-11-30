"""Cooperative bounds and actual-stage progress for in-process Firewall work."""
import time
from datetime import datetime, timezone


class OperationProgress:
    def __init__(self, operation, callback=None, *, timeout=60, max_work=1000000):
        self.operation=operation;self.callback=callback
        self.deadline=time.monotonic()+timeout;self.work=0;self.max_work=max_work
        self.seen=set();self.published_at=0.0;self.scope={}

    def check(self):
        self.work+=1
        if time.monotonic()>=self.deadline:raise TimeoutError('Firewall operation timed out')
        if self.work>self.max_work:raise TimeoutError('Firewall analysis work limit exceeded')

    def set_scope(self,current,total):
        self.scope={'scope_current':current,'scope_total':total}

    def __call__(self,stage,message,current=0,total=0,**details):
        self.check()
        now=time.monotonic()
        if stage in self.seen and now-self.published_at<0.1 and stage!='COMPLETED':return
        self.seen.add(stage);self.published_at=now
        if self.callback:self.callback({'status':'completed' if stage=='COMPLETED' else 'running','operation':self.operation,
            'stage':stage,'message':message,'current':current,'total':total,
            'updated_at':datetime.now(timezone.utc).isoformat(),**self.scope,**details})

    def fail(self,message):
        if self.callback:self.callback({'status':'failed','operation':self.operation,'stage':'FAILED','message':message,
            'current':0,'total':0,'updated_at':datetime.now(timezone.utc).isoformat()})

    def published(self,message):
        # Publication is the commit point. A deadline crossed while writing the
        # pointer must not turn an already valid, active generation into a failure.
        if self.callback:self.callback({'status':'completed','operation':self.operation,'stage':'COMPLETED','message':message,
            'current':1,'total':1,'updated_at':datetime.now(timezone.utc).isoformat()})
