"""Observe the actual first response body send without buffering the Timeline payload."""
import logging
import time

log=logging.getLogger('smu.timeline.performance')


class TimelineResponseTiming:
    def __init__(self,app):self.app=app

    async def __call__(self,scope,receive,send):
        if scope['type']!='http' or scope.get('path')!='/api/timeline':
            await self.app(scope,receive,send);return
        started=time.perf_counter();sent=False;status=None;payload_bytes=0
        async def timed_send(message):
            nonlocal sent,status,payload_bytes
            await send(message)
            if message['type']=='http.response.start':status=message['status']
            elif message['type']=='http.response.body':
                payload_bytes+=len(message.get('body',b''))
                if not sent:
                    sent=True
                    log.info('[TimelineSearch] phase=first_response_sent status=%s first_response_ms=%.3f',status,(time.perf_counter()-started)*1000)
                if not message.get('more_body',False):log.info('[TimelineSearch] phase=response_complete payload_bytes=%s',payload_bytes)
        await self.app(scope,receive,timed_send)
