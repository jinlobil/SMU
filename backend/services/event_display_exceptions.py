"""JSON settings for frontend-only event display filtering; no index writes."""
import json
import uuid
import threading
from backend.services.exceptions import ExceptionService


_RULE_LOCKS={}
_RULE_LOCK=threading.Lock()


class EventDisplayExceptionService(ExceptionService):
    def __init__(self,root):
        super().__init__(root)
        self.path=self.directory/'event_display_exceptions.json'
        with _RULE_LOCK:self.lock=_RULE_LOCKS.setdefault(str(self.path.resolve()),threading.RLock())

    def list(self,kind=None):
        self._cache_checked_at.pop(self.path,None)
        return self._load(self.path)

    def save(self,payload,item_id=''):
        name=str(payload.get('name','')).strip();value=str(payload.get('value','')).strip()
        matching=payload.get('matching','path_prefix');screens=payload.get('screens',['timeline','sensitive'])
        if not name or not value:raise ValueError('이름과 경로 값을 입력하세요.')
        if payload.get('source','DLP') not in {'DLP','Outbound Mail'} or payload.get('field','file_path')!='file_path':raise ValueError('DLP 또는 Outbound Mail File Path 예외를 지원합니다.')
        if matching not in {'exact','contains','path_prefix','wildcard'}:raise ValueError('Matching 방식이 올바르지 않습니다.')
        if not isinstance(screens,list) or not screens or set(screens)-{'timeline','sensitive'}:raise ValueError('적용 화면이 올바르지 않습니다.')
        if len(value)>2048:raise ValueError('경로가 너무 깁니다.')
        with self.lock:
            data=json.loads(json.dumps(self.list()));old=next((item for item in data['items'] if item['id']==item_id),None)
            if item_id and not old:raise KeyError(item_id)
            item={'id':item_id or 'event-'+uuid.uuid4().hex,'name':name,'source':payload.get('source','DLP'),'field':'file_path','matching':matching,'value':value,'screens':screens,'description':str(payload.get('description','')).strip(),'enabled':bool(payload.get('enabled',True)),'updatedAt':self._now()}
            data['items']=[item if row['id']==item_id else row for row in data['items']]
            if not old:data['items'].append(item)
            data['version']+=1;self._write(self.path,data)
            return item, [entry for entry in (old,item) if entry]

    def delete(self,item_id):
        with self.lock:
            data=json.loads(json.dumps(self.list()));old=next((item for item in data['items'] if item['id']==item_id),None)
            if not old:raise KeyError(item_id)
            data['items']=[item for item in data['items'] if item['id']!=item_id];data['version']+=1;self._write(self.path,data)
            return [old]
