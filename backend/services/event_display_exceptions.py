"""Display-only DLP rules. Never edit collected source logs or endpoint policies."""
import fnmatch
import json
import ntpath
import re
import uuid
import threading
from pathlib import Path

from backend.services.exceptions import ExceptionService


def normalize_path(value):
    value=str(value or '').strip().strip('"').replace('/','\\')
    return ntpath.normpath(value).casefold() if value else ''


def file_paths(record):
    values=[]
    def visit(value,depth=0):
        if depth>5:return
        if isinstance(value,dict):
            for key,item in value.items():
                if str(key).replace('_','').casefold() in {'path','filepath','filename','source','destination','destinationdetail','file','srcfile','sourcepath','targetpath'} and isinstance(item,str):
                    if '\\' in item or re.match(r'^[a-zA-Z]:[/\\]',item):values.append(normalize_path(item))
                elif isinstance(item,(dict,list)):visit(item,depth+1)
        elif isinstance(value,list):
            for item in value:visit(item,depth+1)
    visit(record)
    if record.get('paths'):values.extend(record['paths'])
    return list(dict.fromkeys(value for value in values if value))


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
        if payload.get('source','DLP')!='DLP' or payload.get('field','file_path')!='file_path':raise ValueError('현재 DLP File Path 예외를 지원합니다.')
        if matching not in {'exact','contains','path_prefix','wildcard'}:raise ValueError('Matching 방식이 올바르지 않습니다.')
        if not isinstance(screens,list) or not screens or set(screens)-{'timeline','sensitive'}:raise ValueError('적용 화면이 올바르지 않습니다.')
        if len(value)>2048:raise ValueError('경로가 너무 깁니다.')
        with self.lock:
            data=json.loads(json.dumps(self.list()));old=next((item for item in data['items'] if item['id']==item_id),None)
            if item_id and not old:raise KeyError(item_id)
            item={'id':item_id or 'event-'+uuid.uuid4().hex,'name':name,'source':'DLP','field':'file_path','matching':matching,'value':value,'screens':screens,'description':str(payload.get('description','')).strip(),'enabled':bool(payload.get('enabled',True)),'updatedAt':self._now()}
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

    @staticmethod
    def matches(rule,path):
        value=normalize_path(rule['value']);path=normalize_path(path)
        if rule['matching']=='exact':return path==value
        if rule['matching']=='contains':return value in path
        if rule['matching']=='path_prefix':return path==value or path.startswith(value.rstrip('\\')+'\\')
        return fnmatch.fnmatchcase(path,value) or fnmatch.fnmatchcase(path,value.rstrip('\\')+'\\*')

    def excluded(self,source,paths,screen,rules=None):
        if source not in {'DLP','File'}:return False
        return any(rule.get('enabled',True) and screen in rule.get('screens',[]) and any(self.matches(rule,path) for path in paths) for rule in (rules if rules is not None else self.list()['items']))

    def reconcile(self,changed=None,progress=lambda message:None):
        from backend.services.timeline import TimelineService
        from backend.services.sensitive_display_index import SensitiveDisplayIndex
        timeline=TimelineService(self.root)
        result={}
        if timeline.index_path.exists():
            from backend.services.timeline_store import VERSION
            with timeline.store.connection() as db:version=db.execute('PRAGMA user_version').fetchone()[0]
            if version!=VERSION:timeline.ensure_index()
            result['timeline']=timeline.store.apply_display_rules(changed)
        result['sensitive']=SensitiveDisplayIndex(self.root).reconcile(changed)
        progress('이벤트 표시 예외 인덱스 반영 완료')
        return result
