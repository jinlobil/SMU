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
                    key=str(key).replace('_','').casefold()
                    if key in {'path','filepath','filename','file','srcfile','sourcepath','targetpath'} or '\\' in item or re.match(r'^[a-zA-Z]:[/\\]',item):values.append(normalize_path(item))
                elif isinstance(item,(dict,list)):visit(item,depth+1)
        elif isinstance(value,list):
            for item in value:visit(item,depth+1)
    if record.get('source')=='Outbound Mail' and record.get('attachmentId'):
        # One Sensitive row represents one file; sibling mail attachments are RAW context.
        raw=record.get('raw') or record.get('row') or {}
        visit({'path':record.get('path'),'attachment':raw.get('attachment',{})})
    else:visit(record)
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

    @staticmethod
    def matches(rule,path):
        return DisplayFilter({'version':0,'items':[{**rule,'screens':['match']}]},'match').matches_path(path)

    def excluded(self,source,paths,screen,rules=None):
        return DisplayFilter({'version':0,'items':rules if rules is not None else self.list()['items']},screen).excluded(source,paths)



class DisplayFilter:
    """One request's normalized rules; no per-event configuration reads."""
    def __init__(self,data,screen):
        self.version=data['version'];self.rules=[]
        for rule in data['items']:
            if not rule.get('enabled',True) or screen not in rule.get('screens',[]):continue
            value=normalize_path(rule['value']);kind=rule['matching']
            pattern=re.compile(fnmatch.translate(value)) if kind=='wildcard' else None
            descendants=re.compile(fnmatch.translate(value.rstrip('\\')+'\\*')) if kind=='wildcard' else None
            self.rules.append((kind,value,pattern,descendants,rule.get('source','DLP')))

    def __bool__(self):return bool(self.rules)

    def matches_path(self,path,source=None):
        path=normalize_path(path)
        for kind,value,pattern,descendants,target in self.rules:
            if source is not None and ('DLP' if source=='File' else source)!=target:continue
            if kind=='exact' and path==value:return True
            if kind=='contains' and value in path:return True
            if kind=='path_prefix' and (path==value or path.startswith(value.rstrip('\\')+'\\')):return True
            if kind=='wildcard' and (pattern.fullmatch(path) or descendants.fullmatch(path)):return True
        return False

    def excluded(self,source,paths):
        return any(self.matches_path(path,source) for path in paths)

    def record_excluded(self,source,record):
        return self.excluded(source,file_paths(record)) if self and source in {'DLP','File','Outbound Mail'} else False
