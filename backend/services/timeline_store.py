"""Versioned Timeline Search/RAW stores with startup migration and WAL readers."""
import base64
import hashlib
import json
import logging
import sqlite3
import time
from collections import Counter
from contextlib import contextmanager, nullcontext
from pathlib import Path

from backend.services.event_display_exceptions import EventDisplayExceptionService, file_paths
from backend.services.endpoints import normalize_key as identity_key
from backend.services.timeline_lock import TimelineUnavailable, writer_lock

VERSION=5
FIELDS=('time','source','user','userId','dept','asset','event','direction','peer','summary','indicator')
log=logging.getLogger('smu.timeline.performance')


def normalized(value):return str(value or '').strip().casefold()
def digest(value):return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def encoded(value):return ''.join('x'+format(byte,'02x') for byte in normalized(value).encode())


def cursor_encode(value):return base64.urlsafe_b64encode(json.dumps(value,separators=(',',':')).encode()).decode().rstrip('=')
def cursor_decode(value):
    try:
        if len(value)>4096:raise ValueError()
        data=json.loads(base64.urlsafe_b64decode(value+'='*((-len(value))%4)))
        if not isinstance(data,dict) or not isinstance(data.get('query'),str) or not isinstance(data.get('revision'),str):raise ValueError()
        if not isinstance(data.get('last'),list) or len(data['last']) not in (2,4) or not all(isinstance(value,str) for value in data['last']):raise ValueError()
        return data
    except Exception as exc:raise ValueError('Cursor 형식이 올바르지 않습니다.') from exc


class TimelineStore:
    def __init__(self,root,owner):
        self.root=Path(root);self.path=self.root/'cache/index/timeline_index.db';self.raw_path=self.path.with_name('timeline_raw.db');self.owner=owner
        self.exceptions=EventDisplayExceptionService(root)
        self.lock=writer_lock(self.path.with_suffix('.writer.lock'))
        self._raw_writers={}
        self.initialization_status=None
        self._progress=None;self._cancelled=None;self._progress_total=None

    def initialize_journals(self):
        """Only Store initialization may establish journal modes; readers never do."""
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.lock:
            for path in (self.path,self.raw_path):
                db=sqlite3.connect(path,timeout=5)
                try:
                    if db.execute('PRAGMA journal_mode').fetchone()[0].lower()!='wal':
                        deadline=time.monotonic()+5
                        while True:
                            try:
                                if db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower()!='wal':
                                    raise TimelineUnavailable('Timeline WAL 초기화를 완료하지 못했습니다.')
                                break
                            except sqlite3.OperationalError as exc:
                                if getattr(exc,'sqlite_errorcode',0)&255 not in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED) or time.monotonic()>=deadline:raise
                                time.sleep(.025)
                    if path==self.raw_path:
                        db.execute('CREATE TABLE IF NOT EXISTS timeline_raw(event_id TEXT PRIMARY KEY,raw_json TEXT NOT NULL)')
                        db.commit()
                finally:db.close()

    @contextmanager
    def connection(self,write=False):
        # Setup is inside try/finally too: a failed ATTACH/PRAGMA must not leak a handle.
        db=raw=None
        guard=self.lock if write else nullcontext()
        with guard:
            try:
                db=sqlite3.connect(self.path if write else self.path.resolve().as_uri()+'?mode=ro',uri=not write,timeout=5)
                db.row_factory=sqlite3.Row;db.execute('PRAGMA busy_timeout=5000')
                if write:
                    raw=sqlite3.connect(self.raw_path,timeout=5)
                    raw.execute('PRAGMA busy_timeout=5000')
                    self._raw_writers[id(db)]=raw
                else:
                    db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                if write and self._cancelled is not None:
                    db.set_progress_handler(lambda:int(self._cancelled.is_set()),10000)
                    raw.set_progress_handler(lambda:int(self._cancelled.is_set()),10000)
                yield db
                if write:
                    self.notify('commit')
                    # RAW is immutable and durable before publishing its ID in Search.
                    # A crash can leave unreferenced RAW, never a published missing RAW.
                    raw.commit();db.commit()
            except BaseException:
                if db is not None and write:db.rollback()
                if raw is not None:raw.rollback()
                raise
            finally:
                if db is not None:
                    self._raw_writers.pop(id(db),None);db.close()
                if raw is not None:raw.close()

    def schema(self,db):
        self.notify('schema')
        statements=[
            '''CREATE TABLE IF NOT EXISTS timeline_events(event_id TEXT PRIMARY KEY,group_id TEXT NOT NULL,time TEXT NOT NULL,source TEXT NOT NULL,user TEXT,user_id TEXT,dept TEXT,asset TEXT,event TEXT,direction TEXT,peer TEXT,summary TEXT,indicator TEXT,email TEXT,principal TEXT,source_file TEXT,original_user TEXT,original_dept TEXT,paths TEXT,visible INTEGER NOT NULL DEFAULT 1)''',
            'CREATE INDEX IF NOT EXISTS idx_timeline_group_time ON timeline_events(group_id,visible,time DESC,event_id DESC)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_source_time ON timeline_events(source,visible,time DESC,event_id DESC)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_source_file ON timeline_events(source_file)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_asset ON timeline_events(asset COLLATE NOCASE)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_peer ON timeline_events(peer COLLATE NOCASE)',
            'CREATE TABLE IF NOT EXISTS timeline_paths(event_id TEXT,path TEXT COLLATE NOCASE,PRIMARY KEY(path,event_id))',
            'CREATE INDEX IF NOT EXISTS idx_timeline_paths_event ON timeline_paths(event_id)',
            'CREATE TABLE IF NOT EXISTS timeline_values(value_id INTEGER PRIMARY KEY,value TEXT NOT NULL UNIQUE COLLATE NOCASE)',
            "CREATE VIRTUAL TABLE IF NOT EXISTS timeline_value_fts USING fts5(encoded,content='',tokenize='trigram')",
            'CREATE TABLE IF NOT EXISTS timeline_event_values(event_id TEXT,kind TEXT,value_id INTEGER,PRIMARY KEY(event_id,kind,value_id)) WITHOUT ROWID',
            'CREATE INDEX IF NOT EXISTS idx_timeline_value_events ON timeline_event_values(value_id,kind,event_id)',
            'CREATE TABLE IF NOT EXISTS timeline_groups(group_id TEXT PRIMARY KEY,bucket TEXT,source TEXT,event TEXT,count INTEGER,latest_time TEXT)',
            'CREATE INDEX IF NOT EXISTS idx_timeline_groups_order ON timeline_groups(bucket DESC,source,event,group_id)',
            'CREATE TABLE IF NOT EXISTS timeline_summary(day TEXT,source TEXT,event_count INTEGER,group_count INTEGER,PRIMARY KEY(day,source)) WITHOUT ROWID',
            'CREATE TABLE IF NOT EXISTS timeline_metadata(key TEXT PRIMARY KEY,value TEXT)',
            'CREATE TABLE IF NOT EXISTS timeline_identity_aliases(name_key TEXT,alias TEXT,encoded TEXT,PRIMARY KEY(name_key,alias)) WITHOUT ROWID',
        ]
        for statement in statements:db.execute(statement)

    def meta(self,db,key,default=''):
        row=db.execute('SELECT value FROM timeline_metadata WHERE key=?',(key,)).fetchone()
        return row[0] if row else default

    def set_meta(self,db,key,value):db.execute('INSERT OR REPLACE INTO timeline_metadata VALUES (?,?)',(key,str(value)))

    def identity_stamp(self):
        paths=[self.root/'cache'/name for name in ('users.json','endpoints.json','user_groups.json','organizations.json')]
        paths += [self.root/'env'/name for name in ('User_group_env.txt','Report_exception_List.txt')]
        paths += [self.root/'env/exceptions'/name for name in ('user_exceptions.json','department_exceptions.json')]
        return digest([(str(path),path.stat().st_mtime_ns,path.stat().st_size) if path.exists() else (str(path),0,0) for path in paths])

    def probe(self):
        """Startup may only inspect small readonly metadata, with a short busy bound."""
        result={'ready':False,'current_version':None,'has_events':False,'reason':'missing_index'}
        if not self.path.exists():return result
        db=None
        try:
            db=sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.05)
            db.execute('PRAGMA query_only=ON');db.execute('PRAGMA busy_timeout=50')
            result['current_version']=db.execute('PRAGMA user_version').fetchone()[0]
            result['has_events']=bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_events'").fetchone())
            if result['current_version']!=VERSION:result['reason']='schema_version';return result
            if not self.raw_path.exists():result['reason']='raw_missing';return result
            if db.execute('PRAGMA journal_mode').fetchone()[0]!='wal':result['reason']='journal_setup';return result
            raw=sqlite3.connect(self.raw_path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.05)
            try:
                if raw.execute('PRAGMA journal_mode').fetchone()[0]!='wal' or not raw.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_raw'").fetchone():result['reason']='raw_setup';return result
            finally:raw.close()
            if self.meta(db,'identity_stamp')!=self.identity_stamp():result['reason']='identity_update';return result
            if self.meta(db,'display_rule_version')!=str(self.exceptions.list()['version']):result['reason']='rule_update';return result
            result.update(ready=True,reason='current')
        except sqlite3.Error as exc:result.update(reason='probe_failed',exception_type=type(exc).__name__)
        finally:
            if db is not None:db.close()
        return result

    def notify(self,stage,processed=None,total=None,message=None,**details):
        if self._cancelled is not None and self._cancelled.is_set():raise TimelineUnavailable('Timeline 초기화 중단')
        if self._progress:self._progress({'stage':stage,'processed':processed,'total':total,'message':message or 'Timeline 인덱스 준비 중 · '+stage,**details})

    def ensure(self,check_rules=True):
        """Readiness check only. Search/detail/count/RAW must never initialize or migrate."""
        if check_rules and self.initialization_status is not None and self.initialization_status()!='READY':
            raise TimelineUnavailable('Timeline 인덱스를 준비 중이거나 준비에 실패했습니다. Timeline 상태를 확인하세요.')
        if not self.path.exists() or not self.raw_path.exists():
            raise TimelineUnavailable('Timeline 초기화가 필요합니다. Backend 시작/인덱스 초기화 상태를 확인하세요.')
        with self.connection() as db:
            if db.execute('PRAGMA user_version').fetchone()[0]!=VERSION:
                raise TimelineUnavailable('Timeline Schema 초기화가 필요합니다. Backend를 다시 시작하세요.')
            if check_rules and self.meta(db,'display_rule_version')!=str(self.exceptions.list()['version']):
                raise TimelineUnavailable('이벤트 표시 예외를 인덱스에 반영 중입니다. 잠시 후 다시 조회하세요.')
        return 0.0

    def initialize(self,progress=None,cancelled=None):
        """Called by the dedicated initialization job, never by startup/search/scheduler."""
        with self.lock:
            self._progress=progress;self._cancelled=cancelled;self._progress_total=None
            try:
                self.notify('journals')
                self.initialize_journals()
                with self.connection() as db:
                    version=db.execute('PRAGMA user_version').fetchone()[0]
                    has_events=bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_events'").fetchone())
                if not has_events:
                    from backend.services.timeline import ALL_SOURCES
                    self.notify('cache_scan')
                    events=self.owner.all_events(set(ALL_SOURCES),progress=lambda message:self.notify('cache_scan',message=message)) if progress else self.owner.all_events(set(ALL_SOURCES))
                    self.replace(events,full=True)
                elif version!=VERSION:
                    self.notify('migration',current_version=version,target_version=VERSION)
                    self.migrate()
                self.notify('metadata')
                self.synchronize_metadata()
                self.notify('complete')
            finally:self._progress=None;self._cancelled=None;self._progress_total=None

    def synchronize_metadata(self):
        self.ensure(check_rules=False)
        stamp=self.identity_stamp()
        with self.connection() as db:
            old=self.meta(db,'identity_stamp');rule_version=self.meta(db,'display_rule_version')
        if old!=stamp:self.refresh_identities(stamp)
        if rule_version!=str(self.exceptions.list()['version']):self.apply_display_rules()

    def migrate(self):
        with self.lock,self.connection(True) as db:
            if db.execute('PRAGMA user_version').fetchone()[0]==VERSION:return
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='timeline_events'").fetchone()
            db.execute('BEGIN IMMEDIATE')
            if exists:
                db.execute('ALTER TABLE timeline_events RENAME TO timeline_legacy_migration')
                for index in db.execute('PRAGMA index_list(timeline_legacy_migration)').fetchall():
                    if not index['name'].startswith('sqlite_autoindex_'):db.execute('DROP INDEX "'+index['name'].replace('"','""')+'"')
            self.schema(db)
            for table in ('timeline_event_values','timeline_paths','timeline_identity_aliases'):db.execute('DELETE FROM '+table)
            self.notify('fts')
            self.clear_search_values(db)
            count=0
            if exists:
                old_count=db.execute('SELECT COUNT(*) FROM timeline_legacy_migration').fetchone()[0]
                self._progress_total=old_count
                columns={row[1] for row in db.execute('PRAGMA table_info(timeline_legacy_migration)')}
                raw_map=self.owner.legacy_raw_map() if 'raw_json' not in columns and 'event_id' not in columns else {}
                def events():
                    nonlocal count
                    for row in db.execute('SELECT * FROM timeline_legacy_migration'):
                        row=dict(row)
                        event={key:row.get('user_id' if key=='userId' else key,'') for key in FIELDS}
                        event['sourceFile']=row.get('source_file',row.get('cache_file',''))
                        event.update(email=row.get('email',''),principal=row.get('principal',''))
                        if row.get('paths'):event['paths']=json.loads(row['paths'])
                        if row.get('event_id'):event['_migration_event_id']=row['event_id']
                        if 'original_user' in columns:event['identityBase']={'user':row['original_user'],'dept':row['original_dept']}
                        if 'raw_json' in columns:event['raw']=json.loads(row.get('raw_json') or '{}')
                        elif 'event_id' in columns:
                            raw=self._raw_writers[id(db)].execute('SELECT raw_json FROM timeline_raw WHERE event_id=?',(row['event_id'],)).fetchone()
                            if raw is None:raise TimelineUnavailable('기존 Timeline RAW reference가 누락되었습니다. 원본 인덱스를 보존했습니다.')
                            event['raw']=json.loads(raw[0])
                        else:event['raw']=raw_map.get(self.owner._event_key(event),{})
                        count+=1;yield event
                self._insert(db,events(),full=True)
                self.notify('validation',count,old_count)
                if count!=old_count or db.execute('SELECT COUNT(*) FROM timeline_events').fetchone()[0]!=old_count:raise RuntimeError('Timeline migration row validation failed')
                db.execute('DROP TABLE timeline_legacy_migration')
            else:self._insert(db,[],full=True)
            db.execute(f'PRAGMA user_version={VERSION}')

    @staticmethod
    def clear_search_values(db):
        db.execute("INSERT INTO timeline_value_fts(timeline_value_fts) VALUES ('delete-all')")
        db.execute("DELETE FROM timeline_values")

    def _value_id(self,db,value,cache):
        value=normalized(value)
        if value not in cache:
            row=db.execute('SELECT value_id FROM timeline_values WHERE value=?',(value,)).fetchone()
            if row:identifier=row[0]
            else:
                identifier=db.execute('INSERT INTO timeline_values(value) VALUES (?)',(value,)).lastrowid
                db.execute('INSERT INTO timeline_value_fts(rowid,encoded) VALUES (?,?)',(identifier,encoded(value)))
            if len(cache)>100000:cache.clear()
            cache[value]=identifier
        return cache[value]

    def _identity_aliases(self,db,aliases):
        db.execute('DELETE FROM timeline_identity_aliases')
        db.executemany('INSERT INTO timeline_identity_aliases VALUES (?,?,?)',[(name,alias,encoded(alias)) for name,values in aliases.items() for alias in values])

    def _links(self,db,identifier,event,cache):
        # Preserve the former searchable field sets, including cross-field phrases.
        # Concatenation is performed once during indexing, never as a runtime LIKE scan.
        identity=[str(event.get(key,'') or '') for key in ('user','userId','dept','asset')]
        text=[str(event.get(key,'') or '') for key in FIELDS]
        rows=[]
        for kind,values in (('identity',identity),('text',text),('path',event.get('paths',[]))):
            for value in {*values,' '.join(values)}:
                if value:rows.append((identifier,kind,self._value_id(db,value,cache)))
        db.executemany('INSERT OR IGNORE INTO timeline_event_values VALUES (?,?,?)',rows)

    def _insert(self,db,events,full=False):
        self.notify('identity')
        identity_stamp=self.identity_stamp()
        identities,aliases=self.owner._identities();self._identity_aliases(db,aliases);rules=self.exceptions.list();cache={};duplicates=Counter();dirty=set()
        total=len(events) if hasattr(events,'__len__') else self._progress_total
        self.notify('events',0,total,'Timeline 이벤트 / RAW / FTS 준비 중')
        processed=0
        for original in events:
            base={key:str(original.get(key,'') or '') for key in (*FIELDS,'email','principal')}
            saved=original.get('identityBase',{})
            for key in ('user','dept'):base[key]=saved.get(key,base[key])
            event=self.owner._apply_identity(base,identities)
            paths=original.get('paths') or file_paths({**original,'raw':original.get('raw',{})})
            source_file=str(original.get('sourceFile',''))
            token=original.get('event_id') or original.get('id')
            key=digest([source_file,*[base.get(field,'') for field in FIELDS],token or '',original.get('raw',{})])
            number=duplicates[key];duplicates[key]+=1
            identifier=original.get('_migration_event_id') or digest([key,number]);group_id=digest([event['time'][:16],event['source'],event['event']])
            old=None if full else db.execute('SELECT group_id FROM timeline_events WHERE event_id=?',(identifier,)).fetchone()
            if old:dirty.add(old[0]);db.execute('DELETE FROM timeline_event_values WHERE event_id=?',(identifier,));db.execute('DELETE FROM timeline_paths WHERE event_id=?',(identifier,))
            visible=not self.exceptions.excluded(event['source'],paths,'timeline',rules['items'])
            values=(identifier,group_id,*[event.get(key,'') for key in FIELDS],event.get('email',''),event.get('principal',''),source_file,base['user'],base['dept'],json.dumps(paths,ensure_ascii=False),int(visible))
            db.execute('INSERT OR REPLACE INTO timeline_events VALUES ('+','.join('?' for _ in values)+')',values)
            self._raw_writers[id(db)].execute('INSERT OR IGNORE INTO timeline_raw VALUES (?,?)',(identifier,json.dumps(original.get('raw',{}),ensure_ascii=False)))
            self._links(db,identifier,{**event,'paths':paths},cache)
            db.executemany('INSERT OR IGNORE INTO timeline_paths VALUES (?,?)',[(identifier,path) for path in paths])
            dirty.add(group_id)
            processed+=1
            if processed%1000==0:self.notify('events',processed,total,'Timeline 이벤트 / RAW / FTS 준비 중')
        self.notify('events',processed,total,'Timeline 이벤트 / RAW / FTS 준비 중')
        self.aggregate(db,dirty,full)
        self.set_meta(db,'identity_stamp',identity_stamp);self.set_meta(db,'identity_catalog',json.dumps({key:{**entry,'aliases':sorted(aliases.get(identity_key(entry['user']),()))} for key,entry in identities.items()},ensure_ascii=False));self.set_meta(db,'display_rule_version',rules['version']);self.bump(db)

    def aggregate(self,db,dirty,full=False):
        if full:
            self.notify('groups')
            db.execute('DELETE FROM timeline_groups');db.execute('DELETE FROM timeline_summary')
            db.execute('INSERT INTO timeline_groups SELECT group_id,substr(time,1,16),source,event,COUNT(*),MAX(time) FROM timeline_events WHERE visible=1 GROUP BY group_id')
            self.notify('summaries')
            db.execute('INSERT INTO timeline_summary SELECT substr(bucket,1,10),source,SUM(count),COUNT(*) FROM timeline_groups GROUP BY substr(bucket,1,10),source')
            return
        for group in dirty:
            old=db.execute('SELECT * FROM timeline_groups WHERE group_id=?',(group,)).fetchone()
            db.execute('DELETE FROM timeline_groups WHERE group_id=?',(group,))
            db.execute('INSERT INTO timeline_groups SELECT group_id,substr(time,1,16),source,event,COUNT(*),MAX(time) FROM timeline_events INDEXED BY idx_timeline_group_time WHERE group_id=? AND visible=1 GROUP BY group_id',(group,))
            new=db.execute('SELECT * FROM timeline_groups WHERE group_id=?',(group,)).fetchone()
            if old:
                db.execute('UPDATE timeline_summary SET event_count=event_count-?,group_count=group_count-1 WHERE day=? AND source=?',(old['count'],old['bucket'][:10],old['source']))
            if new:
                db.execute('INSERT INTO timeline_summary VALUES (?,?,?,1) ON CONFLICT(day,source) DO UPDATE SET event_count=event_count+excluded.event_count,group_count=group_count+1',(new['bucket'][:10],new['source'],new['count']))
        db.execute('DELETE FROM timeline_summary WHERE event_count<=0')

    def bump(self,db):self.set_meta(db,'revision',int(self.meta(db,'revision','0'))+1)

    def replace(self,events,*,full=False,source_file=None,start=None,end=None):
        with self.lock:
            if not full:self.ensure(check_rules=False)
            else:self.initialize_journals()
            with self.connection(True) as db:
                db.execute('BEGIN IMMEDIATE')
                legacy=False
                if full and db.execute("SELECT 1 FROM sqlite_master WHERE name='timeline_events'").fetchone() and 'event_id' not in {row[1] for row in db.execute('PRAGMA table_info(timeline_events)')}:
                    db.execute('ALTER TABLE timeline_events RENAME TO timeline_full_previous');legacy=True
                    for index in db.execute('PRAGMA index_list(timeline_full_previous)').fetchall():
                        if not index['name'].startswith('sqlite_autoindex_'):db.execute('DROP INDEX "'+index['name'].replace('"','""')+'"')
                self.schema(db)
                if full:where='1';params=[]
                elif source_file is not None:where='source_file=?';params=[source_file]
                else:where='time>=? AND time<?';params=[start,end]
                dirty={row[0] for row in db.execute('SELECT DISTINCT group_id FROM timeline_events WHERE '+where,params)}
                db.execute('DELETE FROM timeline_event_values WHERE event_id IN (SELECT event_id FROM timeline_events WHERE '+where+')',params)
                db.execute('DELETE FROM timeline_paths WHERE event_id IN (SELECT event_id FROM timeline_events WHERE '+where+')',params)
                db.execute('DELETE FROM timeline_events WHERE '+where,params)
                if full:self.clear_search_values(db)
                self._insert(db,events,full)
                if not full:self.aggregate(db,dirty)
                if legacy:db.execute('DROP TABLE timeline_full_previous')
                db.execute(f'PRAGMA user_version={VERSION}')
        return self.path

    def refresh_identities(self,stamp):
        self.notify('identity_remap')
        self.owner.exception_service._cache_checked_at.clear()
        self.owner.endpoints.exception_service._cache_checked_at.clear()
        identities,aliases=self.owner._identities();changed_aliases={}
        with self.lock,self.connection(True) as db:
            saved=json.loads(self.meta(db,'identity_catalog','{}'))
            catalog={key:{**entry,'aliases':sorted(aliases.get(identity_key(entry['user']),()))} for key,entry in identities.items()}
            changed_aliases={key for key in set(saved)|set(catalog) if saved.get(key)!=catalog.get(key)}
            for key in list(changed_aliases):
                for entry in (saved.get(key),catalog.get(key)):
                    if entry:changed_aliases.update(normalized(value) for value in (entry['user'],entry['dept'],*entry['aliases']) if value)
            # Identity exception changes can affect any indexed identity; still no source-cache scan.
            if not changed_aliases:ids=(row[0] for row in db.execute('SELECT event_id FROM timeline_events'))
            else:
                wanted={row[0] for alias in changed_aliases for row in db.execute("SELECT l.event_id FROM timeline_values v JOIN timeline_event_values l ON l.value_id=v.value_id WHERE v.value=? AND l.kind='identity'",(alias,))}
                ids=iter(wanted)
            cache={};dirty=set();processed=0
            for identifier in ids:
                row=db.execute('SELECT * FROM timeline_events WHERE event_id=?',(identifier,)).fetchone()
                event=self.public(row);event.update(user=row['original_user'],dept=row['original_dept'],email=row['email'],principal=row['principal'])
                event=self.owner._apply_identity(event,identities)
                db.execute('UPDATE timeline_events SET user=?,dept=? WHERE event_id=?',(event['user'],event['dept'],identifier))
                db.execute('DELETE FROM timeline_event_values WHERE event_id=?',(identifier,))
                self._links(db,identifier,{**event,'paths':json.loads(row['paths'])},cache);dirty.add(row['group_id'])
                processed+=1
                if processed%1000==0:self.notify('identity_remap',processed)
            self.notify('identity_remap',processed)
            self._identity_aliases(db,aliases)
            self.set_meta(db,'identity_catalog',json.dumps(catalog,ensure_ascii=False));self.set_meta(db,'identity_stamp',stamp);self.bump(db)

    def apply_display_rules(self,changed=None):
        self.notify('display_rules')
        rules=self.exceptions.list()
        with self.lock,self.connection(True) as db:
            if changed:
                ids=set()
                for rule in changed:
                    from backend.services.event_display_exceptions import normalize_path
                    value=normalize_path(rule['value']);prefix=value
                    if rule['matching']=='wildcard':prefix=value[:min([i for i,c in enumerate(value) if c in '*?['] or [len(value)])]
                    if rule['matching'] in {'exact','path_prefix','wildcard'} and prefix:
                        clause='p.path=?' if rule['matching']=='exact' else 'p.path>=? AND p.path<?'
                        params=(prefix,) if rule['matching']=='exact' else (prefix,prefix+'\U0010ffff')
                        ids.update(row[0] for row in db.execute('SELECT p.event_id FROM timeline_paths p JOIN timeline_events e ON e.event_id=p.event_id WHERE e.source IN (\'File\',\'DLP\') AND '+clause,params))
                    elif rule['matching']=='contains' and value:
                        ids.update(row[0] for row in db.execute("SELECT DISTINCT l.event_id FROM timeline_value_fts f JOIN timeline_event_values l ON l.value_id=f.rowid JOIN timeline_events e ON e.event_id=l.event_id WHERE timeline_value_fts MATCH ? AND l.kind='path' AND e.source IN ('File','DLP')",('"'+encoded(value)+'"',)))
                    else:ids.update(row[0] for row in db.execute("SELECT event_id FROM timeline_events WHERE source IN ('File','DLP')"))
            else:ids={row[0] for row in db.execute("SELECT event_id FROM timeline_events WHERE source IN ('File','DLP')")}
            dirty=set();affected=0
            self.notify('display_rules',0,len(ids))
            for processed,identifier in enumerate(ids,1):
                row=db.execute('SELECT source,paths,visible,group_id FROM timeline_events WHERE event_id=?',(identifier,)).fetchone()
                visible=int(not self.exceptions.excluded(row['source'],json.loads(row['paths']),'timeline',rules['items']))
                if visible!=row['visible']:
                    db.execute('UPDATE timeline_events SET visible=? WHERE event_id=?',(visible,identifier));dirty.add(row['group_id']);affected+=1
                if processed%1000==0:self.notify('display_rules',processed,len(ids))
            self.notify('display_rules',len(ids),len(ids))
            self.aggregate(db,dirty);self.set_meta(db,'display_rule_version',rules['version']);self.bump(db)
            return {'examined':len(ids),'changed':affected,'groups':len(dirty)}

    def predicate(self,user,keyword,sources,alias='e'):
        clauses=[alias+'.visible=1'];params=[];ctes=[]
        if sources is not None:
            clauses.append(alias+'.source IN ('+','.join('?' for _ in sources)+')' if sources else '0')
            params.extend(sorted(sources))
        for i,(text,kind) in enumerate(((user,'identity'),(keyword,'text'))):
            if not text.strip():continue
            name='q'+str(i)
            if kind=='identity':
                terms="SELECT ? AS value,? AS encoded UNION SELECT alias,encoded FROM timeline_identity_aliases WHERE name_key=?"
                ctes.append(('user_terms',terms,[identity_key(text),encoded(identity_key(text)),identity_key(text)]))
                query="SELECT v.value_id FROM user_terms t JOIN timeline_values v ON v.value=t.value UNION SELECT f.rowid FROM user_terms t CROSS JOIN timeline_value_fts f WHERE timeline_value_fts MATCH ('\"'||t.encoded||'\"')"
                ctes.append((name,query,[]))
            else:
                ctes.append((name,"SELECT value_id FROM timeline_values WHERE value=? UNION SELECT rowid FROM timeline_value_fts WHERE timeline_value_fts MATCH ?",[normalized(text),'"'+encoded(text)+'"']))
            # Probe this event's few indexed links, then test the FTS ID set.
            # Using value_id as a third PK seek would repeat thousands of probes
            # for broad keywords; unary + keeps the event_id/kind prefix seek.
            clauses.append(f"EXISTS (SELECT 1 FROM timeline_event_values l WHERE l.event_id={alias}.event_id AND l.kind='{kind}' AND +l.value_id IN (SELECT value_id FROM {name}))")
        return ctes,' AND '.join(clauses),params

    @staticmethod
    def with_clause(ctes):
        return ('WITH '+','.join(name+' AS MATERIALIZED ('+sql+')' for name,sql,_ in ctes)+' ') if ctes else ''

    @staticmethod
    def cte_params(ctes):return [value for _,_,values in ctes for value in values]

    @staticmethod
    def public(row):
        return {**{key:str(row['user_id' if key=='userId' else key] or '') for key in FIELDS},'event_id':row['event_id']}

    def query_key(self,user,keyword,sources):return digest([normalized(user),normalized(keyword),sorted(sources) if sources is not None else None])

    def page(self,user,keyword,sources,cursor=None,limit=100):
        started=time.perf_counter();identity_ms=self.ensure();prepared=time.perf_counter();query_key=self.query_key(user,keyword,sources);limit=min(100,max(1,limit))
        with self.connection() as db:
            statements=[];db.set_trace_callback(statements.append);revision=self.meta(db,'revision')
            ctes,where,params=self.predicate(user,keyword,sources)
            candidate_guard=''
            if user.strip():
                # Reverse identity links narrow candidate groups before ordered group pagination.
                # This avoids walking unrelated groups/events for selective user searches.
                ctes.append(('identity_events',"SELECT DISTINCT l.event_id FROM q0 JOIN timeline_event_values l INDEXED BY idx_timeline_value_events ON l.value_id=q0.value_id AND l.kind='identity'",[]))
                ctes.append(('candidate_groups',f'SELECT DISTINCT e.group_id FROM identity_events c CROSS JOIN timeline_events e INDEXED BY sqlite_autoindex_timeline_events_1 WHERE e.event_id=c.event_id AND {where}',list(params)))
                candidate_guard='g.group_id IN (SELECT group_id FROM candidate_groups)'
            seek='';seek_params=[]
            if cursor:
                token=cursor_decode(cursor)
                if token.get('query')!=query_key or token.get('revision')!=revision:raise ValueError('검색 조건 또는 Index가 변경되었습니다. 조회를 다시 실행하세요.')
                if len(token['last'])!=4:raise ValueError('Group Cursor 형식이 올바르지 않습니다.')
                bucket,source,event,gid=token['last']
                seek=' AND (g.bucket<? OR (g.bucket=? AND (g.source,g.event,g.group_id)>(?,?,?)))';seek_params=[bucket,bucket,source,event,gid]
            membership=candidate_guard or f'EXISTS(SELECT 1 FROM timeline_events e INDEXED BY idx_timeline_group_time WHERE e.group_id=g.group_id AND {where} LIMIT 1)'
            sql=self.with_clause(ctes)+f'SELECT g.* FROM timeline_groups g WHERE {membership}{seek} ORDER BY g.bucket DESC,g.source,g.event,g.group_id LIMIT ?'
            groups=db.execute(sql,(*self.cte_params(ctes),*([] if candidate_guard else params),*seek_params,limit+1)).fetchall();fetched=time.perf_counter();has_more=len(groups)>limit;groups=groups[:limit]
            output=[]
            # One SQL statement, 100 bounded index seeks; never rank/load all members of a Group.
            if groups:
                preview_parts=[];preview_params=[]
                for group in groups:
                    preview_parts.append(f'SELECT * FROM (SELECT e.* FROM timeline_events e INDEXED BY idx_timeline_group_time WHERE e.group_id=? AND {where} ORDER BY e.time DESC,e.event_id DESC LIMIT 6)')
                    preview_params.extend([group['group_id'],*params])
                previews=db.execute(self.with_clause(ctes)+' UNION ALL '.join(preview_parts),[*self.cte_params(ctes),*preview_params]).fetchall()
                by_group={}
                for row in previews:by_group.setdefault(row['group_id'],[]).append(row)
                for group in groups:
                    rows=by_group.get(group['group_id'],[]);items=[self.public(row) for row in rows[:5]]
                    next_cursor=cursor_encode({'query':query_key,'revision':revision,'group':group['group_id'],'last':[rows[4]['time'],rows[4]['event_id']]}) if len(rows)>5 else None
                    output.append({'group_id':group['group_id'],'bucket':group['bucket'],'source':group['source'],'event':group['event'],'count':group['count'] if not user.strip() and not keyword.strip() else None,'total_count':group['count'],'preview_items':items,'event_cursor':next_cursor})
            bounds=db.execute('SELECT MIN(day),MAX(day) FROM timeline_summary').fetchone()
            next_cursor=cursor_encode({'query':query_key,'revision':revision,'last':[groups[-1]['bucket'],groups[-1]['source'],groups[-1]['event'],groups[-1]['group_id']]}) if has_more else None
            ready=time.perf_counter()
        result={'groups':output,'pagination':{'limit':limit,'next_cursor':next_cursor,'totalEvents':None,'totalGroups':None},'bounds':list(bounds) if bounds and bounds[0] else None,'source':'sqlite-index','counts_pending':True}
        result['metrics']={'search_prepare_ms':(prepared-started)*1000,'search_index_ms':(fetched-prepared)*1000,'group_fetch_ms':(fetched-prepared)*1000,'preview_fetch_ms':(ready-fetched)*1000,'count_ms':0,'raw_fetch_ms':0,'identity_ms':identity_ms,'serialize_ms':0,'total_ms':(ready-started)*1000,'returned_groups':len(output),'returned_preview_events':sum(len(group['preview_items']) for group in output),'query_count':sum(not statement.lstrip().startswith('--') for statement in statements),'cursor_fetch_count':int(bool(cursor))}
        before=time.perf_counter();result['metrics']['payload_bytes']=len(json.dumps(result,ensure_ascii=False).encode());result['metrics']['serialize_ms']=(time.perf_counter()-before)*1000
        log.debug('timeline page metrics=%s',result['metrics']);return result

    def group_page(self,group,user,keyword,sources,cursor=None):
        self.ensure();key=self.query_key(user,keyword,sources)
        with self.connection() as db:
            revision=self.meta(db,'revision');ctes,where,params=self.predicate(user,keyword,sources);seek='';seek_params=[]
            if cursor:
                token=cursor_decode(cursor)
                if token.get('query')!=key or token.get('revision')!=revision or token.get('group')!=group:raise ValueError('Group Cursor가 검색 조건/Index와 일치하지 않습니다.')
                if len(token['last'])!=2:raise ValueError('Event Cursor 형식이 올바르지 않습니다.')
                seek=' AND (e.time,e.event_id)<(?,?)';seek_params=token['last']
            rows=db.execute(self.with_clause(ctes)+f'SELECT e.* FROM timeline_events e INDEXED BY idx_timeline_group_time WHERE e.group_id=? AND {where}{seek} ORDER BY e.time DESC,e.event_id DESC LIMIT 21',(*self.cte_params(ctes),group,*params,*seek_params)).fetchall()
            more=len(rows)>20;rows=rows[:20]
            next_cursor=cursor_encode({'query':key,'revision':revision,'group':group,'last':[rows[-1]['time'],rows[-1]['event_id']]}) if more else None
            return {'items':[self.public(row) for row in rows],'next_cursor':next_cursor,'limit':20}

    def counts(self,user,keyword,sources,groups=(),include_totals=True):
        started=time.perf_counter();self.ensure()
        with self.connection() as db:
            if not include_totals:events=total_groups=None
            elif not user.strip() and not keyword.strip():
                clause=' WHERE source IN ('+','.join('?' for _ in sources)+')' if sources else ' WHERE 0'
                row=db.execute('SELECT COALESCE(SUM(event_count),0),COALESCE(SUM(group_count),0) FROM timeline_summary'+clause,tuple(sorted(sources))).fetchone();events,total_groups=row
            else:
                ctes,where,params=self.predicate(user,keyword,sources)
                events,total_groups=db.execute(self.with_clause(ctes)+f'SELECT COUNT(*),COUNT(DISTINCT e.group_id) FROM timeline_events e WHERE {where}',[*self.cte_params(ctes),*params]).fetchone()
            group_counts={}
            if groups:
                ctes,where,params=self.predicate(user,keyword,sources);ids=list(groups)[:100]
                group_counts={row[0]:row[1] for row in db.execute(self.with_clause(ctes)+f'SELECT e.group_id,COUNT(*) FROM timeline_events e INDEXED BY idx_timeline_group_time WHERE e.group_id IN ({",".join("?" for _ in ids)}) AND {where} GROUP BY e.group_id',[*self.cte_params(ctes),*ids,*params])}
        elapsed=(time.perf_counter()-started)*1000;log.debug('timeline count count_ms=%.3f',elapsed)
        return {'totalEvents':events,'totalGroups':total_groups,'groupCounts':group_counts,'count_ms':elapsed}

    def raw(self,identifier):
        started=time.perf_counter();self.ensure()
        with sqlite3.connect(self.raw_path.resolve().as_uri()+'?mode=ro',uri=True) as db:
            row=db.execute('SELECT raw_json FROM timeline_raw WHERE event_id=?',(identifier,)).fetchone()
        if row is None:raise KeyError(identifier)
        log.debug('timeline raw raw_fetch_ms=%.3f',(time.perf_counter()-started)*1000)
        return json.loads(row[0])

    def export_events(self,user,keyword,sources):
        self.ensure()
        with self.connection() as db:
            # Pin Search before opening the RAW snapshot. RAW commits first and
            # retains immutable older versions, so every published ID remains readable.
            db.execute("SELECT value FROM timeline_metadata WHERE key='revision'").fetchone()
            db.execute('ATTACH DATABASE ? AS raw_store',(self.raw_path.resolve().as_uri()+'?mode=ro',))
            ctes,where,params=self.predicate(user,keyword,sources)
            query=self.with_clause(ctes)+f'SELECT e.*,r.raw_json FROM timeline_events e LEFT JOIN raw_store.timeline_raw r ON r.event_id=e.event_id WHERE {where} ORDER BY e.time DESC,e.event_id DESC'
            for row in db.execute(query,[*self.cte_params(ctes),*params]):
                yield {**self.public(row),'raw':json.loads(row['raw_json']) if row['raw_json'] else {}}
