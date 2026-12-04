"""Versioned Timeline search index with an attached, transactionally separate RAW store."""
import base64
import hashlib
import json
import logging
import sqlite3
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from backend.services.event_display_exceptions import EventDisplayExceptionService, file_paths
from backend.services.endpoints import normalize_key as identity_key

VERSION=4
FIELDS=('time','source','user','userId','dept','asset','event','direction','peer','summary','indicator')
IDENTITY_FIELDS=('user','userId','dept','asset','email','principal')
log=logging.getLogger('smu.timeline.performance')
_LOCKS={};_LOCK=threading.Lock()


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
        with _LOCK:self.lock=_LOCKS.setdefault(str(self.path.resolve()),threading.RLock())

    @contextmanager
    def connection(self,write=False):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        db=sqlite3.connect(self.path if write else self.path.resolve().as_uri()+'?mode=ro',uri=not write,timeout=30)
        db.row_factory=sqlite3.Row;db.execute('PRAGMA busy_timeout=30000')
        if write:
            # DELETE journals keep SQLite's attached-database super-journal atomicity.
            db.execute('PRAGMA journal_mode=DELETE');db.execute('ATTACH DATABASE ? AS raw_store',(str(self.raw_path),));db.execute('PRAGMA raw_store.journal_mode=DELETE')
        else:
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
        try:
            yield db
            if write:db.commit()
        except BaseException:
            if write:db.rollback()
            raise
        finally:db.close()

    def schema(self,db):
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
            'CREATE TABLE IF NOT EXISTS raw_store.timeline_raw(event_id TEXT PRIMARY KEY,raw_json TEXT NOT NULL)',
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

    def ensure(self):
        identity_ms=0.0
        with self.lock:
            if not self.path.exists():
                self.replace(self.owner.all_events(set(__import__('backend.services.timeline',fromlist=['ALL_SOURCES']).ALL_SOURCES)),full=True)
                return identity_ms
            with sqlite3.connect(self.path) as db:
                version=db.execute('PRAGMA user_version').fetchone()[0]
            if version!=VERSION:self.migrate()
            stamp=self.identity_stamp()
            with self.connection() as db:
                old=self.meta(db,'identity_stamp');rule_version=self.meta(db,'display_rule_version')
            if old!=stamp:
                identity_started=time.perf_counter();self.refresh_identities(stamp)
                identity_ms=(time.perf_counter()-identity_started)*1000
            if rule_version!=str(self.exceptions.list()['version']):self.apply_display_rules()
        return identity_ms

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
            count=0
            if exists:
                old_count=db.execute('SELECT COUNT(*) FROM timeline_legacy_migration').fetchone()[0]
                columns={row[1] for row in db.execute('PRAGMA table_info(timeline_legacy_migration)')}
                raw_map=self.owner.legacy_raw_map() if 'raw_json' not in columns else {}
                def events():
                    nonlocal count
                    for row in db.execute('SELECT * FROM timeline_legacy_migration'):
                        row=dict(row)
                        event={key:row.get('user_id' if key=='userId' else key,'') for key in FIELDS}
                        event['sourceFile']=row.get('source_file',row.get('cache_file',''))
                        event['raw']=json.loads(row.get('raw_json') or '{}') if 'raw_json' in columns else raw_map.get(self.owner._event_key(event),{})
                        count+=1;yield event
                self._insert(db,events(),full=True)
                if count!=old_count or db.execute('SELECT COUNT(*) FROM timeline_events').fetchone()[0]!=old_count:raise RuntimeError('Timeline migration row validation failed')
                db.execute('DROP TABLE timeline_legacy_migration')
            else:self._insert(db,[],full=True)
            db.execute(f'PRAGMA user_version={VERSION}')
            self.set_meta(db,'identity_stamp',self.identity_stamp())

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

    def _links(self,db,identifier,event,identities,aliases,cache):
        identity={str(event.get(key,'')) for key in IDENTITY_FIELDS}|set(event.get('originalAliases',[]))
        for candidate in self.owner._identity_candidates(event):
            entry=identities.get(identity_key(candidate))
            if entry:identity.update(aliases.get(identity_key(entry['user']),()));identity.update(entry.values())
        for value in list(identity):
            identity.update((value.split('\\')[-1],value.split('@',1)[0]))
        text={str(event.get(key,'')) for key in FIELDS}|identity|set(event.get('paths',[]))
        rows=[]
        for kind,values in (('identity',identity),('text',text)):
            for value in values:
                if value:rows.append((identifier,kind,self._value_id(db,value,cache)))
        db.executemany('INSERT OR IGNORE INTO timeline_event_values VALUES (?,?,?)',rows)

    def _insert(self,db,events,full=False):
        identities,aliases=self.owner._identities();rules=self.exceptions.list();cache={};duplicates=Counter();dirty=set()
        for original in events:
            base={key:str(original.get(key,'') or '') for key in (*FIELDS,'email','principal')}
            saved=original.get('identityBase',{})
            for key in ('user','dept'):base[key]=saved.get(key,base[key])
            event=self.owner._apply_identity(base,identities)
            paths=original.get('paths') or file_paths({**original,'raw':original.get('raw',{})})
            source_file=str(original.get('sourceFile',''))
            token=original.get('event_id') or original.get('id')
            key=digest([source_file,*[base.get(field,'') for field in FIELDS],token or ''])
            number=duplicates[key];duplicates[key]+=1
            identifier=digest([key,number]);group_id=digest([event['time'][:16],event['source'],event['event']])
            old=None if full else db.execute('SELECT group_id FROM timeline_events WHERE event_id=?',(identifier,)).fetchone()
            if old:dirty.add(old[0]);db.execute('DELETE FROM timeline_event_values WHERE event_id=?',(identifier,));db.execute('DELETE FROM timeline_paths WHERE event_id=?',(identifier,))
            visible=not self.exceptions.excluded(event['source'],paths,'timeline',rules['items'])
            values=(identifier,group_id,*[event.get(key,'') for key in FIELDS],event.get('email',''),event.get('principal',''),source_file,base['user'],base['dept'],json.dumps(paths,ensure_ascii=False),int(visible))
            db.execute('INSERT OR REPLACE INTO timeline_events VALUES ('+','.join('?' for _ in values)+')',values)
            db.execute('INSERT OR REPLACE INTO raw_store.timeline_raw VALUES (?,?)',(identifier,json.dumps(original.get('raw',{}),ensure_ascii=False)))
            self._links(db,identifier,{**event,'paths':paths,'originalAliases':[base.get(key,'') for key in IDENTITY_FIELDS]},identities,aliases,cache)
            db.executemany('INSERT OR IGNORE INTO timeline_paths VALUES (?,?)',[(identifier,path) for path in paths])
            dirty.add(group_id)
        self.aggregate(db,dirty,full)
        self.set_meta(db,'identity_stamp',self.identity_stamp());self.set_meta(db,'identity_catalog',json.dumps({key:{**entry,'aliases':sorted(aliases.get(identity_key(entry['user']),()))} for key,entry in identities.items()},ensure_ascii=False));self.set_meta(db,'display_rule_version',rules['version']);self.bump(db)

    def aggregate(self,db,dirty,full=False):
        if full:
            db.execute('DELETE FROM timeline_groups');db.execute('DELETE FROM timeline_summary')
            db.execute('INSERT INTO timeline_groups SELECT group_id,substr(time,1,16),source,event,COUNT(*),MAX(time) FROM timeline_events WHERE visible=1 GROUP BY group_id')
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
            if not full:self.ensure()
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
                db.execute('DELETE FROM raw_store.timeline_raw WHERE event_id IN (SELECT event_id FROM timeline_events WHERE '+where+')',params)
                db.execute('DELETE FROM timeline_events WHERE '+where,params)
                self._insert(db,events,full)
                if not full:self.aggregate(db,dirty)
                if legacy:db.execute('DROP TABLE timeline_full_previous')
                db.execute(f'PRAGMA user_version={VERSION}')
        return self.path

    def refresh_identities(self,stamp):
        self.owner.exception_service._cache_checked_at.clear()
        self.owner.endpoints.exception_service._cache_checked_at.clear()
        identities,aliases=self.owner._identities();changed_aliases={}
        with self.lock,self.connection(True) as db:
            saved=json.loads(self.meta(db,'identity_catalog','{}'))
            catalog={key:{**entry,'aliases':sorted(aliases.get(identity_key(entry['user']),()))} for key,entry in identities.items()}
            changed_aliases={key for key in set(saved)|set(catalog) if saved.get(key)!=catalog.get(key)}
            # Identity exception changes can affect any indexed identity; still no source-cache scan.
            if not changed_aliases:ids=(row[0] for row in db.execute('SELECT event_id FROM timeline_events'))
            else:
                wanted={row[0] for alias in changed_aliases for row in db.execute("SELECT l.event_id FROM timeline_values v JOIN timeline_event_values l ON l.value_id=v.value_id WHERE v.value=? AND l.kind='identity'",(alias,))}
                ids=iter(wanted)
            cache={};dirty=set()
            for identifier in ids:
                row=db.execute('SELECT * FROM timeline_events WHERE event_id=?',(identifier,)).fetchone()
                event=self.public(row);event.update(user=row['original_user'],dept=row['original_dept'],email=row['email'],principal=row['principal'])
                event=self.owner._apply_identity(event,identities)
                db.execute('UPDATE timeline_events SET user=?,dept=? WHERE event_id=?',(event['user'],event['dept'],identifier))
                db.execute('DELETE FROM timeline_event_values WHERE event_id=?',(identifier,))
                self._links(db,identifier,{**event,'paths':json.loads(row['paths']),'originalAliases':[row['original_user'],row['original_dept']]},identities,aliases,cache);dirty.add(row['group_id'])
            self.set_meta(db,'identity_catalog',json.dumps(catalog,ensure_ascii=False));self.set_meta(db,'identity_stamp',stamp);self.bump(db)

    def apply_display_rules(self,changed=None):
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
                        ids.update(row[0] for row in db.execute("SELECT DISTINCT l.event_id FROM timeline_value_fts f JOIN timeline_event_values l ON l.value_id=f.rowid JOIN timeline_events e ON e.event_id=l.event_id WHERE timeline_value_fts MATCH ? AND e.source IN ('File','DLP')",('"'+encoded(value)+'"',)))
                    else:ids.update(row[0] for row in db.execute("SELECT event_id FROM timeline_events WHERE source IN ('File','DLP')"))
            else:ids={row[0] for row in db.execute("SELECT event_id FROM timeline_events WHERE source IN ('File','DLP')")}
            dirty=set();affected=0
            for identifier in ids:
                row=db.execute('SELECT source,paths,visible,group_id FROM timeline_events WHERE event_id=?',(identifier,)).fetchone()
                visible=int(not self.exceptions.excluded(row['source'],json.loads(row['paths']),'timeline',rules['items']))
                if visible!=row['visible']:
                    db.execute('UPDATE timeline_events SET visible=? WHERE event_id=?',(visible,identifier));dirty.add(row['group_id']);affected+=1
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
            # Exact field/value index first; FTS union preserves embedded substring matches.
            ctes.append((name,"SELECT value_id FROM timeline_values WHERE value=? UNION SELECT rowid FROM timeline_value_fts WHERE timeline_value_fts MATCH ?",[normalized(text),'"'+encoded(text)+'"']))
            clauses.append(f"EXISTS (SELECT 1 FROM timeline_event_values l WHERE l.event_id={alias}.event_id AND l.kind='{kind}' AND l.value_id IN (SELECT value_id FROM {name}))")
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
        result['metrics']={'search_prepare_ms':(prepared-started)*1000,'search_index_ms':(fetched-prepared)*1000,'group_fetch_ms':(fetched-prepared)*1000,'preview_fetch_ms':(ready-fetched)*1000,'count_ms':0,'raw_fetch_ms':0,'identity_ms':identity_ms,'serialize_ms':0,'total_ms':(ready-started)*1000,'returned_groups':len(output),'returned_preview_events':sum(len(group['preview_items']) for group in output),'query_count':sum(not statement.lstrip().startswith('--') for statement in statements)}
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
            # Export may read RAW; a single joined statement pins both stores under
            # the same read transaction and avoids a per-event RAW SQL round trip.
            db.execute('ATTACH DATABASE ? AS raw_store',(self.raw_path.resolve().as_uri()+'?mode=ro',))
            ctes,where,params=self.predicate(user,keyword,sources)
            query=self.with_clause(ctes)+f'SELECT e.*,r.raw_json FROM timeline_events e LEFT JOIN raw_store.timeline_raw r ON r.event_id=e.event_id WHERE {where} ORDER BY e.time DESC,e.event_id DESC'
            for row in db.execute(query,[*self.cte_params(ctes),*params]):
                yield {**self.public(row),'raw':json.loads(row['raw_json']) if row['raw_json'] else {}}
