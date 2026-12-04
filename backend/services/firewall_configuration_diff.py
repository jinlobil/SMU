"""Read-only comparison of validated, persisted Configuration generations."""
import json
import re


class ConfigurationDiff:
    def __init__(self,directory):self.directory=directory/'generations'

    def generations(self):
        items=[]
        if self.directory.exists():
            for path in self.directory.iterdir():
                if not re.fullmatch(r'[a-zA-Z0-9_-]+',path.name):continue
                try:
                    data=json.loads((path/'metadata.json').read_text(encoding='utf-8'))
                    if data.get('status')=='success':items.append({'id':path.name,'collectedAt':data.get('last_successful_refresh','')})
                except (OSError,ValueError):continue
        return sorted(items,key=lambda row:(row['collectedAt'],row['id']),reverse=True)

    def entities(self,identifier):
        if identifier not in {row['id'] for row in self.generations()}:raise ValueError('Snapshot을 찾을 수 없습니다.')
        result={}
        for file in sorted((self.directory/identifier).glob('*.json')):
            if file.name in {'metadata.json','index.json','topology.json'}:continue
            data=json.loads(file.read_text(encoding='utf-8'))
            collections=(('AWS Security Group',data.get('security_groups',[]),'GroupId'),('AWS SG Rule',data.get('security_group_rules',[]),'SecurityGroupRuleId')) if file.name=='aws_network.json' else tuple((label,data.get(key,[]),identity) for label,key,identity in [('Firewall Rule','rules','Rule ID'),('NAT','natRules','Rule ID'),('Route','routes','Name'),('Interface','interfaces','Name'),('Interface Alias','aliases','Name')])
            for entity,rows,identity in collections:
                duplicates={}
                for row in rows:
                    if not isinstance(row,dict):continue
                    stable=str(row.get(identity) or row.get('ID') or row.get('Name') or row.get('Rule Name') or row.get('name') or json.dumps({key:row.get(key) for key in ('destination','netmask','ip_family')},sort_keys=True))
                    n=duplicates.get(stable,0);duplicates[stable]=n+1
                    result[(file.stem,entity,stable,n)]={key:value for key,value in row.items() if not key.startswith('_')}
        return result

    def compare(self,before,after):
        left,right=self.entities(before),self.entities(after);changes=[]
        for key in sorted(left.keys()|right.keys()):
            old,new=left.get(key),right.get(key)
            if old==new:continue
            fields=[{'field':field,'before':(old or {}).get(field),'after':(new or {}).get(field)} for field in sorted((old or {}).keys()|(new or {}).keys()) if (old or {}).get(field)!=(new or {}).get(field)]
            changes.append({'firewall':key[0],'entity':key[1],'name':key[2],'change':'ADDED' if old is None else 'REMOVED' if new is None else 'MODIFIED','fields':fields,'pathHints':{field:(new or old).get(field) for field in ('Source Zone','Destination Zone','Destination','Service','destination','netmask','interface') if (new or old).get(field)}})
        return {'before':before,'after':after,'changes':changes}
