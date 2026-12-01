"""Separate configuration topology and service-dependent execution decisions."""


def network_signature(path):
    return (tuple((hop['kind'],hop.get('firewall'),(hop.get('route') or {}).get('network'),
        (hop.get('route') or {}).get('interface'),(hop.get('route') or {}).get('gateway'),hop['certainty']) for hop in path['hops']),
        tuple((item['kind'],item['translated'],item.get('fixedPort')) for item in path['translations']),path['resolvedDestination'],path['complete'])


def scope_label(protocol,ranges,numbers=()):
    if protocol=='IP':return 'IP / '+', '.join(map(str,numbers))
    if ranges==[{'fromPort':1,'toPort':65535}]:return protocol+' / 전체'
    return protocol+' / '+', '.join(str(r['fromPort']) if r['fromPort']==r['toPort'] else f"{r['fromPort']}–{r['toPort']}" for r in ranges)


def _merge_evidence(steps,label):
    first=steps[0];evidence=first.get('decisionEvidence')
    if not evidence:return first
    result={**first,'decisionEvidence':{**evidence,'flow':{**evidence.get('flow',{}),'serviceScope':label}}}
    if evidence['kind'] in {'firewall','nat'} and evidence.get('conditions',{}).get('service'):
        condition=evidence['conditions']['service'];matched=[]
        for step in steps:
            for member in (step.get('decisionEvidence') or {}).get('conditions',{}).get('service',{}).get('matchedMembers',[]):
                if member not in matched:matched.append(member)
        result['decisionEvidence']['conditions']={**evidence['conditions'],'service':{**condition,'query':label,'matchedMembers':matched}}
    if evidence['kind']=='aws_sg':
        allows=[]
        for step in steps:
            for rule in (step.get('decisionEvidence') or {}).get('allows',[]):
                if rule not in allows:allows.append(rule)
        result['decisionEvidence']['allows']=allows
    return result


def service_views(cases):
    groups={}
    for case in cases:
        key=(case['protocol'],case['summary']['status'],network_signature(case['networkPath']),
            tuple((step['type'],step.get('firewall'),step['status'],(step.get('matchedRule') or {}).get('rule'),step.get('rule')) for step in case['analysisPath']))
        group=groups.setdefault(key,{'protocol':case['protocol'],'ranges':[],'numbers':[],'cases':[]})
        group['ranges'].append({'fromPort':case['fromPort'],'toPort':case['toPort']});group['numbers']+=case.get('protocolNumbers',[]);group['cases'].append(case)
    result=[]
    for group in groups.values():
        label=scope_label(group['protocol'],group['ranges'],group['numbers'])
        cases=group.pop('cases');view={**cases[0],'summary':{**cases[0]['summary'],'service':label}}
        view['analysisPath']=[_merge_evidence([case['analysisPath'][i] for case in cases],label) for i in range(len(cases[0]['analysisPath']))]
        result.append({**group,'label':label,'status':view['summary']['status'],'result':view})
    for protocol in ('TCP','UDP'):
        values=[group for group in result if group['protocol']==protocol]
        if len(values)>1:
            broad=max(values,key=lambda group:sum((r['toPort'] or 0)-(r['fromPort'] or 0)+1 for r in group['ranges']))
            covered=sum((r['toPort'] or 0)-(r['fromPort'] or 0)+1 for r in broad['ranges'])
            if covered>32767:
                broad['label']='기타 '+protocol
                # Keep the exact port scope in the explanation, not a guessed service name.
    return result


def aggregate_network_paths(cases):
    groups={}
    for case in cases:
        path=case['networkPath'];key=network_signature(path)
        group=groups.setdefault(key,{'networkPath':path,'services':[],'cause':None,'reason':None})
        group['services'].append({'protocol':case['protocol'],'fromPort':case['fromPort'],'toPort':case['toPort']})
    values=list(groups.values())
    service_driven=any(row['serviceConditional'] for value in values for row in value['networkPath']['translations'])
    if len(values)>1:
        for value in values:
            value.update(cause='service_nat' if service_driven else 'configuration_variant',
                reason='서비스 조건으로 경로/변환이 변경됨' if service_driven else '다른 서비스 조건의 변환 유무에 따른 구성 경로 · 정책 차단과 별도')
    return values
