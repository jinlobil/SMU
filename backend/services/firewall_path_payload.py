"""Lossless shared-value transport for Path Analysis jobs; the sync API is unchanged."""


def pack_path_result(result):
    nodes=[];identities={};canonical={};texts=[];text_ids={};visiting=set()
    def encode(value,depth=0):
        if isinstance(value,(dict,list,tuple)):
            identifier=id(value)
            if identifier in identities:return {'$path_ref':identities[identifier]},('ref',identities[identifier])
            if identifier in visiting or depth>128:raise ValueError('Invalid path result graph')
            visiting.add(identifier)
            if isinstance(value,dict):
                items={};keys=[]
                for key,item in value.items():
                    encoded,token=encode(item,depth+1);items[key]=encoded;keys.append((key,token))
                kind='dict'
            else:
                items=[];keys=[];kind='list'
                for item in value:
                    encoded,token=encode(item,depth+1);items.append(encoded);keys.append(token)
            signature=(kind,tuple(keys))
            reference=canonical.get(signature)
            if reference is None:
                if len(nodes)>=1_000_000:raise ValueError('Path result object limit exceeded')
                reference=len(nodes);nodes.append({'type':kind,'items':items});canonical[signature]=reference
            identities[identifier]=reference;visiting.remove(identifier)
            return {'$path_ref':reference},('ref',reference)
        if isinstance(value,str) and len(value)>=80:
            if value not in text_ids:text_ids[value]=len(texts);texts.append(value)
            reference=text_ids[value]
            return {'$path_text':reference},('text',reference)
        return value,(type(value).__name__,value)
    root,_=encode(result)
    return {'format':'smu-firewall-path-graph-v1','root':root,'nodes':nodes,'texts':texts}


def cached_path_result(packed,elapsed_ms):
    """Reuse immutable wire data, updating only per-request metrics."""
    root=packed['nodes'][packed['root']['$path_ref']]['items']
    reference=root.get('metrics',{}).get('$path_ref')
    if reference is None:return packed
    metrics=packed['nodes'][reference]
    values=dict(metrics['items'])
    for key in values:
        if key.endswith('_ms') or key in {'candidate_rule_count','candidate_nat_count','service_path_reused'}:values[key]=0
    values.update(cache_hit=True,total_ms=elapsed_ms)
    nodes=list(packed['nodes']);nodes[reference]={**metrics,'items':values}
    return {**packed,'nodes':nodes}
