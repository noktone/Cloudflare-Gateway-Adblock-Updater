# Safe replacement for Cloudflare Gateway Adblock Updater.
# Original project: SeriousHoax (MIT). Retain repository LICENSE.
import json, os, re, sys, time, hashlib
from urllib.request import Request, urlopen
from urllib.parse import urlencode

PREFIX = 'Noktone_Adblock_List_'
POLICY = 'Noktone Adblock'
MARK = 'Managed by Noktone Adblock v1'
SOURCE = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt'
DRY = os.getenv('DRY_RUN', 'true').lower() != 'false'

def api(method, path, payload=None):
    account = os.environ['CLOUDFLARE_ACCOUNT_ID']
    if not re.fullmatch(r'[a-fA-F0-9]{32}', account):
        raise ValueError('Invalid account ID')
    req = Request(f'https://api.cloudflare.com/client/v4/accounts/{account}/gateway/{path}',
                  data=None if payload is None else json.dumps(payload).encode(),
                  headers={'Authorization': 'Bearer '+os.environ['CLOUDFLARE_API_TOKEN'], 'Content-Type':'application/json'}, method=method)
    if DRY and method != 'GET':
        raise RuntimeError('Dry run prohibits writes')
    with urlopen(req, timeout=60) as response:
        data = json.load(response)
    if not data.get('success'):
        raise RuntimeError(f'Cloudflare API failed: {method} {path}')
    time.sleep(.3)
    return data

def all_items(path):
    out = []
    for page in range(1, 1001):
        data = api('GET', path+'?'+urlencode({'page':page,'per_page':100}))
        rows = data['result']
        out.extend(rows)
        info = data.get('result_info') or {}
        if not rows or ('total_count' in info and len(out) >= info['total_count']) or (not info and len(rows)<100):
            return out
        if len({r.get('id', r.get('value')) for r in out}) != len(out):
            raise RuntimeError('Duplicate pagination results')
    raise RuntimeError('Pagination limit exceeded')

def main():
    with urlopen(SOURCE, timeout=60) as response:
        raw = response.read(20_000_001)
    if len(raw)>20_000_000: raise RuntimeError('Source too large')
    domains = sorted({s.lower() for line in raw.decode('utf-8').splitlines() if (s:=line.strip()) and re.fullmatch(r'(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) and len(s)<=253})
    if not 1000 <= len(domains) <= 1000000: raise RuntimeError(f'Unexpected source size: {len(domains)}; no changes made')
    lists, rules = all_items('lists'), all_items('rules')
    owned = {}
    for row in lists:
        name = row['name']
        if name.startswith(PREFIX):
            if row.get('description') != MARK or row.get('type') != 'DOMAIN' or not re.fullmatch(re.escape(PREFIX)+r'\d{3}',name) or name in owned:
                raise RuntimeError('List ownership conflict')
            owned[name] = row
    policies = [r for r in rules if r['name']==POLICY]
    if len(policies)>1 or any(r.get('description')!=MARK for r in policies): raise RuntimeError('Policy ownership conflict')
    source_count = len(domains)
    capacity = min(90, 100 - (len(lists) - len(owned))) * 1000
    if capacity <= 0:
        raise RuntimeError('No available list capacity; no changes made')
    # Prefer shorter (fewer labels) domains; use a stable hash for ties.
    # This is a deterministic heuristic, not a measured popularity ranking.
    if source_count > capacity:
        domains = sorted(sorted(domains, key=lambda d: (d.count('.'), hashlib.sha256(d.encode()).digest()))[:capacity])
    print(f'Source domains: {source_count}; capacity: {capacity}; selected: {len(domains)}; omitted: {source_count-len(domains)}')
    count = max((len(domains)+999)//1000, len(owned))
    if count>90 or len(lists)-len(owned)+count>100: raise RuntimeError('List capacity exceeded; no changes made')
    names = [PREFIX+f'{i:03d}' for i in range(1,count+1)]
    if not set(owned)<=set(names): raise RuntimeError('Unexpected list numbering')
    # Balanced deterministic chunks; never delete lists, even if source shrinks.
    chunks = [domains[i*len(domains)//count:(i+1)*len(domains)//count] for i in range(count)]
    if any(not c or len(c)>1000 for c in chunks): raise RuntimeError('Invalid chunk size')
    plan=[]
    for name, chunk in zip(names,chunks):
        row=owned.get(name)
        old=all_items('lists/'+row['id']+'/items') if row else []
        changed=not row or {x['value'] for x in old}!=set(chunk)
        plan.append((name,chunk,row,changed))
    print(f'Dry run: {DRY}; domains: {len(domains)}; existing account lists: {len(lists)}; managed lists planned: {count}; new: {count-len(owned)}; changed: {sum(p[3] for p in plan)}')
    if DRY: return
    ids=[]
    for name,chunk,row,changed in plan:
        payload={'name':name,'type':'DOMAIN','description':MARK,'items':[{'value':d} for d in chunk]}
        if row:
            lid=row['id']
            if changed: api('PUT','lists/'+lid,payload)
        else: lid=api('POST','lists',payload)['result']['id']
        ids.append(lid)
    payload={'name':POLICY,'description':MARK,'action':'block','enabled':True,'filters':['dns'],'precedence':10000,'traffic':' or '.join(f'any(dns.domains[*] in ${lid})' for lid in ids)}
    if policies:
        old=policies[0]
        # Preserve manually disabled state and chosen precedence.
        payload['enabled']=old['enabled']; payload['precedence']=old['precedence']
        if any(old.get(k)!=v for k,v in payload.items()): api('PUT','rules/'+old['id'],payload)
    else: api('POST','rules',payload)
    print('Update completed')

if __name__=='__main__':
    try: main()
    except Exception as exc:
        print(f'Update stopped: {exc}',file=sys.stderr); sys.exit(1)
