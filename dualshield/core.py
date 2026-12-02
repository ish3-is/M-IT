import os, ssl, json, base64, html
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from urllib.parse import urlsplit
from datetime import datetime, timezone
from dataclasses import dataclass, asdict

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class Client:
    def __init__(self, url, ca=None):
        p = urlsplit(url)
        if p.scheme != 'https' or not p.hostname or p.username or p.password or p.query or p.fragment:
            raise ValueError('HTTPS endpoint without embedded credentials required')
        self.url = url.rstrip('/')
        self.opener = build_opener(HTTPSHandler(context=ssl.create_default_context(cafile=ca)), NoRedirect())
    def request(self, path='', data=None, headers=None):
        req = Request(self.url + path, data=None if data is None else json.dumps(data).encode(), headers={'Accept':'application/json', 'Content-Type':'application/json', **(headers or {})})
        with self.opener.open(req, timeout=15) as response:
            body = response.read(4_000_001)
            if len(body)>4_000_000: raise ValueError('Response exceeds size limit')
            return json.loads(body)

@dataclass(frozen=True)
class Event:
    source: str
    event_id: str
    asset: str
    severity: int
    title: str
    timestamp: str
    state: str

def utc(epoch):
    return datetime.fromtimestamp(int(epoch), timezone.utc).isoformat()

def wazuh(client, username, password, limit=100):
    auth = 'Basic '+base64.b64encode(f'{username}:{password}'.encode()).decode()
    body = {'size':limit,'sort':[{'timestamp':{'order':'desc'}}], '_source':['timestamp','agent.name','rule.level','rule.description'], 'query':{'range':{'timestamp':{'gte':'now-24h'}}}}
    result = client.request('/wazuh-alerts*/_search', body, {'Authorization':auth})
    if result.get('timed_out') or result.get('_shards',{}).get('failed',0): raise ValueError('Partial indexer response')
    events=[]
    for hit in result['hits']['hits']:
        s=hit['_source']; r=s.get('rule',{})
        events.append(Event('wazuh',str(hit['_index'])+':'+str(hit['_id']),str(s.get('agent',{}).get('name','unknown')),min(15,max(0,int(r.get('level',0)))),str(r.get('description','Security alert')),str(s['timestamp']),'alert'))
    return events

def zabbix(client, token, limit=100):
    result=client.request('',{'jsonrpc':'2.0','method':'problem.get','params':{'output':['eventid','name','severity','clock','objectid'],'source':0,'object':0,'recent':False,'sortfield':['eventid'],'sortorder':'DESC','limit':limit},'id':1},{'Authorization':'Bearer '+token})
    if 'error' in result: raise ValueError('Zabbix API returned an error')
    return [Event('zabbix',str(r['eventid']),'trigger:'+str(r['objectid']),int(r['severity']),str(r['name']),utc(r['clock']),'problem') for r in result['result']]

def glpi(client, app_token, user_token, limit=100):
    headers={'App-Token':app_token,'Authorization':'user_token '+user_token}
    session=client.request('/initSession',headers=headers)['session_token']
    h={'App-Token':app_token,'Session-Token':session}
    try:
        rows=client.request('/Ticket?range=0-'+str(limit-1),headers=h)
        return [dict(id=int(r['id']), status=int(r['status'])) for r in rows]
    finally:
        client.request('/killSession',headers=h)

def dedup(events):
    return list({(e.source,e.event_id):e for e in events}.values())

def sample():
    return [Event('wazuh','sample-1','demo-host',10,'Example security alert','2026-01-01T12:00:00Z','alert'),Event('zabbix','sample-2','trigger:demo',4,'Example service unavailable','2026-01-01T12:00:00Z','problem')]

def report(events,tickets,status,mode):
    esc=lambda s:html.escape(str(s),quote=True)
    rows=''.join('<tr>'+''.join('<td>'+esc(x)+'</td>' for x in asdict(e).values())+'</tr>' for e in events)
    statuses=''.join('<li>'+esc(k)+': '+esc(v)+'</li>' for k,v in status.items())
    t=''.join(f'<li>Ticket {esc(r["id"])} — status {esc(r["status"])}</li>' for r in tickets)
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>DualShield | Operations snapshot</title><style>body{{font:16px system-ui;background:#101a2a;color:#e5eefb;padding:32px}} h1{{font-size:30px}} section{{background:#1b2940;padding:20px;margin:16px 0;border-radius:12px;overflow:auto}} table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:10px;border-bottom:1px solid #53627a}}small{{color:#b6c8df}}</style><h1>DualShield | Enterprise preview</h1><p>Mode: {esc(mode)} · {esc(datetime.now(timezone.utc).isoformat())}</p><section><h2>Connector status</h2><ul>{statuses}</ul><small>Bounded snapshot, not continuous monitoring. Source severities are not equivalent.</small></section><section><h2>Events ({len(events)})</h2><table><thead><tr>{''.join('<th>'+k+'</th>' for k in Event.__annotations__)}</tr></thead><tbody>{rows}</tbody></table></section><section><h2>GLPI ticket metadata ({len(tickets)})</h2><ul>{t}</ul></section></html>'''
