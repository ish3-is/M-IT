import argparse, os, sys
from pathlib import Path
from .core import Client, wazuh, zabbix, glpi, sample, dedup, report

def main():
    p=argparse.ArgumentParser(description='Read-only bounded operations snapshot')
    p.add_argument('--live',action='store_true',help='Use explicitly configured HTTPS endpoints')
    p.add_argument('--output',default='output/snapshot.html')
    a=p.parse_args(); events=[]; tickets=[]; status={}; failed=False
    if not a.live:
        events=sample(); tickets=[{'id':1,'status':2}]; status={'wazuh':'synthetic','zabbix':'synthetic','glpi':'synthetic'}
    else:
        for name, fn, keys in [('WAZUH',wazuh,['USERNAME','PASSWORD']),('ZABBIX',zabbix,['TOKEN']),('GLPI',glpi,['APP_TOKEN','USER_TOKEN'])]:
            prefix=name+'_'; url=os.getenv(prefix+'URL')
            if not url: status[name]='disabled'; continue
            try:
                client=Client(url,os.getenv(prefix+'CA_FILE') or None)
                result=fn(client,*(os.environ[prefix+k] for k in keys))
                if name=='GLPI': tickets=result
                else: events.extend(result)
                status[name]='success (bounded snapshot)'
            except Exception as exc:
                status[name]='failed: '+type(exc).__name__; failed=True
        if all(v=='disabled' for v in status.values()): failed=True
    out=Path(a.output); out.parent.mkdir(parents=True,exist_ok=True)
    # Avoid accidental overwrite and default world-readable output on POSIX.
    fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(report(dedup(events),tickets,status,'LIVE' if a.live else 'DEMO / SYNTHETIC'))
    print(f'Snapshot: {out}'); return int(failed)

if __name__=='__main__': sys.exit(main())
