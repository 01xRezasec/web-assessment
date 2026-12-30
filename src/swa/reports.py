import html,json
from pathlib import Path
from dataclasses import asdict
from datetime import datetime
def summary(fs):
 c={s:sum(f.status==s for f in fs) for s in ('PASS','WARN','FAIL')}; risk='HIGH' if any(f.severity=='HIGH' and f.status in ('WARN','FAIL') for f in fs) else 'MEDIUM' if c['WARN'] or c['FAIL'] else 'LOW'; return {'total':len(fs),**{k.lower():v for k,v in c.items()},'risk_level':risk}
def save(target,fs):
 d=Path('reports'); d.mkdir(exist_ok=True); n=datetime.now().strftime('%Y%m%d-%H%M%S'); data={'tool':'ScaryNet Web Assessment','version':'1.0.0','target':target,'summary':summary(fs),'findings':[asdict(f) for f in fs]}; j=d/f'swa-{n}.json'; h=d/f'swa-{n}.html'; j.write_text(json.dumps(data,indent=2),encoding='utf8'); rows=''.join('<tr>'+''.join(f'<td>{html.escape(str(v))}</td>' for v in (x.status,x.severity,x.title,x.description,x.evidence,x.recommendation))+'</tr>' for x in fs); h.write_text('<meta charset="utf-8"><h1>ScaryNet Web Assessment</h1><p>'+html.escape(target)+'</p><pre>'+html.escape(json.dumps(data['summary'],indent=2))+'</pre><table border="1"><tr><th>Status</th><th>Severity</th><th>Check</th><th>Details</th><th>Evidence</th><th>Advice</th></tr>'+rows+'</table>',encoding='utf8'); return j,h
