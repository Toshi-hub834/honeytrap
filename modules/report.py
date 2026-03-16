"""
HoneyTrap HTML Report Generator
"""

from datetime import datetime
from collections import Counter


def generate_html_report(logger):
    stats    = logger.get_stats()
    events   = logger.get_recent(500)
    top_ips  = logger.get_top_ips(10)
    countries = logger.get_countries()
    creds    = logger.get_creds(30)

    threat_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
    for e in logger.events:
        lvl = e.get('threat', {}).get('level', 'LOW')
        threat_counts[lvl] = threat_counts.get(lvl, 0) + 1

    rows = ''
    for e in events[:100]:
        ts    = e.get('timestamp','')[:19].replace('T',' ')
        ip    = e.get('ip','')
        svc   = e.get('service','')
        etype = e.get('event_type','')
        geo   = e.get('geo',{})
        loc   = f"{geo.get('city','?')}, {geo.get('country','?')}"
        lvl   = e.get('threat',{}).get('level','LOW')
        color = {'CRITICAL':'#e01830','HIGH':'#e8704a','MEDIUM':'#e8ad50','LOW':'#4a9a6a'}.get(lvl,'#888')
        d     = e.get('data',{})
        detail = ''
        if 'username' in d:
            detail = f"user: {d['username']} / pass: {d.get('password','?')}"
        elif 'path' in d:
            detail = f"{d.get('method','GET')} {d['path']}"
        elif 'command' in d:
            detail = f"cmd: {d['command'][:40]}"

        rows += f"""
        <tr>
          <td style="color:#8a7e70;font-size:11px">{ts}</td>
          <td style="color:#f8f0e4;font-family:monospace">{ip}</td>
          <td style="color:#e8ad50">{svc}</td>
          <td style="color:#d4c8b8">{etype}</td>
          <td style="color:#a0948a">{loc}</td>
          <td><span style="color:{color};font-size:10px;border:1px solid {color};padding:2px 8px">{lvl}</span></td>
          <td style="color:#8a7e70;font-size:11px;font-family:monospace">{detail}</td>
        </tr>"""

    cred_rows = ''
    for c in creds:
        ts = c.get('ts','')[:19].replace('T',' ')
        cred_rows += f"""
        <tr>
          <td style="color:#8a7e70;font-size:11px">{ts}</td>
          <td style="color:#f8f0e4;font-family:monospace">{c.get('ip','')}</td>
          <td style="color:#e8ad50">{c.get('service','')}</td>
          <td style="color:#e01830;font-family:monospace">{c.get('username','')}</td>
          <td style="color:#ff6b6b;font-family:monospace">{c.get('password','')}</td>
        </tr>"""

    country_rows = ''
    for country, count in list(countries.items())[:10]:
        country_rows += f'<tr><td style="color:#d4c8b8">{country}</td><td style="color:#e01830;text-align:right">{count}</td></tr>'

    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    return f"""<!DOCTYPE html>
<html><head>
<meta charset="UTF-8"/>
<title>HoneyTrap — Incident Report {now}</title>
<style>
  *{{margin:0;padding:0;box-sizing:border-box;}}
  body{{background:#060101;color:#d4c8b8;font-family:'Share Tech Mono',monospace;font-size:13px;}}
  @import url('https://fonts.googleapis.com/css2?family=Cinzel:wght@700;900&family=Share+Tech+Mono&display=swap');
  .page{{max-width:1200px;margin:0 auto;padding:40px 24px;}}
  h1{{font-family:Cinzel,serif;font-size:36px;color:#e01830;letter-spacing:6px;
     text-shadow:0 0 40px rgba(224,24,48,.6);margin-bottom:6px;}}
  .sub{{color:#8a7e70;letter-spacing:4px;font-size:10px;margin-bottom:40px;}}
  .stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:3px;margin-bottom:40px;}}
  .stat{{background:#0c0306;border:1px solid rgba(224,24,48,.2);padding:24px 16px;text-align:center;}}
  .stat-n{{font-family:Cinzel,serif;font-size:48px;color:#e01830;font-weight:900;line-height:1;}}
  .stat-l{{font-size:9px;color:#8a7e70;letter-spacing:3px;margin-top:8px;}}
  .threat-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:3px;margin-bottom:40px;}}
  .tc{{background:#0c0306;border:1px solid;padding:16px;text-align:center;}}
  .section{{margin-bottom:40px;}}
  h2{{font-family:Cinzel,serif;font-size:14px;color:#e8ad50;letter-spacing:5px;
     margin-bottom:16px;padding-bottom:8px;border-bottom:1px solid rgba(224,24,48,.2);}}
  table{{width:100%;border-collapse:collapse;}}
  th{{font-size:9px;color:#e8ad50;letter-spacing:3px;padding:8px 12px;
     text-align:left;border-bottom:1px solid rgba(224,24,48,.2);}}
  td{{padding:8px 12px;border-bottom:1px solid rgba(255,255,255,.04);}}
  tr:hover td{{background:rgba(224,24,48,.05);}}
  .footer{{text-align:center;color:#3a3430;font-size:10px;letter-spacing:3px;margin-top:60px;
           padding-top:20px;border-top:1px solid rgba(224,24,48,.1);}}
</style></head><body><div class="page">
  <h1>HONEYTRAP</h1>
  <div class="sub">INCIDENT REPORT ✦ GENERATED {now} ✦ BY GEORGE SKHIRTLADZE</div>

  <div class="stats">
    <div class="stat"><div class="stat-n">{stats.get('total',0)}</div><div class="stat-l">TOTAL ATTACKS</div></div>
    <div class="stat"><div class="stat-n">{stats.get('ssh',0)}</div><div class="stat-l">SSH ATTEMPTS</div></div>
    <div class="stat"><div class="stat-n">{stats.get('http',0)}</div><div class="stat-l">HTTP PROBES</div></div>
    <div class="stat"><div class="stat-n">{stats.get('ftp',0)}</div><div class="stat-l">FTP ATTEMPTS</div></div>
    <div class="stat"><div class="stat-n">{stats.get('telnet',0)}</div><div class="stat-l">TELNET ATTACKS</div></div>
    <div class="stat"><div class="stat-n">{len(creds)}</div><div class="stat-l">CREDENTIALS HARVESTED</div></div>
  </div>

  <div class="threat-grid">
    <div class="tc" style="border-color:#e01830"><div style="font-size:28px;color:#e01830;font-family:Cinzel,serif;font-weight:900">{threat_counts['CRITICAL']}</div><div style="font-size:9px;color:#e01830;letter-spacing:3px">CRITICAL</div></div>
    <div class="tc" style="border-color:#e8704a"><div style="font-size:28px;color:#e8704a;font-family:Cinzel,serif;font-weight:900">{threat_counts['HIGH']}</div><div style="font-size:9px;color:#e8704a;letter-spacing:3px">HIGH</div></div>
    <div class="tc" style="border-color:#e8ad50"><div style="font-size:28px;color:#e8ad50;font-family:Cinzel,serif;font-weight:900">{threat_counts['MEDIUM']}</div><div style="font-size:9px;color:#e8ad50;letter-spacing:3px">MEDIUM</div></div>
    <div class="tc" style="border-color:#4a9a6a"><div style="font-size:28px;color:#4a9a6a;font-family:Cinzel,serif;font-weight:900">{threat_counts['LOW']}</div><div style="font-size:9px;color:#4a9a6a;letter-spacing:3px">LOW</div></div>
  </div>

  <div class="section">
    <h2>ATTACK LOG — LAST 100 EVENTS</h2>
    <table><thead><tr>
      <th>TIMESTAMP</th><th>IP ADDRESS</th><th>SERVICE</th><th>EVENT TYPE</th>
      <th>LOCATION</th><th>THREAT</th><th>DETAIL</th>
    </tr></thead><tbody>{rows}</tbody></table>
  </div>

  <div class="section">
    <h2>HARVESTED CREDENTIALS</h2>
    <table><thead><tr>
      <th>TIMESTAMP</th><th>IP ADDRESS</th><th>SERVICE</th><th>USERNAME</th><th>PASSWORD</th>
    </tr></thead><tbody>{cred_rows}</tbody></table>
  </div>

  <div class="section">
    <h2>TOP ATTACKING COUNTRIES</h2>
    <table><thead><tr><th>COUNTRY</th><th style="text-align:right">ATTACKS</th></tr></thead>
    <tbody>{country_rows}</tbody></table>
  </div>

  <div class="footer">HONEYTRAP ✦ GEORGE SKHIRTLADZE ✦ TOSHI-HUB834.GITHUB.IO ✦ FOR AUTHORIZED USE ONLY</div>
</div></body></html>"""
