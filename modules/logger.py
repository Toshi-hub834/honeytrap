"""
Attack Logger — stores and retrieves attack events
"""

import json
import threading
import time
import urllib.request
from datetime import datetime
from collections import defaultdict


class AttackLogger:
    def __init__(self, log_file='logs/attacks.json'):
        self.log_file = log_file
        self.lock = threading.Lock()
        self.events = []
        self.stats = {
            'total':    0,
            'ssh':      0,
            'http':     0,
            'ftp':      0,
            'telnet':   0,
        }
        self.ip_counts = defaultdict(int)
        self.creds_tried = []
        self._load_existing()

    def _load_existing(self):
        try:
            with open(self.log_file, 'r') as f:
                data = json.load(f)
                self.events = data.get('events', [])
                for e in self.events:
                    self.stats['total'] += 1
                    svc = e.get('service', '').lower()
                    if svc in self.stats:
                        self.stats[svc] += 1
                    self.ip_counts[e.get('ip', 'unknown')] += 1
        except (FileNotFoundError, json.JSONDecodeError):
            pass

    def log(self, ip, port, service, event_type, data=None):
        geo = self._geoip(ip)
        threat = self._score_threat(ip, service, event_type, data)

        event = {
            'id':         len(self.events) + 1,
            'timestamp':  datetime.now().isoformat(),
            'ip':         ip,
            'port':       port,
            'service':    service,
            'event_type': event_type,
            'data':       data or {},
            'geo':        geo,
            'threat':     threat,
        }

        with self.lock:
            self.events.append(event)
            self.stats['total'] += 1
            svc = service.lower()
            if svc in self.stats:
                self.stats[svc] += 1
            self.ip_counts[ip] += 1

            if 'username' in (data or {}):
                self.creds_tried.append({
                    'ip':       ip,
                    'service':  service,
                    'username': data.get('username', ''),
                    'password': data.get('password', ''),
                    'ts':       event['timestamp'],
                })

            self._save()

        label = {
            'CRITICAL': '🔴',
            'HIGH':     '🟠',
            'MEDIUM':   '🟡',
            'LOW':      '🟢',
        }.get(threat['level'], '⚪')

        print(f"  {label} [{service}] {ip} ({geo.get('country','?')}) — {event_type}")
        if data and 'username' in data:
            print(f"      └─ tried {data.get('username','')}:{data.get('password','')}")

        return event

    def _geoip(self, ip):
        """Free GeoIP lookup — no API key needed"""
        if ip in ('127.0.0.1', 'localhost', '::1') or ip.startswith('192.168') or ip.startswith('10.'):
            return {'country': 'Local', 'country_code': 'LO', 'city': 'Local Network', 'isp': 'Local', 'lat': 0, 'lon': 0}
        try:
            url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,lat,lon,org"
            req = urllib.request.urlopen(url, timeout=3)
            data = json.loads(req.read().decode())
            if data.get('status') == 'success':
                return {
                    'country':      data.get('country', 'Unknown'),
                    'country_code': data.get('countryCode', '??'),
                    'city':         data.get('city', 'Unknown'),
                    'isp':          data.get('isp', 'Unknown'),
                    'org':          data.get('org', ''),
                    'lat':          data.get('lat', 0),
                    'lon':          data.get('lon', 0),
                }
        except Exception:
            pass
        return {'country': 'Unknown', 'country_code': '??', 'city': 'Unknown', 'isp': 'Unknown', 'lat': 0, 'lon': 0}

    def _score_threat(self, ip, service, event_type, data):
        """Score threat level based on behavior"""
        score = 0
        reasons = []

        
        hits = self.ip_counts.get(ip, 0)
        if hits >= 20:
            score += 40; reasons.append(f'{hits} total attempts')
        elif hits >= 10:
            score += 25; reasons.append(f'{hits} attempts')
        elif hits >= 5:
            score += 10; reasons.append(f'{hits} attempts')

       
        if event_type in ('CREDENTIAL_ATTEMPT', 'LOGIN_ATTEMPT'):
            score += 20; reasons.append('credential stuffing')

        
        ua = str((data or {}).get('user_agent', '')).lower()
        if any(x in ua for x in ['masscan', 'zgrab', 'nmap', 'curl', 'python', 'go-http']):
            score += 15; reasons.append(f'scanner UA: {ua[:30]}')

       
        cmds = str((data or {}).get('command', '')).lower()
        if any(x in cmds for x in ['wget', 'curl', '/bin/sh', 'chmod', 'bash', 'python', 'nc ', 'ncat']):
            score += 30; reasons.append('malicious command')

        
        user = str((data or {}).get('username', '')).lower()
        if user in ('root', 'admin', 'administrator', 'ubuntu', 'pi', 'guest', 'test', 'oracle'):
            score += 10; reasons.append(f'targeted account: {user}')

        if score >= 60:
            level = 'CRITICAL'
        elif score >= 35:
            level = 'HIGH'
        elif score >= 15:
            level = 'MEDIUM'
        else:
            level = 'LOW'

        return {'score': min(score, 100), 'level': level, 'reasons': reasons}

    def _save(self):
        try:
            with open(self.log_file, 'w') as f:
                json.dump({
                    'events':     self.events[-5000:],  
                    'stats':      self.stats,
                    'generated':  datetime.now().isoformat(),
                }, f, indent=2)
        except Exception:
            pass

    def get_recent(self, n=50):
        with self.lock:
            return list(reversed(self.events[-n:]))

    def get_top_ips(self, n=10):
        with self.lock:
            return sorted(self.ip_counts.items(), key=lambda x: x[1], reverse=True)[:n]

    def get_stats(self):
        with self.lock:
            return dict(self.stats)

    def get_timeline(self):
        """Attacks per hour for last 24h"""
        with self.lock:
            from collections import Counter
            hours = Counter()
            for e in self.events:
                try:
                    dt = datetime.fromisoformat(e['timestamp'])
                    hours[dt.strftime('%H:00')] += 1
                except Exception:
                    pass
            return dict(sorted(hours.items()))

    def get_countries(self):
        with self.lock:
            from collections import Counter
            c = Counter()
            for e in self.events:
                country = e.get('geo', {}).get('country', 'Unknown')
                c[country] += 1
            return dict(c.most_common(15))

    def get_creds(self, n=20):
        with self.lock:
            return list(reversed(self.creds_tried[-n:]))
