"""
Honeypot Services — SSH, HTTP, FTP, Telnet listeners
Each service mimics a real server to attract and log attackers
"""

import socket
import threading
import time
import re
from datetime import datetime


class BaseHoneypot:
    def __init__(self, port, logger, name):
        self.port = port
        self.logger = logger
        self.name = name
        self.running = False

    def start(self):
        self.running = True
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(('0.0.0.0', self.port))
            srv.listen(50)
            srv.settimeout(1.0)
            while self.running:
                try:
                    conn, addr = srv.accept()
                    t = threading.Thread(target=self.handle, args=(conn, addr[0]), daemon=True)
                    t.start()
                except socket.timeout:
                    continue
                except Exception:
                    continue
        except OSError as e:
            print(f"  [!] {self.name} port {self.port} error: {e}")

    def handle(self, conn, ip):
        raise NotImplementedError

    def safe_recv(self, conn, size=4096, timeout=10):
        conn.settimeout(timeout)
        try:
            return conn.recv(size).decode('utf-8', errors='replace').strip()
        except Exception:
            return ''

    def safe_send(self, conn, data):
        try:
            if isinstance(data, str):
                data = data.encode()
            conn.sendall(data)
        except Exception:
            pass

    def close(self, conn):
        try:
            conn.close()
        except Exception:
            pass


class SSHHoneypot(BaseHoneypot):
    """Fake SSH server — captures credential brute force attempts"""

    SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"

    # Common passwords attackers try
    COMMON_PASSWORDS = {'123456', 'password', 'admin', 'root', '12345', 'qwerty',
                        'letmein', 'monkey', 'dragon', '111111', 'password1'}

    def __init__(self, port, logger):
        super().__init__(port, logger, 'SSH')

    def handle(self, conn, ip):
        try:
            self.safe_send(conn, self.SSH_BANNER)
            raw = self.safe_recv(conn, timeout=8)

            self.logger.log(ip, self.port, 'SSH', 'CONNECTION', {
                'banner_grab': raw[:200] if raw else '',
                'raw_bytes':   len(raw),
            })

            
            self.safe_send(conn, b"\x00\x00\x01\xec\x07\x14")
            time.sleep(0.5)

            
            prompt = b"Password: "
            self.safe_send(conn, prompt)
            cred_data = self.safe_recv(conn, timeout=15)

            if cred_data:
                
                parts = cred_data.split('\x00')
                username = parts[1].strip() if len(parts) > 1 else 'root'
                password = parts[2].strip() if len(parts) > 2 else cred_data.strip()

                self.logger.log(ip, self.port, 'SSH', 'CREDENTIAL_ATTEMPT', {
                    'username': username[:64],
                    'password': password[:64],
                    'success':  False,
                })

               
                self.safe_send(conn, b"Permission denied (publickey,password).\r\n")

        except Exception:
            pass
        finally:
            self.close(conn)


class HTTPHoneypot(BaseHoneypot):
    """Fake HTTP server — logs scanner activity, path traversal, injection attempts"""

    SUSPICIOUS_PATHS = [
        '/admin', '/.env', '/wp-admin', '/phpMyAdmin', '/api/v1',
        '/shell.php', '/cmd.php', '/config.php', '/../etc/passwd',
        '/wp-login.php', '/xmlrpc.php', '/.git/config', '/actuator',
        '/console', '/manager/html', '/.htaccess', '/backup',
        '/login', '/panel', '/webadmin', '/cpanel',
    ]

    FAKE_RESPONSE_404 = """\
HTTP/1.1 404 Not Found\r
Server: nginx/1.24.0\r
Date: {date}\r
Content-Type: text/html\r
Connection: close\r
\r
<html><body><h1>404 Not Found</h1><p>nginx/1.24.0</p></body></html>"""

    FAKE_RESPONSE_200 = """\
HTTP/1.1 200 OK\r
Server: nginx/1.24.0\r
Date: {date}\r
Content-Type: text/html\r
Connection: close\r
\r
<html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>"""

    FAKE_LOGIN_PAGE = """\
HTTP/1.1 200 OK\r
Server: nginx/1.24.0\r
Date: {date}\r
Content-Type: text/html\r
Connection: close\r
\r
<html><body>
<form method="POST" action="/login">
<input name="username" type="text" placeholder="Username">
<input name="password" type="password" placeholder="Password">
<button type="submit">Login</button>
</form></body></html>"""

    def __init__(self, port, logger):
        super().__init__(port, logger, 'HTTP')

    def handle(self, conn, ip):
        try:
            raw = self.safe_recv(conn, size=8192, timeout=10)
            if not raw:
                return

            lines   = raw.split('\n')
            req_line = lines[0].strip()

            
            parts = req_line.split(' ')
            method  = parts[0] if len(parts) > 0 else 'GET'
            path    = parts[1] if len(parts) > 1 else '/'
            version = parts[2] if len(parts) > 2 else 'HTTP/1.1'

           
            headers = {}
            for line in lines[1:]:
                if ':' in line:
                    k, v = line.split(':', 1)
                    headers[k.strip().lower()] = v.strip()

            
            body = ''
            if '\r\n\r\n' in raw:
                body = raw.split('\r\n\r\n', 1)[1]
            elif '\n\n' in raw:
                body = raw.split('\n\n', 1)[1]

            
            event_type = 'HTTP_REQUEST'
            if any(p in path for p in self.SUSPICIOUS_PATHS):
                event_type = 'SUSPICIOUS_PATH'
            if any(x in path + body for x in ['../..', 'etc/passwd', 'etc/shadow']):
                event_type = 'PATH_TRAVERSAL'
            if any(x in path + body for x in ["'", '"', '--', 'UNION', 'SELECT', 'DROP']):
                event_type = 'SQL_INJECTION_ATTEMPT'
            if any(x in path + body for x in ['<script', 'javascript:', 'onerror=']):
                event_type = 'XSS_ATTEMPT'
            if method == 'POST' and ('username' in body or 'password' in body or 'user=' in body):
                event_type = 'LOGIN_ATTEMPT'

            
            cred_data = {'path': path, 'method': method, 'user_agent': headers.get('user-agent', '')}
            if event_type == 'LOGIN_ATTEMPT':
                for pair in body.split('&'):
                    if '=' in pair:
                        k, v = pair.split('=', 1)
                        if 'user' in k.lower():
                            cred_data['username'] = v[:64]
                        if 'pass' in k.lower():
                            cred_data['password'] = v[:64]

            self.logger.log(ip, self.port, 'HTTP', event_type, cred_data)

            
            from email.utils import formatdate
            date = formatdate(usegmt=True)

            if path in ('/', '/index.html'):
                self.safe_send(conn, self.FAKE_RESPONSE_200.format(date=date))
            elif path in ('/login', '/admin/login', '/wp-login.php'):
                self.safe_send(conn, self.FAKE_LOGIN_PAGE.format(date=date))
            else:
                self.safe_send(conn, self.FAKE_RESPONSE_404.format(date=date))

        except Exception:
            pass
        finally:
            self.close(conn)


class FTPHoneypot(BaseHoneypot):
    """Fake FTP server — captures credential attempts and command sequences"""

    def __init__(self, port, logger):
        super().__init__(port, logger, 'FTP')

    def handle(self, conn, ip):
        try:
            self.safe_send(conn, "220 (vsFTPd 3.0.5)\r\n")
            self.logger.log(ip, self.port, 'FTP', 'CONNECTION', {})

            username = ''
            password = ''
            commands = []

            for _ in range(20):  
                data = self.safe_recv(conn, timeout=30)
                if not data:
                    break

                cmd = data.upper().strip()
                commands.append(data.strip()[:100])

                if cmd.startswith('USER'):
                    username = data[4:].strip()[:64]
                    self.safe_send(conn, "331 Please specify the password.\r\n")

                elif cmd.startswith('PASS'):
                    password = data[4:].strip()[:64]
                    self.logger.log(ip, self.port, 'FTP', 'CREDENTIAL_ATTEMPT', {
                        'username': username,
                        'password': password,
                        'commands': commands,
                    })
                    
                    self.safe_send(conn, "530 Login incorrect.\r\n")
                    break

                elif cmd.startswith('QUIT'):
                    self.safe_send(conn, "221 Goodbye.\r\n")
                    break

                elif cmd.startswith('SYST'):
                    self.safe_send(conn, "215 UNIX Type: L8\r\n")

                elif cmd.startswith('FEAT'):
                    self.safe_send(conn, "211-Features:\r\n PASV\r\n UTF8\r\n211 End\r\n")

                else:
                    self.safe_send(conn, "530 Please login with USER and PASS.\r\n")

        except Exception:
            pass
        finally:
            self.close(conn)


class TelnetHoneypot(BaseHoneypot):
    """Fake Telnet server — captures credentials and shell commands (IoT botnet bait)"""

    TELNET_OPTS = bytes([
        0xff, 0xfb, 0x01,  
        0xff, 0xfb, 0x03,  
        0xff, 0xfd, 0x18,  
        0xff, 0xfd, 0x1f,  
    ])

    FAKE_MOTD = "\r\nBusyBox v1.36.1 (2024-01-01 12:00:00 UTC) built-in shell (ash)\r\n\r\n"

    def __init__(self, port, logger):
        super().__init__(port, logger, 'Telnet')

    def handle(self, conn, ip):
        try:
            
            self.safe_send(conn, self.TELNET_OPTS)
            time.sleep(0.3)

            self.safe_send(conn, "\r\nlocalhost login: ")
            self.logger.log(ip, self.port, 'Telnet', 'CONNECTION', {})

            username = self.safe_recv(conn, timeout=15).strip()
            if not username:
                return

            self.safe_send(conn, "Password: ")
            password = self.safe_recv(conn, timeout=15).strip()

            if username or password:
                self.logger.log(ip, self.port, 'Telnet', 'CREDENTIAL_ATTEMPT', {
                    'username': username[:64],
                    'password': password[:64],
                })

            
            self.safe_send(conn, self.FAKE_MOTD)
            self.safe_send(conn, "# ")

            commands = []
            for _ in range(10):
                cmd = self.safe_recv(conn, timeout=20).strip()
                if not cmd:
                    break

                commands.append(cmd[:200])
                self.logger.log(ip, self.port, 'Telnet', 'COMMAND_EXECUTED', {
                    'username': username,
                    'command':  cmd[:200],
                    'all_commands': commands,
                })

                
                if 'cat /etc/passwd' in cmd:
                    self.safe_send(conn, "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n# ")
                elif 'uname' in cmd:
                    self.safe_send(conn, "Linux localhost 5.15.0 #1 SMP Tue Jan 1 00:00:00 UTC 2024 armv7l GNU/Linux\n# ")
                elif 'whoami' in cmd:
                    self.safe_send(conn, "root\n# ")
                elif 'id' in cmd:
                    self.safe_send(conn, "uid=0(root) gid=0(root) groups=0(root)\n# ")
                elif 'ls' in cmd:
                    self.safe_send(conn, "bin  dev  etc  lib  mnt  proc  root  sbin  tmp  usr  var\n# ")
                elif 'exit' in cmd or 'quit' in cmd:
                    break
                else:
                    self.safe_send(conn, f"sh: {cmd.split()[0] if cmd else 'cmd'}: not found\n# ")

        except Exception:
            pass
        finally:
            self.close(conn)
