"""
HoneyTrap - Multi-Service Honeypot with Real-Time Dashboard
Author: George Skhirtladze
GitHub: https://github.com/Toshi-hub834/honeytrap
"""

import threading
import socket
import json
import time
import sys
import argparse
import signal
from datetime import datetime
from modules.logger import AttackLogger
from modules.services import SSHHoneypot, HTTPHoneypot, FTPHoneypot, TelnetHoneypot
from modules.dashboard import run_dashboard

BANNER = r"""
 _   _                        _______              
| | | |                      |__   __|             
| |_| | ___  _ __   ___ _   _   | |_ __ __ _ _ __ 
|  _  |/ _ \| '_ \ / _ \ | | |  | | '__/ _` | '_ \
| | | | (_) | | | |  __/ |_| |  | | | | (_| | |_) |
\_| |_/\___/|_| |_|\___|\__, |  |_|_|  \__,_| .__/ 
                          __/ |              | |    
                         |___/               |_|    
  ✦ Multi-Service Honeypot — by George Skhirtladze
"""

def main():
    print(BANNER)

    parser = argparse.ArgumentParser(description='HoneyTrap - Multi-Service Honeypot')
    parser.add_argument('--ssh-port',     type=int, default=2222,  help='SSH honeypot port (default: 2222)')
    parser.add_argument('--http-port',    type=int, default=8080,  help='HTTP honeypot port (default: 8080)')
    parser.add_argument('--ftp-port',     type=int, default=2121,  help='FTP honeypot port (default: 2121)')
    parser.add_argument('--telnet-port',  type=int, default=2323,  help='Telnet honeypot port (default: 2323)')
    parser.add_argument('--dashboard',    type=int, default=5000,  help='Dashboard port (default: 5000)')
    parser.add_argument('--log-file',     default='logs/attacks.json', help='Log file path')
    parser.add_argument('--no-dashboard', action='store_true',     help='Disable web dashboard')
    args = parser.parse_args()

    import os
    os.makedirs('logs', exist_ok=True)

    logger = AttackLogger(args.log_file)

    services = [
        SSHHoneypot(args.ssh_port,    logger),
        HTTPHoneypot(args.http_port,  logger),
        FTPHoneypot(args.ftp_port,    logger),
        TelnetHoneypot(args.telnet_port, logger),
    ]

    threads = []
    print(f"\n[✦] Starting honeypot services...")
    for svc in services:
        t = threading.Thread(target=svc.start, daemon=True)
        t.start()
        threads.append(t)
        print(f"  [+] {svc.name} listening on port {svc.port}")

    if not args.no_dashboard:
        print(f"\n[✦] Dashboard running at http://127.0.0.1:{args.dashboard}")
        print(f"[✦] Press Ctrl+C to stop\n")
        run_dashboard(logger, args.dashboard)
    else:
        print(f"\n[✦] Honeypot active — logging to {args.log_file}")
        print(f"[✦] Press Ctrl+C to stop\n")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[✦] Shutting down...")
            sys.exit(0)

if __name__ == '__main__':
    main()
