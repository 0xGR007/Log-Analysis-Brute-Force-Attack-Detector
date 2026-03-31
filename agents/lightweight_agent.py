import time
import requests
import json
import socket
import os

"""
Lightweight Python SIEM Agent
Forwards remote unstructured system payloads securely over REST directly mimicking
the functionality of a heavy enterprise beat generator (Filebeat / Wazuh Agent).
"""

import threading
import hashlib

SERVER_URL = "http://127.0.0.1:5000/api/ingest"
TARGET_FILE = os.path.join(os.path.dirname(__file__), "../logs/sample_auth.log")
WATCH_FILES = [os.path.join(os.path.dirname(__file__), "../config.py")]

HOSTNAME = socket.gethostname()

def fim_monitor():
    print(f"[*] FIM Engine tracking {len(WATCH_FILES)} logical endpoints.")
    state = {}
    while True:
        for fpath in WATCH_FILES:
            if os.path.exists(fpath):
                try:
                    with open(fpath, 'rb') as f:
                        curr_hash = hashlib.sha256(f.read()).hexdigest()
                    if fpath not in state:
                        state[fpath] = curr_hash
                    elif state[fpath] != curr_hash:
                        payload = {
                            "agent_id": HOSTNAME,
                            "raw_log": f"ossec: File '{os.path.basename(fpath)}' modified. Hash: {curr_hash}"
                        }
                        requests.post(SERVER_URL, json=payload, timeout=2)
                        state[fpath] = curr_hash
                        print(f"[!] FIM Violation emitted for {os.path.basename(fpath)}")
                except:
                    pass
        time.sleep(5)

def tail_and_forward(file_path):
    print(f"[*] Remote Agent '{HOSTNAME}' Initialized.")
    print(f"[*] Binding to Endpoint: {SERVER_URL}")
    print(f"[*] Watching Directory: {file_path}")
    
    with open(file_path, 'r') as f:
        # Jump to EOF safely
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(1)
                continue
                
            payload = {
                "agent_id": HOSTNAME,
                "raw_log": line.strip()
            }
            try:
                res = requests.post(SERVER_URL, json=payload, timeout=2)
                if res.status_code == 200:
                    print(f"[+] Agent securely shipped 1 event globally: '{line.strip()[:30]}...'")
            except Exception as e:
                print(f"[-] Endpoint routing failure: {e}")

if __name__ == "__main__":
    t = threading.Thread(target=fim_monitor, daemon=True)
    t.start()
    
    if not os.path.exists(TARGET_FILE):
        print(f"[FATAL] Log target {TARGET_FILE} not located.")
    else:
        tail_and_forward(TARGET_FILE)
