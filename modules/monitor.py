import os
import time
import threading
from config import Config
from modules.database import get_db_connection

# Wazuh-inspired Core SIEM Engines
from core.decoders import DecoderEngine
from core.engine import RuleEngine

class LogMonitor:
    def __init__(self, log_file):
        self.log_file = log_file
        
        # Transition from legacy parsers to SIEM layers
        self.decoder = DecoderEngine()
        self.engine = RuleEngine()
        
        self.running = False
        self.thread = None
        
    def _tail_file(self):
        """
        Background thread function that tails the log file checking for new lines every 2 seconds.
        """
        # Ensure log file exists or wait for it
        while self.running:
            try:
                with open(self.log_file, 'r') as file:
                    # Move to the end of the file initially to process only new lines
                    file.seek(0, 2)
                    print(f"[MONITOR] Started real-time tailing of {self.log_file}")
                    
                    while self.running:
                        line = file.readline()
                        if not line:
                            time.sleep(2)  # Polling interval
                            continue
                            
                        # Process new line
                        self._process_line(line)
                        
            except FileNotFoundError:
                print(f"[MONITOR] File not found: {self.log_file}. Retrying in 5 seconds...")
                time.sleep(5)
            except Exception as e:
                print(f"[MONITOR] Error monitoring file: {e}")
                time.sleep(5)
                
    def _process_line(self, line):
        # 1. Decode raw log against Ruleset
        parsed = self.decoder.parse_line(line)
        if parsed:
            try:
                # 2. Insert normalized schema into logs database
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO logs (timestamp, source_ip, username, status, raw_log)
                    VALUES (?, ?, ?, ?, ?)
                ''', (parsed['timestamp'], parsed.get('source_ip', 'unknown'), parsed.get('username'), parsed['status'], parsed['raw_log']))
                conn.commit()
                conn.close()
                
                # 3. Pass schema to Correlation Engine & Async Broadcaster
                self.engine.process_log(parsed)
            except Exception as e:
                print(f"[MONITOR-INGESTION] Database insertion error: {e}")

    def start(self):
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._tail_file, daemon=True)
            self.thread.start()
            print("[MONITOR] Background log monitoring initialized.")

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=3)
            print("[MONITOR] Background log monitoring stopped.")

# Global instance for app integration
monitor = None

def start_monitor(socketio_instance=None):
    global monitor
    if monitor is None:
        monitor = LogMonitor(Config.LOG_FILE_PATH)
        if socketio_instance:
            monitor.engine.set_socket(socketio_instance)
        monitor.start()

