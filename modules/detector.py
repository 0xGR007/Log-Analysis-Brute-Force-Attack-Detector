from datetime import datetime, timedelta
from modules.database import get_db_connection, get_recent_failures, get_recent_usernames, has_recent_alert
from modules.alerting import create_alert
from modules.response import block_ip

class BruteforceDetector:
    def __init__(self):
        # The detector is now completely stateless, operating cleanly via DB I/O
        pass

    def _get_settings(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM settings LIMIT 1")
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return dict(row)
        else:
            return {
                "failed_login_threshold": 5,
                "time_window_seconds": 60,
                "dictionary_attack_threshold": 5,
                "slow_brute_threshold": 15,
                "slow_brute_time_window": 3600
            }

    def process_log(self, parsed_log):
        """
        Takes a newly parsed log entry and queries the SQLite database natively
        to evaluate historical contexts matching the defined Time Windows.
        """
        if not parsed_log or "status" not in parsed_log:
            return

        ip = parsed_log.get("source_ip")
        status = parsed_log.get("status")
        username = parsed_log.get("username", "unknown")
        
        try:
            log_time = datetime.strptime(parsed_log["timestamp"], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            log_time = datetime.now()

        settings = self._get_settings()
        
        short_window = settings.get("time_window_seconds", 60)
        long_window = settings.get("slow_brute_time_window", 3600)
        
        # Calculate exactly how far back in the database we should look
        short_since_str = (log_time - timedelta(seconds=short_window)).strftime("%Y-%m-%d %H:%M:%S")
        long_since_str = (log_time - timedelta(seconds=long_window)).strftime("%Y-%m-%d %H:%M:%S")

        # Core logic execution mapping completely to real time queries
        if status == "failed":
            short_fails = get_recent_failures(ip, short_since_str)
            long_fails = get_recent_failures(ip, long_since_str)
            distinct_users = get_recent_usernames(ip, short_since_str)
            
            # Temporary Debug requirement
            print(f"[DEBUG-DETECTOR] IP Evaluated: {ip} | Short Fails: {short_fails} | Distinct Users: {distinct_users} | Long Fails: {long_fails}")
            
            # Rule 1: Simple Brute Force
            if short_fails >= settings.get("failed_login_threshold", 5):
                if not has_recent_alert(ip, "Brute Force Attack", short_since_str):
                    print(f"[DEBUG-DETECTOR] -> ALERT TRIGGERED! Brute Force for {ip}")
                    create_alert(ip, "Brute Force Attack", "High", 
                                 f"Exceeded threshold: {short_fails} failed attempts within {short_window} seconds.")
                    block_ip(ip, "Exceeded failed login threshold")
                else:
                    print(f"[DEBUG-DETECTOR] -> Skipped Brute Force alert for {ip} (Alert Cooldown Active)")

            # Rule 2: Dictionary Attack
            if distinct_users >= settings.get("dictionary_attack_threshold", 5):
                if not has_recent_alert(ip, "Dictionary Attack", short_since_str):
                    print(f"[DEBUG-DETECTOR] -> ALERT TRIGGERED! Dictionary Attack for {ip}")
                    create_alert(ip, "Dictionary Attack", "High", 
                                 f"Attempted to login with {distinct_users} distinct usernames.")
                    block_ip(ip, "Dictionary attack pattern detected")
                else:
                    print(f"[DEBUG-DETECTOR] -> Skipped Dictionary alert for {ip} (Alert Cooldown Active)")

            # Rule 4: Slow Brute Force
            if long_fails >= settings.get("slow_brute_threshold", 15):
                # Only alert once realistically per slow brute window
                if not has_recent_alert(ip, "Slow Brute Force Attempt", long_since_str):
                    print(f"[DEBUG-DETECTOR] -> ALERT TRIGGERED! Slow Brute Force for {ip}")
                    create_alert(ip, "Slow Brute Force Attempt", "Medium", 
                                 f"{long_fails} failed login attempts distributed over {long_window} seconds.")
                    block_ip(ip, "Slow Brute Force pattern detected")
                else:
                    print(f"[DEBUG-DETECTOR] -> Skipped Slow Brute alert for {ip} (Alert Cooldown Active)")

        elif status == "success":
            # Rule 3: Success after multiple recent failures (Potential Compromise)
            recent_fails = get_recent_failures(ip, short_since_str)
            print(f"[DEBUG-DETECTOR] Success evaluated from {ip} | Recent fails inside window: {recent_fails}")
            
            if recent_fails >= settings.get("failed_login_threshold", 5):
                if not has_recent_alert(ip, "Account Compromise Detected", short_since_str):
                    print(f"[DEBUG-DETECTOR] -> ALERT TRIGGERED! Account Compromise for {ip}")
                    create_alert(ip, "Account Compromise Detected", "Critical", 
                                 f"Successful login for '{username}' after {recent_fails} recent failed attempts.")
                else:
                    print(f"[DEBUG-DETECTOR] -> Skipped Account Compromise alert for {ip} (Alert Cooldown Active)")
