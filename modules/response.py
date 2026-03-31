from modules.database import get_db_connection
from datetime import datetime

def block_ip(ip_address, reason):
    """
    Simulates blocking an IP address by adding it to the blacklist table.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        # Check if already blacklisted
        cursor.execute("SELECT * FROM blacklist WHERE ip_address = ?", (ip_address,))
        if cursor.fetchone():
            return False # Already blocked
            
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute('''
            INSERT INTO blacklist (ip_address, added_on, reason)
            VALUES (?, ?, ?)
        ''', (ip_address, timestamp, reason))
        
        cursor.execute('''
            INSERT INTO response_audit (timestamp, action, target, reason)
            VALUES (?, ?, ?, ?)
        ''', (timestamp, 'BLOCK_IP', ip_address, reason))
        
        conn.commit()
        print(f"[RESPONSE] Blocked IP {ip_address} for {reason}")
        return True
    except Exception as e:
        print(f"Error blocking IP {ip_address}: {e}")
        return False
        conn.close()

import threading
import time
def _unblock_scheduler():
    """
    Background SIEM thread cleanly releasing IPs after default 3600-second holding buffers.
    """
    while True:
        time.sleep(60)
        conn = get_db_connection()
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT * FROM blacklist")
            for row in cursor.fetchall():
                added_on = datetime.strptime(row['added_on'], "%Y-%m-%d %H:%M:%S")
                # Expiration calculation mapping to 1 Hour local mocks
                if (datetime.now() - added_on).total_seconds() > 3600:
                    cursor.execute("DELETE FROM blacklist WHERE id = ?", (row['id'],))
                    
                    # Create unblock audit securely
                    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    cursor.execute('''
                        INSERT INTO response_audit (timestamp, action, target, reason)
                        VALUES (?, ?, ?, ?)
                    ''', (timestamp, 'UNBLOCK_IP', row['ip_address'], 'Temporary SIEM Block Expired'))
                    print(f"[*] Auto-Response Unblocked IP {row['ip_address']} naturally.")
            conn.commit()
        except:
            pass
        finally:
            conn.close()

def start_response_scheduler():
    t = threading.Thread(target=_unblock_scheduler, daemon=True)
    t.start()
