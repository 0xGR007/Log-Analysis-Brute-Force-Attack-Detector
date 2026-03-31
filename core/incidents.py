from datetime import datetime
from modules.database import get_db_connection

class IncidentManager:
    @staticmethod
    def correlate_alert(ip, alert_type, severity):
        """
        Groups repeated alerts from the same IP into Stateful 'Incidents'
        simulating professional SOC Analyst ticketing queues.
        """
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Look for open incidents mapped to this attacker vector
        cursor.execute('''
            SELECT * FROM incidents 
            WHERE source_ip = ? AND title = ? AND status IN ('new', 'investigating')
        ''', (ip, alert_type))
        incident = cursor.fetchone()
        
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        if incident:
            cursor.execute('''
                UPDATE incidents 
                SET alert_count = alert_count + 1, last_seen = ?
                WHERE id = ?
            ''', (timestamp, incident['id']))
            incident_id = incident['id']
            print(f"[CORE-INCIDENTS] Escalated existing incident #{incident_id} (Alert Count: {incident['alert_count'] + 1})")
        else:
            cursor.execute('''
                INSERT INTO incidents (title, severity, first_seen, last_seen, source_ip, alert_count)
                VALUES (?, ?, ?, ?, ?, 1)
            ''', (alert_type, severity, timestamp, timestamp, ip))
            incident_id = cursor.lastrowid
            print(f"[CORE-INCIDENTS] Opened NEW incident #{incident_id} mapping to {alert_type}")
            
        conn.commit()
        conn.close()
        return incident_id
        
    @staticmethod
    def update_status(incident_id, new_status, notes=None):
        conn = get_db_connection()
        cursor = conn.cursor()
        if notes:
            cursor.execute('''
                UPDATE incidents 
                SET status = ?, analyst_notes = ?
                WHERE id = ?
            ''', (new_status, notes, incident_id))
        else:
            cursor.execute('''
                UPDATE incidents 
                SET status = ?
                WHERE id = ?
            ''', (new_status, incident_id))
        conn.commit()
        conn.close()
