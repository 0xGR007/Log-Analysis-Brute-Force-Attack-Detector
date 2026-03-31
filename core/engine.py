import yaml
import os
from datetime import datetime, timedelta
from modules.database import get_db_connection, get_recent_failures, get_recent_usernames, has_recent_alert
from modules.alerting import create_alert
from modules.response import block_ip

class RuleEngine:
    def __init__(self, socket_io=None, rules_dir="rules"):
        self.rules = []
        self.socket_io = socket_io
        rule_file = os.path.join(rules_dir, "rules.yaml")
        if os.path.exists(rule_file):
            with open(rule_file, 'r') as f:
                raw_rules = yaml.safe_load(f) or []
                for entry in raw_rules:
                    if 'rule' in entry:
                        self.rules.append(entry['rule'])
                        
    def set_socket(self, socketio):
        self.socket_io = socketio

    def process_log(self, parsed_log):
        """
        Ingests Decoded JSON events and evaluates them directly against rules.yaml
        """
        if not parsed_log or "status" not in parsed_log or "source_ip" not in parsed_log:
            return

        ip = parsed_log.get("source_ip")
        status = parsed_log.get("status")
        decoder = parsed_log.get("decoder_name", "")
        username = parsed_log.get("username", "unknown")
        
        try:
            log_time = datetime.strptime(parsed_log["timestamp"], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            log_time = datetime.now()

        # Phase 2 SocketIO Payload: Stream Live Log!
        if self.socket_io:
            self.socket_io.emit('new_log', parsed_log)

        # SIEM Aggregation Loop
        triggered_alerts = []
        
        for rule in self.rules:
            # Check explicit Decoder Binding
            if 'decoded_as' in rule and rule['decoded_as'] != decoder:
                continue
                
            # Direct Field Match
            if 'condition' in rule:
                f = rule['condition'].get('field')
                v = rule['condition'].get('value')
                if parsed_log.get(f) != v:
                    continue
            
            # Formulate local time window variables securely
            timeframe = rule.get('timeframe', 60)
            since_str = (log_time - timedelta(seconds=timeframe)).strftime("%Y-%m-%d %H:%M:%S")
            trigger = False
            
            # Evaluation Subroutines
            if 'frequency' in rule and rule.get('condition', {}).get('value') == 'failed':
                recent_fails = get_recent_failures(ip, since_str)
                if recent_fails >= rule['frequency']:
                    trigger = True
            
            elif 'distinct_users' in rule:
                dist_users = get_recent_usernames(ip, since_str)
                if dist_users >= rule['distinct_users']:
                    trigger = True
            
            elif 'requires_failures' in rule and status == 'success':
                recent_fails = get_recent_failures(ip, since_str)
                if recent_fails >= rule['requires_failures']:
                     trigger = True

            # Threshold Reached. Implement Zero-Duplicate logic organically
            if trigger:
                if not has_recent_alert(ip, rule['name'], since_str):
                    triggered_alerts.append(rule)
                    
        # Active Response and Broadcasting Lifecycle
        for alert in triggered_alerts:
            # Base logic assignment
            sev = "High" if alert['level'] >= 10 else "Medium"
            if alert['level'] >= 13: sev = "Critical"
            
            desc = alert.get('description', f"Triggered rule: {alert['name']}")
                
            create_alert(ip, alert['name'], sev, desc)
            
            # Phase 3: Cluster into Stateful Incident Ticket automatically
            from core.incidents import IncidentManager
            incident_id = IncidentManager.correlate_alert(ip, alert['name'], sev)
            
            # Execute Hard Remediation locally
            if alert['level'] >= 10:
                block_ip(ip, f"SIEM Auto-Response: Rule {alert['id']}")
                if self.socket_io:
                    # Async Socket Streaming
                    self.socket_io.emit('blacklist_updated', {'ip': ip})
                    
            if self.socket_io:
                self.socket_io.emit('new_alert', {
                    'source_ip': ip,
                    'alert_type': alert['name'],
                    'severity': sev,
                    'description': desc,
                    'timestamp': log_time.strftime("%Y-%m-%d %H:%M:%S"),
                    'geo_location': 'Async Resolution...' # Handled autonomously externally
                })

            print(f"[CORE-ENGINE] SIEM Threat Rule '{alert['name']}' triggered across IP {ip}")
