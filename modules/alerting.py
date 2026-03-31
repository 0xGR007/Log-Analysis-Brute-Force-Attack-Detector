import requests
from modules.database import get_db_connection
from datetime import datetime

def fetch_geolocation(ip_address):
    """
    Fetches Country, City, ASN, and Mock Reputation Intelligence natively.
    """
    if ip_address.startswith("192.168") or ip_address.startswith("10.") or ip_address == "127.0.0.1":
        return "Local Network | ASN: Private | Rep: 100/100 (Safe)"
        
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip_address}?fields=status,message,country,city,isp,as", timeout=3)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                isp = data.get('isp', 'Unknown ISP')
                asn = data.get('as', isp)
                
                # Mock Reputation Framework mapping generic hoster keywords
                is_hoster = any(host in asn.lower() for host in ['amazon', 'aws', 'ocean', 'ovh', 'linode', 'hetzner'])
                rep = "35/100 (Suspicious Proxied)" if is_hoster else "85/100 (Neutral)"
                
                return f"{data.get('city', 'Unknown City')}, {data.get('country', 'Unknown')} | ASN: {asn} | Rep: {rep}"
    except Exception:
        pass # Fail safely returning Mock Timeout
    return "Unknown/Timeout | ASN: N/A | Rep: 0/100 (No Context)"

def create_alert(source_ip, alert_type, severity, description):
    """
    Creates an alert in the database and triggers simulated email if critical.
    Severity levels: Low, Medium, High, Critical
    """
    geo_location = fetch_geolocation(source_ip)
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    cursor.execute('''
        INSERT INTO alerts (timestamp, source_ip, alert_type, severity, description, geo_location)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (timestamp, source_ip, alert_type, severity, description, geo_location))
    
    conn.commit()
    conn.close()
    
    print(f"[ALERT] {severity} - {alert_type} from {source_ip} [{geo_location}]")
    
    if severity == "Critical":
        # Simulate SMTP Email Notification
        print("\n" + "="*45)
        print("====== EMAIL DISPATCH SIMULATION ======")
        print(f"TO: admin@soc-center.local")
        print(f"SUBJECT: CRITICAL ALERT - {alert_type}")
        print(f"BODY: A critical threat was detected from {source_ip} located in {geo_location}.")
        print(f"Details: {description}")
        print("="*45 + "\n")
