import os
import csv
from io import StringIO
from flask import Flask, render_template, jsonify, request, redirect, url_for, flash, Response, session
from werkzeug.utils import secure_filename
from config import Config
from modules.database import get_db_connection, init_db
from modules.parser import LogParser
from modules.detector import BruteforceDetector
from modules.monitor import start_monitor
from flask_socketio import SocketIO

app = Flask(__name__)
app.config.from_object(Config)

# Initialize SIEM WebSocket Engine safely allowing Flask automatic fallback
socketio = SocketIO(app)

# Ensure database tables exist before starting app
with app.app_context():
    init_db()

# Start background real-time log monitoring thread natively passing Sockets
start_monitor(socketio_instance=socketio)

# Initialize parser and detector globally for API route fallback
log_parser = LogParser()
detector = BruteforceDetector()

@app.before_request
def require_login():
    # Allow static resources and the login page
    allowed_endpoints = ['login', 'static']
    if request.endpoint and request.endpoint not in allowed_endpoints:
        if not session.get('logged_in'):
            return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if username == app.config['ADMIN_USERNAME'] and password == app.config['ADMIN_PASSWORD']: 
            session['logged_in'] = True
            return redirect(url_for('dashboard'))
        else:
            flash(f"Invalid admin credentials. (Hint: {app.config['ADMIN_USERNAME']} / {app.config['ADMIN_PASSWORD']})")
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))

@app.route('/')
def dashboard():
    return render_template('dashboard.html')

@app.route('/logs')
def logs_view():
    return render_template('logs.html')

@app.route('/alerts')
def alerts_view():
    return render_template('alerts.html')

@app.route('/attacker/<ip>')
def attacker_profile(ip):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents WHERE source_ip = ?", (ip,))
    associated_incidents = [dict(row) for row in cursor.fetchall()]
    
    cursor.execute("SELECT * FROM alerts WHERE source_ip = ? ORDER BY id DESC LIMIT 50", (ip,))
    recent_alerts = [dict(row) for row in cursor.fetchall()]

    from modules.alerting import fetch_geolocation
    geo_data = fetch_geolocation(ip)

    conn.close()
    return render_template('attacker.html', ip=ip, geo=geo_data, incidents=associated_incidents, alerts=recent_alerts)

@app.route('/incidents')
def incidents_view():
    return render_template('incidents.html')

@app.route('/incidents/<int:incident_id>')
def incident_details(incident_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    incident = cursor.fetchone()
    
    if not incident:
        conn.close()
        return "Incident not found", 404
        
    incident_dict = dict(incident)
    
    # Extract historical alerts mapped explicitly to this Attack Campaign Source
    cursor.execute("SELECT * FROM alerts WHERE source_ip = ? ORDER BY id DESC LIMIT 50", (incident_dict['source_ip'],))
    alerts = [dict(row) for row in cursor.fetchall()]
    
    # Extract chron-based response audits cleanly tracked natively
    cursor.execute("SELECT * FROM response_audit WHERE target = ? ORDER BY id DESC", (incident_dict['source_ip'],))
    audit_logs = [dict(row) for row in cursor.fetchall()]
    
    conn.close()
    return render_template('incident_detail.html', incident=incident_dict, alerts=alerts, audit_logs=audit_logs)

@app.route('/api/incidents/<int:incident_id>/notes', methods=['POST'])
def update_incident_notes(incident_id):
    """ Allows SOC Analysts to save intelligence notes via Client-Side Javascript natively """
    data = request.json
    notes = data.get('notes', '').strip()
    
    if not notes:
        return jsonify({"status": "error", "message": "Cannot submit empty notes block natively."}), 400
        
    conn = get_db_connection()
    cursor = conn.cursor()
    from datetime import datetime
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    cursor.execute('''
        UPDATE incidents 
        SET analyst_notes = ?, analyst_notes_updated_at = ?
        WHERE id = ?
    ''', (notes, timestamp, incident_id))
    conn.commit()
    conn.close()
    
    return jsonify({"status": "success", "message": "Analyst notes committed securely.", "updated_at": timestamp})

@app.route('/blacklist')
def blacklist_view():
    return render_template('blacklist.html')

@app.route('/settings')
def settings_view():
    return render_template('settings.html')

@app.route('/api/stats')
def api_stats():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) as count FROM logs")
    total_logs = cursor.fetchone()['count']
    
    cursor.execute("SELECT COUNT(*) as count FROM logs WHERE status = 'failed'")
    total_failed = cursor.fetchone()['count']
    
    cursor.execute("SELECT COUNT(*) as count FROM logs WHERE status = 'success'")
    total_success = cursor.fetchone()['count']
    
    cursor.execute("SELECT COUNT(*) as count FROM alerts")
    total_alerts = cursor.fetchone()['count']
    
    cursor.execute("SELECT COUNT(*) as count FROM blacklist")
    total_blocked = cursor.fetchone()['count']
    
    # Aggregation for chart (failed vs success over time or simple pie chart)
    # Simple payload for now
    
    conn.close()
    
    return jsonify({
        "total_logs": total_logs,
        "total_failed": total_failed,
        "total_success": total_success,
        "total_alerts": total_alerts,
        "total_blocked": total_blocked
    })

@app.route('/api/analyze', methods=['POST'])
def analyze_log_file():
    """
    Reads the configured sample auth.log file and processes it.
    Can also be expanded to handle file uploads.
    """
    file_path = app.config['LOG_FILE_PATH']
    target_file = request.files.get('file')
    
    if target_file and target_file.filename != '':
        filename = secure_filename(target_file.filename)
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        target_file.save(file_path)
        
        if not os.path.exists(file_path):
            return jsonify({"error": "Log file not found."}), 404
            
        conn = get_db_connection()
        cursor = conn.cursor()
        
        processed_count = 0
        with open(file_path, 'r') as f:
            for line in f:
                parsed = log_parser.parse_line(line)
                if parsed:
                    cursor.execute('''
                        INSERT INTO logs (timestamp, source_ip, username, status, raw_log)
                        VALUES (?, ?, ?, ?, ?)
                    ''', (parsed['timestamp'], parsed['source_ip'], parsed.get('username'), parsed['status'], parsed['raw_log']))
                    detector.process_log(parsed)
                    processed_count += 1
                    
        conn.commit()
        conn.close()
        
        return jsonify({"message": f"Successfully processed {processed_count} logs from upload."})
    else:
        return jsonify({"message": "[Live Monitoring] 🟢 Background Watchman is active. New logs are automatically processed."})

@app.route('/api/ingest', methods=['POST'])
def rest_ingest():
    """ SIEM Ingestion Endpoint for Remote Agents (Phase 3) """
    data = request.json
    raw_log = data.get('raw_log')
    from modules.monitor import monitor
    if monitor and raw_log:
        monitor._process_line(raw_log)
    return jsonify({"status": "received", "message": "Log ingested successfully."}), 200

@app.route('/api/recent_logs')
def recent_logs():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 100")
    logs = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(logs)

@app.route('/api/recent_alerts')
def recent_alerts():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 100")
    alerts = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(alerts)

@app.route('/api/incidents')
def api_incidents():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents ORDER BY last_seen DESC")
    incs = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(incs)

@app.route('/api/blocked_ips')
def blocked_ips():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM blacklist ORDER BY id DESC")
    ips = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(ips)

@app.route('/api/alert_count')
def alert_count():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as c FROM alerts")
    count = cursor.fetchone()['c']
    conn.close()
    return jsonify({"count": count})

@app.route('/api/export')
def export_alerts():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Get total stats
    cursor.execute("SELECT COUNT(*) as c FROM alerts")
    total_alerts = cursor.fetchone()['c']
    
    cursor.execute("SELECT severity, COUNT(*) as c FROM alerts GROUP BY severity")
    severity_stats = {row['severity']: row['c'] for row in cursor.fetchall()}
    
    # Top 5 attacking IPs
    cursor.execute("SELECT source_ip, COUNT(*) as c FROM alerts GROUP BY source_ip ORDER BY c DESC LIMIT 5")
    top_ips = cursor.fetchall()
    
    # Due to older records maybe not having geo_location, we account for it safely in dicts or fetched elements
    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
    alerts = cursor.fetchall()
    conn.close()
    
    si = StringIO()
    cw = csv.writer(si)
    
    # Write Summary Header
    cw.writerow(['--- SECURITY AUDIT REPORT ---'])
    cw.writerow(['Total Alerts Generated:', total_alerts])
    cw.writerow(['Severity Breakdown:'])
    for sev, count in severity_stats.items():
        cw.writerow(['', sev, count])
    cw.writerow(['Top 5 Attacking IPs:'])
    for row in top_ips:
        cw.writerow(['', row['source_ip'], str(row['c']) + ' alerts'])
    cw.writerow([])
    cw.writerow(['--- DETAILED LOGS ---'])
    
    cw.writerow(['Timestamp', 'Source IP', 'Geolocation', 'Alert Type', 'Severity', 'Description'])
    for row in alerts:
        # Avoid key error if geo_location column isn't properly retrieved in older app state
        geo = row['geo_location'] if 'geo_location' in row.keys() else 'Unknown'
        cw.writerow([row['timestamp'], row['source_ip'], geo, row['alert_type'], row['severity'], row['description']])
        
    output = si.getvalue()
    si.close()
    
    return Response(
        output,
        mimetype="text/csv",
        headers={"Content-disposition": "attachment; filename=security_alerts_report.csv"}
    )

@app.route('/api/settings', methods=['GET', 'POST'])
def api_settings():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    if request.method == 'POST':
        data = request.json
        # Input Validation
        if not all(isinstance(data.get(k), int) and data.get(k) > 0 for k in ['failed_login_threshold', 'time_window_seconds', 'dictionary_attack_threshold', 'slow_brute_threshold', 'slow_brute_time_window']):
            return jsonify({"error": "Invalid payload. All rules must be positive integers."}), 400
            
        cursor.execute('''
            UPDATE settings 
            SET failed_login_threshold = ?,
                time_window_seconds = ?,
                dictionary_attack_threshold = ?,
                slow_brute_threshold = ?,
                slow_brute_time_window = ?
            WHERE id = 1
        ''', (
            data.get('failed_login_threshold'),
            data.get('time_window_seconds'),
            data.get('dictionary_attack_threshold'),
            data.get('slow_brute_threshold'),
            data.get('slow_brute_time_window')
        ))
        conn.commit()
        conn.close()
        return jsonify({"message": "Settings updated successfully."})
        
    cursor.execute("SELECT * FROM settings LIMIT 1")
    settings = dict(cursor.fetchone())
    conn.close()
    return jsonify(settings)

@app.route('/api/reset_db', methods=['POST'])
def reset_db():
    from modules.monitor import monitor
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM logs")
    cursor.execute("DELETE FROM alerts")
    cursor.execute("DELETE FROM blacklist")
    cursor.execute("DELETE FROM sqlite_sequence WHERE name IN ('logs', 'alerts', 'blacklist')")
    conn.commit()
    conn.close()
    
    return jsonify({"message": "Database records cleared successfully."})

if __name__ == '__main__':
    socketio.run(app, debug=True, host='127.0.0.1', port=5000)
