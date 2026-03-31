import sqlite3
import os
from config import Config

def get_db_connection():
    """
    Creates and returns a connection to the SQLite database.
    """
    # Ensure the directory exists
    os.makedirs(os.path.dirname(Config.DATABASE_PATH), exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE_PATH)
    # Return rows as dictionaries to make JSON API responses easier
    conn.row_factory = sqlite3.Row
    return conn

def get_recent_failures(ip_address, since_timestamp):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT count(*) as c FROM logs 
        WHERE source_ip = ? AND status = 'failed' AND timestamp >= ?
    ''', (ip_address, since_timestamp))
    count = cursor.fetchone()['c']
    conn.close()
    return count

def get_recent_usernames(ip_address, since_timestamp):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT COUNT(DISTINCT username) as c FROM logs 
        WHERE source_ip = ? AND status = 'failed' AND timestamp >= ?
    ''', (ip_address, since_timestamp))
    count = cursor.fetchone()['c']
    conn.close()
    return count

def has_recent_alert(ip_address, alert_type, since_timestamp):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT COUNT(*) as c FROM alerts 
        WHERE source_ip = ? AND alert_type = ? AND timestamp >= ?
    ''', (ip_address, alert_type, since_timestamp))
    count = cursor.fetchone()['c']
    conn.close()
    return count > 0

def init_db():
    """
    Initializes the database schema.
    Creates tables for logs, alerts, and blocked IPs.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Table for storing parsed logs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            username TEXT,
            status TEXT NOT NULL,
            raw_log TEXT
        )
    ''')
    
    # Table for storing generated alerts
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT
        )
    ''')
    
    # Migration: Add geo_location if not exists
    try:
        cursor.execute("ALTER TABLE alerts ADD COLUMN geo_location TEXT DEFAULT 'Unknown'")
    except sqlite3.OperationalError:
        pass # Column already exists
    
    # Table for simulating an IP Blacklist / response module
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blacklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE NOT NULL,
            added_on TEXT NOT NULL,
            reason TEXT
        )
    ''')
    
    # Configuration Settings Table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            failed_login_threshold INTEGER DEFAULT 5,
            time_window_seconds INTEGER DEFAULT 60,
            dictionary_attack_threshold INTEGER DEFAULT 5,
            slow_brute_threshold INTEGER DEFAULT 15,
            slow_brute_time_window INTEGER DEFAULT 3600
        )
    ''')
    
    # Initialize settings if empty
    cursor.execute("SELECT COUNT(*) as count FROM settings")
    if cursor.fetchone()['count'] == 0:
        cursor.execute("INSERT INTO settings (failed_login_threshold) VALUES (5)")
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT DEFAULT 'new',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            source_ip TEXT,
            target_username TEXT,
            alert_count INTEGER DEFAULT 1,
            analyst_notes TEXT,
            analyst_notes_updated_at TEXT
        )
    ''')
    
    try:
        cursor.execute("ALTER TABLE incidents ADD COLUMN analyst_notes_updated_at TEXT")
    except:
        pass
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS response_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            reason TEXT
        )
    ''')
    
    conn.commit()
    conn.close()
    print("Database initialized successfully.")

if __name__ == '__main__':
    init_db()
