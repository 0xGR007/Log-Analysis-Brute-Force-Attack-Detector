import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    # Basic Flask configuration
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'super-secret-key-12345'
    
    # Admin Panel Credentials
    ADMIN_USERNAME = os.environ.get('SOC_ADMIN_USER') or 'admin'
    ADMIN_PASSWORD = os.environ.get('SOC_ADMIN_PASS') or 'admin123'
    
    # SQLite Database Location
    DATABASE_PATH = os.path.join(BASE_DIR, 'database', 'security.db')
    
    # Log File Location for monitoring
    LOG_FILE_PATH = os.path.join(BASE_DIR, 'logs', 'sample_auth.log')
    
    # Threat Detection Thresholds
    # Define how many failed attempts trigger a "Brute Force" alert
    FAILED_LOGIN_THRESHOLD = 5
    # Time window to check the threshold (in seconds)
    TIME_WINDOW_SECONDS = 60
    
    # How many distinct usernames from 1 IP before flagging dictionary attack
    DICTIONARY_ATTACK_THRESHOLD = 5

    # Flask upload config
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'logs')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max log upload size
